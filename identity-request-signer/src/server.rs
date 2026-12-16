//! The unix-socket server: one JSON request line in, one JSON response line out.

use crate::config::Config;
use crate::error::SignerError;
use crate::keys::DeviceState;
use crate::signing::{Info, SignParams, Signing};
use identity_keyfile::KeyStoragePolicy;
use identity_request_auth::Clock;
use serde_json::json;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};
use std::time::Duration;

/// How many connections may be live at once; over this the extra connections
/// are closed at once.
const MAX_CONNECTIONS: usize = 32;
/// The accept-loop poll interval for the nonblocking accept.
const ACCEPT_POLL_MS: u64 = 20;

/// A coded refusal, logged with its code only (no message text, no values).
pub(crate) fn log_refusal(log: &dyn Fn(&str), err: &SignerError) {
    log(&format!("refused: {}", coded_error::CodedError::code(err)));
}

/// The JSON error line for a coded error.
pub fn error_json(err: &SignerError) -> String {
    json!({
        "ok": false,
        "code": coded_error::CodedError::code(err),
        "message": err.to_string(),
    })
    .to_string()
}

/// What an op needs to run.
pub struct OpContext<'a> {
    pub signing: &'a Signing,
    pub device: &'a DeviceState,
}

/// A named operation. The built-in `sign_request` and `info` are joined by
/// whatever a caller registers.
pub trait Op: Send + Sync {
    fn name(&self) -> &str;
    fn run(
        &self,
        ctx: &OpContext,
        request: &serde_json::Value,
    ) -> Result<serde_json::Value, SignerError>;
}

/// The built-in op: signs what the request says.
pub struct SignRequestOp;

impl SignRequestOp {
    pub fn new() -> SignRequestOp {
        SignRequestOp
    }
}

impl Default for SignRequestOp {
    fn default() -> Self {
        Self::new()
    }
}

impl Op for SignRequestOp {
    fn name(&self) -> &str {
        "sign_request"
    }

    fn run(
        &self,
        ctx: &OpContext,
        request: &serde_json::Value,
    ) -> Result<serde_json::Value, SignerError> {
        // One fixed message for every malformed request: values are never echoed.
        const MALFORMED: &str = "the request must carry method_path, body_type and body_b64 strings, and an optional audience";
        let method_path = request
            .get("method_path")
            .and_then(serde_json::Value::as_str)
            .ok_or(SignerError::BadRequest(String::from(MALFORMED)))?;
        let body_type = request
            .get("body_type")
            .and_then(serde_json::Value::as_str)
            .ok_or(SignerError::BadRequest(String::from(MALFORMED)))?;
        let body_b64 = request
            .get("body_b64")
            .and_then(serde_json::Value::as_str)
            .ok_or(SignerError::BadRequest(String::from(MALFORMED)))?;
        let audience = match request.get("audience") {
            None | Some(serde_json::Value::Null) => None,
            Some(value) => Some(
                value
                    .as_str()
                    .ok_or(SignerError::BadRequest(String::from(MALFORMED)))?,
            ),
        };
        use base64::Engine;
        let body = base64::engine::general_purpose::STANDARD
            .decode(body_b64)
            .map_err(|_| SignerError::BadRequest(String::from(MALFORMED)))?;
        let outcome = ctx.signing.sign_request(&SignParams {
            method_path,
            body_type,
            body: &body,
            audience,
        })?;
        Ok(json!({
            "header_b64": outcome.header_b64,
            "days_left": outcome.days_left,
        }))
    }
}

/// The built-in op `sign_assignment`: signs an Action's assignment with the
/// device key.
pub struct SignAssignmentOp;

impl SignAssignmentOp {
    pub fn new() -> SignAssignmentOp {
        SignAssignmentOp
    }
}

impl Default for SignAssignmentOp {
    fn default() -> Self {
        Self::new()
    }
}

impl Op for SignAssignmentOp {
    fn name(&self) -> &str {
        "sign_assignment"
    }

    fn run(
        &self,
        ctx: &OpContext,
        request: &serde_json::Value,
    ) -> Result<serde_json::Value, SignerError> {
        // One fixed message for every malformed request: values are never echoed.
        const MALFORMED: &str = "the request must carry action_id, name, description and assignee strings, and a signed_at_unix_seconds integer, plus an optional server_id string";
        let string_field = |key: &str| {
            request
                .get(key)
                .and_then(serde_json::Value::as_str)
                .ok_or(SignerError::BadRequest(String::from(MALFORMED)))
        };
        let server_id = match request.get("server_id") {
            None | Some(serde_json::Value::Null) => None,
            Some(value) => Some(
                value
                    .as_str()
                    .ok_or(SignerError::BadRequest(String::from(MALFORMED)))?,
            ),
        };
        let action_id = string_field("action_id")?;
        let name = string_field("name")?;
        let description = string_field("description")?;
        let assignee = string_field("assignee")?;
        let signed_at_unix_seconds = request
            .get("signed_at_unix_seconds")
            .and_then(serde_json::Value::as_i64)
            .ok_or(SignerError::BadRequest(String::from(MALFORMED)))?;
        let outcome = ctx
            .signing
            .sign_assignment(&crate::signing::AssignmentParams {
                server_id,
                action_id,
                name,
                description,
                assignee,
                signed_at_unix_seconds,
            })?;
        use base64::Engine;
        Ok(json!({
            "public_key": outcome.public_key_hex,
            "signature_b64": base64::engine::general_purpose::STANDARD.encode(outcome.signature),
            "days_left": outcome.days_left,
        }))
    }
}

/// The shared request-handling core: one request line in, one reply line out.
/// Built by [`open_as`], [`open`], [`standard_handler`] or
/// [`handler_from_file`], usable from the owner and from connection threads.
pub struct Handler {
    config: Config,
    max_line_bytes: usize,
    ops: Arc<RwLock<Vec<Box<dyn Op>>>>,
    signing: Arc<Signing>,
    device: Arc<DeviceState>,
    log: Arc<dyn Fn(&str) + Send + Sync>,
}

impl Handler {
    /// One line in, one JSON line out. Any refusal is logged with its code.
    pub fn handle_line(&self, line: &[u8]) -> String {
        match self.handle_line_result(line) {
            Ok(reply) => reply,
            Err(err) => {
                log_refusal(self.log.as_ref(), &err);
                error_json(&err)
            }
        }
    }

    fn handle_line_result(&self, line: &[u8]) -> Result<String, SignerError> {
        // The line cap is enforced before any parsing.
        if line.len() > self.max_line_bytes {
            return Err(SignerError::LineTooLong);
        }
        let text = std::str::from_utf8(line)
            .map_err(|_| SignerError::BadRequest(String::from("malformed json")))?;
        let text = text.strip_suffix('\n').unwrap_or(text);
        let text = text.strip_suffix('\r').unwrap_or(text);
        let value: serde_json::Value = serde_json::from_str(text)
            .map_err(|_| SignerError::BadRequest(String::from("malformed json")))?;
        let op = value
            .get("op")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| SignerError::BadRequest(String::from("missing op")))?;
        if op == "info" {
            return Ok(info_json(&self.signing.info()).to_string());
        }
        let guard = self.ops.read().unwrap_or_else(|p| p.into_inner());
        let op_impl = guard
            .iter()
            .find(|candidate| candidate.name() == op)
            .ok_or(SignerError::UnknownOp)?;
        let ctx = OpContext {
            signing: &self.signing,
            device: &self.device,
        };
        let mut out = op_impl.run(&ctx, &value)?;
        if let serde_json::Value::Object(map) = &mut out {
            map.insert(String::from("ok"), serde_json::Value::Bool(true));
        }
        Ok(out.to_string())
    }

    /// Registers an op under its own name; `info` is reserved.
    pub fn register_op(&mut self, op: Box<dyn Op>) -> Result<(), SignerError> {
        let mut ops = self.ops.write().unwrap_or_else(|p| p.into_inner());
        if op.name() == "info" || ops.iter().any(|existing| existing.name() == op.name()) {
            return Err(SignerError::ConfigInvalid(String::from(
                "an op with this name is already registered",
            )));
        }
        ops.push(op);
        Ok(())
    }

    /// The line-size cap the handler enforces before any parsing.
    pub fn max_line_bytes(&self) -> usize {
        self.max_line_bytes
    }

    /// The config the handler was opened with.
    pub fn config(&self) -> &Config {
        &self.config
    }
}

pub struct Server {
    handler: Handler,
}

pub struct BoundServer {
    listener: std::os::unix::net::UnixListener,
    socket_path: PathBuf,
    max_line_bytes: usize,
    read_timeout_secs: u64,
    core: Arc<Handler>,
}

pub struct Running {
    handle: Option<std::thread::JoinHandle<()>>,
    socket_path: PathBuf,
    stop: Arc<AtomicBool>,
}

impl Server {
    pub fn new(
        config: Config,
        clock: Arc<dyn Clock>,
        log: Arc<dyn Fn(&str) + Send + Sync>,
    ) -> Result<Server, SignerError> {
        Self::new_as(
            identity_keyfile::private_fs::effective_uid(),
            config,
            clock,
            log,
        )
    }

    /// [`Server::new`] with an explicit uid seam, so tests can prove the root
    /// check happens before any key is read.
    pub fn new_as(
        uid: u32,
        config: Config,
        clock: Arc<dyn Clock>,
        log: Arc<dyn Fn(&str) + Send + Sync>,
    ) -> Result<Server, SignerError> {
        Ok(Server::from_handler(open_as(uid, config, clock, log)?))
    }

    /// Wraps a [`Handler`] in a socket server.
    pub fn from_handler(handler: Handler) -> Server {
        Server { handler }
    }

    pub fn register_op(&mut self, op: Box<dyn Op>) -> Result<(), SignerError> {
        self.handler.register_op(op)
    }

    pub fn handle_line(&self, line: &[u8]) -> String {
        self.handler.handle_line(line)
    }

    pub fn bind(self) -> Result<BoundServer, SignerError> {
        let uid = identity_keyfile::private_fs::effective_uid();
        let config = self.handler.config();
        let socket = config
            .socket
            .clone()
            .ok_or_else(|| SignerError::ConfigInvalid(String::from("serve mode needs a socket")))?;
        if config.storage_policy.refuse_running_as_root {
            check_not_root(uid)?;
        }
        prepare_socket_dir(&socket, uid, &config.storage_policy)?;
        // The socket is created 0600 from the start via a restrictive umask,
        // so there is no window where it is readable by others.
        let old_mask = unsafe { libc::umask(0o177) };
        let bind_result = std::os::unix::net::UnixListener::bind(&socket);
        unsafe {
            libc::umask(old_mask);
        }
        let listener = bind_result
            .map_err(|_| SignerError::SocketDir(String::from("the socket could not be bound")))?;
        // The socket is made owner-only right after bind; the 0700 parent
        // directory owned by the running uid is the guard.
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).map_err(
            |_| SignerError::SocketDir(String::from("the socket could not be made private")),
        )?;
        let meta = std::fs::metadata(&socket).map_err(|_| {
            SignerError::SocketDir(String::from("the socket could not be inspected"))
        })?;
        // Part of creating the socket private, so it applies under every policy.
        if std::os::unix::fs::MetadataExt::mode(&meta) & 0o777 != 0o600 {
            return Err(SignerError::SocketDir(String::from(
                "the socket is not 0600",
            )));
        }
        Ok(BoundServer {
            listener,
            socket_path: socket,
            max_line_bytes: config.max_line_bytes(),
            read_timeout_secs: config.read_timeout_secs(),
            core: Arc::new(self.handler),
        })
    }
}

pub fn check_not_root(uid: u32) -> Result<(), SignerError> {
    if uid == 0 {
        Err(SignerError::RunningAsRoot)
    } else {
        Ok(())
    }
}

/// Opens a [`Handler`] as `uid`: the root check (when the policy asks for it),
/// `config.validate()`, `DeviceState::load` and `Signing::new`. Registers no
/// ops.
pub fn open_as(
    uid: u32,
    config: Config,
    clock: Arc<dyn Clock>,
    log: Arc<dyn Fn(&str) + Send + Sync>,
) -> Result<Handler, SignerError> {
    if config.storage_policy.refuse_running_as_root {
        check_not_root(uid)?;
    }
    config.validate()?;
    let device = Arc::new(DeviceState::load(
        &config.identity_dir,
        &config.expected_principal,
        &config.refuse_principals,
        &config.storage_policy,
        clock,
        log.clone(),
    )?);
    let signing = Signing::new(&config, Arc::clone(&device))?;
    Ok(Handler {
        max_line_bytes: config.max_line_bytes(),
        // The binary registers `sign_request`; the library starts empty.
        ops: Arc::new(RwLock::new(Vec::new())),
        signing: Arc::new(signing),
        device,
        log,
        config,
    })
}

/// [`open_as`] with the effective uid.
pub fn open(
    config: Config,
    clock: Arc<dyn Clock>,
    log: Arc<dyn Fn(&str) + Send + Sync>,
) -> Result<Handler, SignerError> {
    open_as(
        identity_keyfile::private_fs::effective_uid(),
        config,
        clock,
        log,
    )
}

/// [`open`], then registers the built-in `sign_request` and `sign_assignment`
/// ops: what both entrances (the socket server and the `sign` command) use.
pub fn standard_handler(
    config: Config,
    clock: Arc<dyn Clock>,
    log: Arc<dyn Fn(&str) + Send + Sync>,
) -> Result<Handler, SignerError> {
    let mut handler = open(config, clock, log)?;
    handler.register_op(Box::new(SignRequestOp::new()))?;
    handler.register_op(Box::new(SignAssignmentOp::new()))?;
    Ok(handler)
}

/// [`Config::load`] (the file's own storage-policy checks), then
/// [`standard_handler`].
pub fn handler_from_file(
    path: &Path,
    clock: Arc<dyn Clock>,
    log: Arc<dyn Fn(&str) + Send + Sync>,
) -> Result<Handler, SignerError> {
    let config = Config::load(path)?;
    standard_handler(config, clock, log)
}

/// Checks the socket's parent directory and clears a stale socket. The parent
/// must exist and be a directory under every policy; under `policy` it is also
/// refused when it is a symlink, group- or other-accessible, or owned by a user
/// other than `uid`, each only when that flag is on. A non-socket at the socket
/// path is refused under every policy. On a shared host a private (0700) parent
/// is also the portable guard on systems where connect ignores the socket mode.
pub fn prepare_socket_dir(
    socket: &Path,
    uid: u32,
    policy: &KeyStoragePolicy,
) -> Result<(), SignerError> {
    use identity_keyfile::EntryFacts;
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let refuse = || {
        SignerError::SocketDir(String::from(
            "the socket parent directory is refused by the storage policy",
        ))
    };
    let parent = socket
        .parent()
        .ok_or_else(|| SignerError::SocketDir(String::from("the socket path has no parent")))?;
    let found = if policy.refuse_symlinks {
        std::fs::symlink_metadata(parent)
    } else {
        std::fs::metadata(parent)
    };
    let meta = found.map_err(|_| {
        SignerError::SocketDir(String::from("the socket parent directory does not exist"))
    })?;
    let is_symlink = meta.file_type().is_symlink();
    if !meta.is_dir() && !is_symlink {
        return Err(SignerError::SocketDir(String::from(
            "the socket parent is not a directory",
        )));
    }
    let facts = EntryFacts {
        is_symlink,
        mode: meta.mode(),
        uid: meta.uid(),
    };
    if policy.refusal(&facts, uid).is_some() {
        return Err(refuse());
    }
    // A stale file at the socket path: a socket is removed, anything else refused.
    if let Ok(meta) = std::fs::symlink_metadata(socket) {
        if meta.file_type().is_socket() {
            std::fs::remove_file(socket).map_err(|_| {
                SignerError::SocketDir(String::from("the stale socket could not be removed"))
            })?;
        } else {
            return Err(SignerError::SocketDir(String::from(
                "a file that is not a socket is at the socket path",
            )));
        }
    }
    Ok(())
}

impl BoundServer {
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn spawn(self) -> Running {
        let stop = Arc::new(AtomicBool::new(false));
        let listener = self.listener;
        listener
            .set_nonblocking(true)
            .expect("set the listener nonblocking");
        let socket_path = self.socket_path.clone();
        let flag = Arc::clone(&stop);
        let core = Arc::clone(&self.core);
        let max_line_bytes = self.max_line_bytes;
        let read_timeout_secs = self.read_timeout_secs;
        let handle = std::thread::spawn(move || {
            let live = Arc::new(AtomicUsize::new(0));
            while !flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _addr)) => {
                        if live.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
                            drop(stream);
                            continue;
                        }
                        live.fetch_add(1, Ordering::SeqCst);
                        let live = Arc::clone(&live);
                        let core = Arc::clone(&core);
                        std::thread::spawn(move || {
                            let _guard = LiveGuard(&live);
                            // macOS accepts a nonblocking listener into a
                            // nonblocking stream; make it blocking again.
                            let _ = stream.set_nonblocking(false);
                            serve_connection(stream, max_line_bytes, read_timeout_secs, &core);
                        });
                    }
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(ACCEPT_POLL_MS));
                    }
                }
            }
        });
        Running {
            handle: Some(handle),
            socket_path,
            stop,
        }
    }
}

/// Decrements the live-connection counter on drop, even if the connection
/// thread panics.
struct LiveGuard<'a>(&'a AtomicUsize);

impl Drop for LiveGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// One line in, one line out, then close. Reads at most
/// `max_line_bytes + 1` bytes so an over-long line is detected without
/// buffering an unbounded line. One total deadline covers the whole read: a
/// slow-drip client gets the read_timeout refusal, not an open thread.
fn serve_connection(
    mut stream: std::os::unix::net::UnixStream,
    max_line_bytes: usize,
    read_timeout_secs: u64,
    core: &Handler,
) {
    use std::io::{BufReader, Write};
    let deadline = std::time::Instant::now() + Duration::from_secs(read_timeout_secs);
    let remaining = || {
        deadline
            .saturating_duration_since(std::time::Instant::now())
            .max(Duration::from_millis(1))
    };
    if stream.set_read_timeout(Some(remaining())).is_err() {
        return;
    }
    let reader = BufReader::new(match stream.try_clone() {
        Ok(clone) => clone,
        Err(_) => return,
    });
    let outcome = crate::line::read_request_line(reader, max_line_bytes, || {
        stream.set_read_timeout(Some(remaining()))
    });
    let outcome = match outcome {
        // An I/O error other than a timed-out read: no reply, close, as today.
        Err(_) => return,
        Ok(Err(err)) => Err(err),
        Ok(Ok(line)) => Ok(core.handle_line(&line)),
    };
    let reply = match outcome {
        Ok(reply) => reply,
        Err(err) => {
            log_refusal(core.log.as_ref(), &err);
            error_json(&err)
        }
    };
    let _ = stream.write_all(reply.as_bytes());
    let _ = stream.write_all(b"\n");
    let _ = stream.flush();
}

impl Running {
    pub fn stop(self) {
        self.stop.store(true, Ordering::SeqCst);
        // The accept loop polls with a 20 ms sleep, so it notices the flag
        // without a self-connect. Join the accept thread and clean up.
        if let Some(handle) = self.handle {
            let _ = handle.join();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

/// Serialises an `Info` reply as the server would.
pub(crate) fn info_json(info: &Info) -> serde_json::Value {
    json!({
        "ok": true,
        "principal": info.principal,
        "version": info.version,
        "days_left": info.days_left,
        "renewal_due": info.renewal_due,
    })
}
