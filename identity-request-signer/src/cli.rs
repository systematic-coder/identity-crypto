//! The two command-line entrances: one-shot signing and serve mode. Both go
//! through [`handler_from_file`], so they run exactly the handler code the
//! socket server runs from the config file onwards.

use crate::error::SignerError;
use crate::line::read_request_line;
use crate::server::{error_json, handler_from_file, log_refusal};
use identity_request_auth::Clock;
use std::io::{BufRead, Write};
use std::path::Path;
use std::sync::Arc;

/// One request line from `input`, one reply line (plus "\n") to `output`.
/// Returns the exit code: 0 when the reply has `"ok": true`, else 1. It opens
/// nothing else: no socket, no lock file, no pid file.
pub fn sign_once<R: BufRead, W: Write>(
    config_path: &Path,
    mut input: R,
    output: &mut W,
    clock: Arc<dyn Clock>,
    log: Arc<dyn Fn(&str) + Send + Sync>,
) -> i32 {
    let handler = match handler_from_file(config_path, clock, log.clone()) {
        Ok(handler) => handler,
        Err(e) => {
            log(&format!(
                "start refused: {}",
                coded_error::CodedError::code(&e)
            ));
            return finish(output, &error_json(&e), false);
        }
    };
    let outcome = read_request_line(&mut input, handler.max_line_bytes(), || Ok(()));
    let reply = match outcome {
        Err(_) => refusal(
            log.as_ref(),
            &SignerError::Internal(String::from("stdin could not be read")),
        ),
        Ok(Err(e)) => refusal(log.as_ref(), &e),
        Ok(Ok(line)) => {
            let leftovers = line.ends_with(b"\n") && !input.fill_buf().unwrap_or(&[]).is_empty();
            if leftovers {
                refusal(
                    log.as_ref(),
                    &SignerError::BadRequest(String::from("one request line only")),
                )
            } else {
                handler.handle_line(&line)
            }
        }
    };
    let ok = serde_json::from_str::<serde_json::Value>(&reply)
        .map(|v| v.get("ok") == Some(&serde_json::Value::Bool(true)))
        .unwrap_or(false);
    finish(output, &reply, ok)
}

/// Logs a request refusal and builds its reply line.
fn refusal(log: &dyn Fn(&str), err: &SignerError) -> String {
    log_refusal(log, err);
    error_json(err)
}

/// Writes `reply` + "\n", flushes, and returns the exit code. A write failure
/// is a non-zero exit.
fn finish<W: Write>(output: &mut W, reply: &str, ok: bool) -> i32 {
    let mut line = String::with_capacity(reply.len() + 1);
    line.push_str(reply);
    line.push('\n');
    let written = output
        .write_all(line.as_bytes())
        .and_then(|()| output.flush());
    if written.is_err() {
        return 1;
    }
    if ok {
        0
    } else {
        1
    }
}

/// Serve mode: the same handler from the config file, wrapped in the socket
/// server and spawned.
pub fn serve(
    config_path: &Path,
    clock: Arc<dyn Clock>,
    log: Arc<dyn Fn(&str) + Send + Sync>,
) -> Result<crate::server::Running, SignerError> {
    use crate::server::Server;
    let handler = match handler_from_file(config_path, clock, log.clone()) {
        Ok(h) => h,
        Err(e) => {
            log(&format!(
                "start refused: {}",
                coded_error::CodedError::code(&e)
            ));
            return Err(e);
        }
    };
    let bound = match Server::from_handler(handler).bind() {
        Ok(b) => b,
        Err(e) => {
            log(&format!(
                "start refused: {}",
                coded_error::CodedError::code(&e)
            ));
            return Err(e);
        }
    };
    Ok(bound.spawn())
}
