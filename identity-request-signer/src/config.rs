//! Configuration: a private TOML file.

use crate::error::SignerError;
use identity_keyfile::{EntryFacts, KeyStoragePolicy, Refusal};
use serde::Deserialize;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
const DEFAULT_MAX_BODY: usize = 4_194_304;
const DEFAULT_MAX_LINE_BYTES: usize = 5_800_000;
const DEFAULT_READ_TIMEOUT_SECS: u64 = 5;

fn invalid(text: &str) -> SignerError {
    SignerError::ConfigInvalid(String::from(text))
}

/// What the OS says about the config file, taken from the opened handle (mode
/// and owner) and from the path (symlink).
struct FileFacts {
    is_symlink: bool,
    mode: u32,
    uid: u32,
}

/// Opens `path` (following a link, never blocking on a FIFO), refuses a
/// non-regular file and one over 1 MiB, reads from the open handle, and parses
/// the bytes. Fixed messages only: nothing from the file is ever echoed. No
/// policy is applied here.
fn read_toml_file(path: &Path) -> Result<(toml::Table, FileFacts), SignerError> {
    use std::io::Read;
    let link_meta = std::fs::symlink_metadata(path).map_err(|_| invalid("cannot read config"))?;
    let is_symlink = link_meta.file_type().is_symlink();
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| invalid("cannot read config"))?;
    let meta = file.metadata().map_err(|_| invalid("cannot read config"))?;
    if swapped_since_lstat(&link_meta, &meta) {
        return Err(invalid("config file changed while it was being opened"));
    }
    if !meta.is_file() {
        return Err(invalid("config must be a regular file"));
    }
    if meta.len() > MAX_CONFIG_BYTES {
        return Err(invalid("config file is too large"));
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| invalid("cannot read config"))?;
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(invalid("config file is too large"));
    }
    let text = String::from_utf8(bytes).map_err(|_| invalid("config is not valid UTF-8"))?;
    let table = toml::from_str(&text).map_err(|_| invalid("invalid config"))?;
    Ok((
        table,
        FileFacts {
            is_symlink,
            mode: meta.mode(),
            uid: meta.uid(),
        },
    ))
}

/// True when the path was not a symlink at lstat time but the opened handle is
/// a different file (device or inode differ): the path was swapped between the
/// two calls, so the symlink fact would not describe what was read. A symlink
/// at lstat time is reported by `is_symlink` and left to the policy.
fn swapped_since_lstat(link_meta: &std::fs::Metadata, handle_meta: &std::fs::Metadata) -> bool {
    !link_meta.file_type().is_symlink()
        && (link_meta.dev() != handle_meta.dev() || link_meta.ino() != handle_meta.ino())
}

/// Applies `policy` to the config file's facts. The one decision function is
/// identity-keyfile's; this only chooses the fixed texts.
fn apply_policy(facts: &FileFacts, policy: &KeyStoragePolicy) -> Result<(), SignerError> {
    apply_policy_as(facts, policy, identity_keyfile::private_fs::effective_uid())
}

/// [`apply_policy`] against an explicit effective uid (the seam the tests drive).
fn apply_policy_as(
    facts: &FileFacts,
    policy: &KeyStoragePolicy,
    euid: u32,
) -> Result<(), SignerError> {
    let facts = EntryFacts {
        is_symlink: facts.is_symlink,
        mode: facts.mode,
        uid: facts.uid,
    };
    match policy.refusal(&facts, euid) {
        None => Ok(()),
        Some(Refusal::Symlink) => Err(invalid("config must not be a symlink")),
        Some(Refusal::Loose) => Err(invalid("config file must be readable only by its owner")),
        Some(Refusal::OtherOwner) => Err(invalid("config file must be owned by the running user")),
        Some(_) => Err(invalid("config file is refused by the storage policy")),
    }
}

/// Reads a TOML file: a non-regular file, a file over 1 MiB, non-UTF-8 content
/// and a TOML syntax error are refused, always with a fixed message that never
/// echoes file content. Under `policy` it also refuses a symlink, group or
/// other permission bits, and another owner, each only when that flag is on.
/// Returns the parsed table with any sections it contains.
pub fn read_private_toml(
    path: &Path,
    policy: &KeyStoragePolicy,
) -> Result<toml::Table, SignerError> {
    let (table, facts) = read_toml_file(path)?;
    apply_policy(&facts, policy)?;
    Ok(table)
}

fn default_max_body() -> usize {
    DEFAULT_MAX_BODY
}

fn default_max_line_bytes() -> usize {
    DEFAULT_MAX_LINE_BYTES
}

fn default_read_timeout_secs() -> u64 {
    DEFAULT_READ_TIMEOUT_SECS
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub identity_dir: PathBuf,
    pub expected_principal: String,
    #[serde(default)]
    pub refuse_principals: Vec<String>,
    #[serde(default)]
    pub socket: Option<PathBuf>,
    #[serde(default)]
    pub server_id: Option<String>,
    #[serde(default = "default_max_body")]
    max_body: usize,
    #[serde(default = "default_max_line_bytes")]
    max_line_bytes: usize,
    #[serde(default = "default_read_timeout_secs")]
    read_timeout_secs: u64,
    /// Which OS-level checks the signer applies. Absent: all off. A config
    /// that others can write can switch these checks off; they guard against
    /// accidents, not against a writer of the config.
    #[serde(default)]
    pub storage_policy: KeyStoragePolicy,
}

impl Config {
    pub fn parse(text: &str) -> Result<Config, SignerError> {
        let table: toml::Table = toml::from_str(text)
            .map_err(|_| SignerError::ConfigInvalid(String::from("invalid config")))?;
        Self::from_table(table)
    }

    /// Reads the config file. The file's own `[storage_policy]` is applied to
    /// the file itself (symlink, mode, owner) after it parsed.
    pub fn load(path: &Path) -> Result<Config, SignerError> {
        let (table, facts) = read_toml_file(path)?;
        let config = Self::from_table(table)?;
        apply_policy(&facts, &config.storage_policy)?;
        Ok(config)
    }

    /// Builds a config from a parsed table, refusing unknown keys exactly as
    /// the direct deserializer did. Fixed message only: never echoes the table.
    pub fn from_table(table: toml::Table) -> Result<Config, SignerError> {
        toml::Value::Table(table)
            .try_into::<Config>()
            .map_err(|_| SignerError::ConfigInvalid(String::from("invalid config")))
    }

    pub fn validate(&self) -> Result<(), SignerError> {
        if self.server_id.as_deref() == Some("") {
            return Err(SignerError::EmptyServerId);
        }
        if self.expected_principal.is_empty() {
            return Err(SignerError::ConfigInvalid(String::from(
                "the expected principal must not be empty",
            )));
        }
        if self.identity_dir.as_os_str().is_empty() {
            return Err(SignerError::ConfigInvalid(String::from(
                "the identity directory must not be empty",
            )));
        }
        if self
            .socket
            .as_ref()
            .is_some_and(|p| p.as_os_str().is_empty())
        {
            return Err(SignerError::ConfigInvalid(String::from(
                "the socket path must not be empty",
            )));
        }
        if self.max_body == 0 || self.max_line_bytes == 0 || self.read_timeout_secs == 0 {
            return Err(SignerError::ConfigInvalid(String::from(
                "limits must be positive",
            )));
        }
        if self.max_line_bytes < self.max_body * 4 / 3 {
            return Err(SignerError::ConfigInvalid(String::from(
                "the line limit must be at least 4/3 of the body limit",
            )));
        }
        Ok(())
    }

    pub fn max_body(&self) -> usize {
        self.max_body
    }

    pub fn max_line_bytes(&self) -> usize {
        self.max_line_bytes
    }

    pub fn read_timeout_secs(&self) -> u64 {
        self.read_timeout_secs
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_swapped_between_lstat_and_open_is_detected() {
        let dir = tempfile::TempDir::new().unwrap();
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        std::fs::write(&a, "x").unwrap();
        std::fs::write(&b, "x").unwrap();
        let (ma, mb) = (
            std::fs::symlink_metadata(&a).unwrap(),
            std::fs::symlink_metadata(&b).unwrap(),
        );
        assert!(swapped_since_lstat(&ma, &mb));
        assert!(!swapped_since_lstat(&ma, &ma));
        // A symlink at lstat time is the policy's business, not a swap.
        let link = dir.path().join("l");
        std::os::unix::fs::symlink(&a, &link).unwrap();
        assert!(!swapped_since_lstat(
            &std::fs::symlink_metadata(&link).unwrap(),
            &ma
        ));
    }

    #[test]
    fn another_owner_is_refused_with_refuse_other_owner() {
        let facts = FileFacts {
            is_symlink: false,
            mode: 0o600,
            uid: 501,
        };
        let policy = KeyStoragePolicy {
            refuse_other_owner: true,
            ..Default::default()
        };
        let err = apply_policy_as(&facts, &policy, 502).unwrap_err();
        assert_eq!(
            err.to_string(),
            "the configuration is invalid: config file must be owned by the running user"
        );
        apply_policy_as(&facts, &policy, 501).unwrap();
        apply_policy_as(&facts, &KeyStoragePolicy::default(), 502).unwrap();
    }
}
