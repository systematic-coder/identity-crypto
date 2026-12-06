//! The one place that decides whether an existing directory, file or socket
//! directory is refused because of the OS user, the mode or a symlink.
//!
//! The library has no opinion about OS users and key storage. Every such check
//! is a flag here, and every flag is off by default. A caller that wants a check
//! turns it on and passes the policy along.

/// Which OS-level checks to apply to places the library only reads or reuses.
/// `Default` is every flag off. Creation stays private whatever the policy
/// says: created directories are 0700, created files 0600.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct KeyStoragePolicy {
    /// A key dir, key/public/state file, config or socket dir reached through a symlink.
    pub refuse_symlinks: bool,
    /// `mode & 0o077 != 0` on an existing dir or file.
    pub refuse_group_or_other_access: bool,
    /// Owner uid is not the effective uid.
    pub refuse_other_owner: bool,
    /// The signer refuses to run as euid 0 (read by identity-request-signer only).
    pub refuse_running_as_root: bool,
}

impl KeyStoragePolicy {
    /// Every flag on: the identity-keyfile 0.12 behaviour.
    pub const fn all() -> Self {
        Self {
            refuse_symlinks: true,
            refuse_group_or_other_access: true,
            refuse_other_owner: true,
            refuse_running_as_root: true,
        }
    }
}

/// What the OS says about one directory entry.
pub struct EntryFacts {
    /// The entry itself is a symlink (looked at without following it).
    pub is_symlink: bool,
    /// The mode bits.
    pub mode: u32,
    /// The owner uid.
    pub uid: u32,
}

/// Why a policy refused an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    Symlink,
    Loose,
    OtherOwner,
}

impl KeyStoragePolicy {
    /// The single decision function, shared with identity-request-signer: the
    /// first flag that applies, in the order symlink, loose mode, other owner.
    /// `euid` is the effective uid the owner is compared with.
    pub fn refusal(&self, facts: &EntryFacts, euid: u32) -> Option<Refusal> {
        if self.refuse_symlinks && facts.is_symlink {
            Some(Refusal::Symlink)
        } else if self.refuse_group_or_other_access && facts.mode & 0o077 != 0 {
            Some(Refusal::Loose)
        } else if self.refuse_other_owner && facts.uid != euid {
            Some(Refusal::OtherOwner)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flag(f: fn(&mut KeyStoragePolicy)) -> KeyStoragePolicy {
        let mut p = KeyStoragePolicy::default();
        f(&mut p);
        p
    }

    #[test]
    fn default_is_all_off() {
        let d = KeyStoragePolicy::default();
        assert!(!d.refuse_symlinks && !d.refuse_group_or_other_access);
        assert!(!d.refuse_other_owner && !d.refuse_running_as_root);
        let a = KeyStoragePolicy::all();
        assert!(a.refuse_symlinks && a.refuse_group_or_other_access);
        assert!(a.refuse_other_owner && a.refuse_running_as_root);
    }

    #[test]
    fn default_refuses_nothing() {
        let facts = EntryFacts {
            is_symlink: true,
            mode: 0o777,
            uid: 8,
        };
        assert_eq!(KeyStoragePolicy::default().refusal(&facts, 7), None);
    }

    #[test]
    fn each_flag_refuses_only_its_own_fact() {
        let link = EntryFacts {
            is_symlink: true,
            mode: 0o700,
            uid: 7,
        };
        let sym = flag(|p| p.refuse_symlinks = true);
        assert_eq!(sym.refusal(&link, 7), Some(Refusal::Symlink));
        let plain = |mode, uid| EntryFacts {
            is_symlink: false,
            mode,
            uid,
        };
        assert_eq!(sym.refusal(&plain(0o755, 8), 7), None);

        let loose = flag(|p| p.refuse_group_or_other_access = true);
        for mode in [0o755, 0o640, 0o604] {
            assert_eq!(loose.refusal(&plain(mode, 7), 7), Some(Refusal::Loose));
        }
        for mode in [0o700, 0o600, 0o400] {
            assert_eq!(loose.refusal(&plain(mode, 7), 7), None);
        }
        assert_eq!(loose.refusal(&link, 8), None);

        let own = flag(|p| p.refuse_other_owner = true);
        assert_eq!(own.refusal(&plain(0o755, 8), 7), Some(Refusal::OtherOwner));
        assert_eq!(own.refusal(&plain(0o755, 7), 7), None);
    }

    #[test]
    fn serde_absent_fields_default_off_and_unknown_is_refused() {
        let p: KeyStoragePolicy = serde_json::from_str(r#"{"refuse_symlinks":true}"#).unwrap();
        assert_eq!(p, flag(|p| p.refuse_symlinks = true));
        assert!(serde_json::from_str::<KeyStoragePolicy>(r#"{"refuse_everything":true}"#).is_err());
    }
}
