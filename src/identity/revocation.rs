use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use super::{AgentIdentity, AuthError};

/// What a revocation cuts off.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "target", rename_all = "snake_case")]
pub enum RevocationTarget {
    /// One credential, by its id (a leaked or misused token).
    Credential(String),
    /// Every credential of an agent (a compromised agent).
    Agent(String),
    /// Every delegation acting for a user (the user left, or withdrew consent).
    User(String),
}

impl RevocationTarget {
    /// Builds a target from a kind (`credential` / `agent` / `user`) and a
    /// non-empty target. Returns `None` for anything else.
    pub fn parse(kind: &str, target: &str) -> Option<Self> {
        let target = target.trim();
        if target.is_empty() {
            return None;
        }
        let target = target.to_owned();
        match kind.trim() {
            "credential" => Some(Self::Credential(target)),
            "agent" => Some(Self::Agent(target)),
            "user" => Some(Self::User(target)),
            _ => None,
        }
    }

    /// Whether this revocation applies to the given identity.
    fn blocks(&self, identity: &AgentIdentity) -> bool {
        match self {
            // A broker-issued credential dies with its parent.
            Self::Credential(id) => {
                identity.credential_id() == Some(id.as_str()) || identity.issued_from() == Some(id.as_str())
            }
            Self::Agent(id) => identity.id().as_str() == id,
            Self::User(id) => identity.on_behalf_of().is_some_and(|user| user.as_str() == id),
        }
    }
}

/// One recorded revocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Revocation {
    #[serde(flatten)]
    pub target: RevocationTarget,
    /// Unix seconds.
    pub revoked_at: u64,
    /// Who revoked it (the authenticated agent, and the user it acted for).
    pub revoked_by: String,
}

/// The revocation list: checked on every authentication, persisted as JSONL
/// so that a restart can never silently "un-revoke" a credential.
///
/// Revocations are permanent in this prototype (there is no un-revoke); to
/// reset a demo, stop the server and delete the file.
pub struct RevocationList {
    path: PathBuf,
    entries: RwLock<Vec<Revocation>>,
}

impl RevocationList {
    /// Loads the list. A missing file means "nothing revoked"; an unreadable
    /// or malformed file is an error — the caller must refuse to start.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, RevocationError> {
        let path = path.as_ref().to_path_buf();

        let entries = match fs::read_to_string(&path) {
            Ok(contents) => contents
                .lines()
                .enumerate()
                .filter(|(_, line)| !line.trim().is_empty())
                .map(|(index, line)| {
                    serde_json::from_str::<Revocation>(line)
                        .map_err(|error| RevocationError::Malformed { line: index + 1, reason: error.to_string() })
                })
                .collect::<Result<Vec<_>, _>>()?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(RevocationError::Io(error)),
        };

        Ok(Self {
            path,
            entries: RwLock::new(entries),
        })
    }

    /// Refuses an identity that a revocation applies to.
    pub fn check(&self, identity: &AgentIdentity) -> Result<(), AuthError> {
        if self.read().iter().any(|entry| entry.target.blocks(identity)) {
            return Err(AuthError::RevokedToken);
        }
        Ok(())
    }

    /// Revokes a target. Returns `Ok(false)` if it was already revoked.
    ///
    /// The revocation takes effect in memory first — immediately, for every
    /// later request — and is then persisted. If persisting fails the
    /// revocation is still active until restart, and the error is returned
    /// so the caller can report it.
    pub fn revoke(&self, target: RevocationTarget, revoked_by: &str) -> Result<bool, RevocationError> {
        let entry = Revocation {
            target,
            revoked_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|elapsed| elapsed.as_secs())
                .unwrap_or(0),
            revoked_by: revoked_by.to_owned(),
        };

        {
            let mut entries = self.entries.write().unwrap_or_else(|poisoned| poisoned.into_inner());
            if entries.iter().any(|existing| existing.target == entry.target) {
                return Ok(false);
            }
            entries.push(entry.clone());
        }

        self.persist(&entry)?;
        Ok(true)
    }

    /// A snapshot of every revocation.
    pub fn list(&self) -> Vec<Revocation> {
        self.read().clone()
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Vec<Revocation>> {
        // A poisoned lock only means a writer panicked after a push; the
        // list itself is still valid, and refusing to read it would let
        // revoked credentials through.
        self.entries.read().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn persist(&self, entry: &Revocation) -> Result<(), RevocationError> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(RevocationError::Io)?;
        }
        let mut line = serde_json::to_vec(entry)
            .map_err(|error| RevocationError::Io(io::Error::new(io::ErrorKind::InvalidData, error)))?;
        line.push(b'\n');

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(RevocationError::Io)?;
        file.write_all(&line).map_err(RevocationError::Io)?;
        file.flush().map_err(RevocationError::Io)
    }
}

/// Errors while loading or persisting revocations.
#[derive(Debug)]
pub enum RevocationError {
    Io(io::Error),
    Malformed { line: usize, reason: String },
}
