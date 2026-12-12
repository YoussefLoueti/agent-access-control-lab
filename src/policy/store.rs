use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::digest::sha256_hex;

use super::{LoadedPolicy, PolicyLoadError, PolicyLoader};

/// The policy in force, with controlled updates.
///
/// - **Hot reload**: `reload` swaps the policy without a restart. Requests
///   already running keep the snapshot (`Arc`) they started with.
/// - **Monotonic revisions**: a new policy must carry a strictly higher
///   `revision` and the same `policy_id`. Same revision with different
///   content is refused too (edited without bumping = untraceable change).
/// - **Fail-safe**: an invalid or refused file never replaces the current
///   policy — the last good one stays in force.
/// - **Audited history**: every accepted revision is appended to a JSONL
///   history (revision, SHA-256 of the file, when, by whom). At startup a
///   policy older than the history is refused: no silent rollback.
pub struct PolicyStore {
    policy_path: PathBuf,
    history_path: PathBuf,
    // The write lock is held for the whole reload, which serialises reloads.
    current: RwLock<Current>,
}

struct Current {
    policy: Arc<LoadedPolicy>,
    sha256: String,
}

/// One accepted policy revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyChange {
    pub policy_id: String,
    pub revision: u64,
    pub previous_revision: Option<u64>,
    /// SHA-256 of the policy file as loaded.
    pub sha256: String,
    /// Unix seconds.
    pub loaded_at: u64,
    pub loaded_by: String,
}

/// Result of a successful reload call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReloadOutcome {
    /// A new revision is now in force.
    Reloaded { from: u64, to: u64 },
    /// The file is byte-identical to the policy in force.
    Unchanged { revision: u64 },
}

#[derive(Debug)]
pub enum PolicyStoreError {
    Load(PolicyLoadError),
    Io(io::Error),
    /// A history line could not be parsed.
    MalformedHistory { line: usize, reason: String },
    /// The new revision is lower than the one in force (or in the history).
    RevisionWentBackwards { current: u64, proposed: u64 },
    /// Same revision number, different content.
    ContentChangedWithoutRevision { revision: u64 },
    PolicyIdChanged { current: String, proposed: String },
}

impl PolicyStore {
    /// Loads the policy and checks it against the history. Any error means
    /// the caller must refuse to start (fail-closed).
    pub fn open(policy_path: impl AsRef<Path>, history_path: impl AsRef<Path>) -> Result<Self, PolicyStoreError> {
        let policy_path = policy_path.as_ref().to_path_buf();
        let history_path = history_path.as_ref().to_path_buf();

        let (policy, sha256) = read_policy(&policy_path)?;
        let last = read_history(&history_path)?.pop();

        let store = Self {
            policy_path,
            history_path,
            current: RwLock::new(Current {
                policy: Arc::new(policy.clone()),
                sha256: sha256.clone(),
            }),
        };

        let previous = match &last {
            Some(last) => {
                check_transition(&last.policy_id, last.revision, &last.sha256, &policy, &sha256)?;
                if last.revision == policy.metadata().revision() {
                    return Ok(store); // already recorded
                }
                Some(last.revision)
            }
            None => None,
        };
        store.record(&policy, &sha256, previous, "startup")?;
        Ok(store)
    }

    /// The policy in force (a cheap snapshot).
    pub fn current(&self) -> Arc<LoadedPolicy> {
        Arc::clone(&self.read_current().policy)
    }

    /// Re-reads the policy file and swaps it in if it is a valid, newer
    /// revision. On any error the current policy stays in force.
    pub fn reload(&self, loaded_by: &str) -> Result<ReloadOutcome, PolicyStoreError> {
        let mut current = self.current.write().unwrap_or_else(|poisoned| poisoned.into_inner());
        let (proposed, sha256) = read_policy(&self.policy_path)?;

        let from = current.policy.metadata().revision();
        if sha256 == current.sha256 {
            return Ok(ReloadOutcome::Unchanged { revision: from });
        }
        check_transition(
            current.policy.metadata().policy_id(),
            from,
            &current.sha256,
            &proposed,
            &sha256,
        )?;

        // Persist first: a revision that cannot be recorded is not applied.
        self.record(&proposed, &sha256, Some(from), loaded_by)?;
        let to = proposed.metadata().revision();
        *current = Current {
            policy: Arc::new(proposed),
            sha256,
        };
        Ok(ReloadOutcome::Reloaded { from, to })
    }

    /// Every accepted revision, oldest first.
    pub fn history(&self) -> Result<Vec<PolicyChange>, PolicyStoreError> {
        read_history(&self.history_path)
    }

    fn read_current(&self) -> std::sync::RwLockReadGuard<'_, Current> {
        self.current.read().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn record(
        &self,
        policy: &LoadedPolicy,
        sha256: &str,
        previous_revision: Option<u64>,
        loaded_by: &str,
    ) -> Result<(), PolicyStoreError> {
        let change = PolicyChange {
            policy_id: policy.metadata().policy_id().to_owned(),
            revision: policy.metadata().revision(),
            previous_revision,
            sha256: sha256.to_owned(),
            loaded_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|elapsed| elapsed.as_secs())
                .unwrap_or(0),
            loaded_by: loaded_by.to_owned(),
        };

        if let Some(parent) = self.history_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(PolicyStoreError::Io)?;
        }
        let mut line = serde_json::to_vec(&change).map_err(|error| PolicyStoreError::Io(error.into()))?;
        line.push(b'\n');
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.history_path)
            .map_err(PolicyStoreError::Io)?;
        file.write_all(&line).map_err(PolicyStoreError::Io)?;
        file.flush().map_err(PolicyStoreError::Io)
    }
}

/// Validates a move from the policy in force to a proposed one.
fn check_transition(
    current_id: &str,
    current_revision: u64,
    current_sha256: &str,
    proposed: &LoadedPolicy,
    proposed_sha256: &str,
) -> Result<(), PolicyStoreError> {
    let metadata = proposed.metadata();
    if metadata.policy_id() != current_id {
        return Err(PolicyStoreError::PolicyIdChanged {
            current: current_id.to_owned(),
            proposed: metadata.policy_id().to_owned(),
        });
    }
    if metadata.revision() < current_revision {
        return Err(PolicyStoreError::RevisionWentBackwards {
            current: current_revision,
            proposed: metadata.revision(),
        });
    }
    if metadata.revision() == current_revision && proposed_sha256 != current_sha256 {
        return Err(PolicyStoreError::ContentChangedWithoutRevision {
            revision: current_revision,
        });
    }
    Ok(())
}

fn read_policy(path: &Path) -> Result<(LoadedPolicy, String), PolicyStoreError> {
    let contents = fs::read_to_string(path).map_err(PolicyStoreError::Io)?;
    let policy = PolicyLoader::parse(&contents).map_err(PolicyStoreError::Load)?;
    Ok((policy, sha256_hex(contents.as_bytes())))
}

fn read_history(path: &Path) -> Result<Vec<PolicyChange>, PolicyStoreError> {
    match fs::read_to_string(path) {
        Ok(contents) => contents
            .lines()
            .enumerate()
            .filter(|(_, line)| !line.trim().is_empty())
            .map(|(index, line)| {
                serde_json::from_str(line).map_err(|error| PolicyStoreError::MalformedHistory {
                    line: index + 1,
                    reason: error.to_string(),
                })
            })
            .collect(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(PolicyStoreError::Io(error)),
    }
}
