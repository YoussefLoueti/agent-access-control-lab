use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use agent_access_control_lab::policy::{PolicyStore, PolicyStoreError, ReloadOutcome};

fn policy(id: &str, revision: u64, effect: &str) -> String {
    format!(
        r#"{{ "schema_version": "1.0",
  "metadata": {{ "policy_id": "{id}", "name": "Test", "revision": {revision} }},
  "default_effect": "deny",
  "rules": [ {{ "id": "rule-001", "role": "analyst", "tool": "database", "operation": "read", "effect": "{effect}" }} ] }}"#
    )
}

/// A fresh directory holding policy.json and the history.
struct Lab {
    dir: PathBuf,
}

impl Lab {
    fn new(name: &str) -> Self {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("aacl-policy-{name}-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        Self { dir }
    }

    fn write(&self, contents: &str) {
        fs::write(self.dir.join("policy.json"), contents).unwrap();
    }

    fn open(&self) -> Result<PolicyStore, PolicyStoreError> {
        PolicyStore::open(self.dir.join("policy.json"), self.dir.join("history.jsonl"))
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn startup_records_the_first_revision() {
    let lab = Lab::new("startup");
    lab.write(&policy("p", 1, "allow"));
    let store = lab.open().unwrap();

    let history = store.history().unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].revision, 1);
    assert_eq!(history[0].previous_revision, None);
    assert_eq!(history[0].loaded_by, "startup");
    assert_eq!(history[0].sha256.len(), 64);
}

#[test]
fn reload_applies_a_newer_revision_and_records_it() {
    let lab = Lab::new("newer");
    lab.write(&policy("p", 1, "allow"));
    let store = lab.open().unwrap();
    let before = store.current();

    lab.write(&policy("p", 2, "deny"));
    assert_eq!(store.reload("admin").unwrap(), ReloadOutcome::Reloaded { from: 1, to: 2 });

    assert_eq!(store.current().metadata().revision(), 2);
    assert_eq!(before.metadata().revision(), 1, "in-flight snapshots are untouched");
    let history = store.history().unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!((history[1].revision, history[1].previous_revision), (2, Some(1)));
    assert_eq!(history[1].loaded_by, "admin");
}

#[test]
fn reload_of_an_identical_file_changes_nothing() {
    let lab = Lab::new("same");
    lab.write(&policy("p", 1, "allow"));
    let store = lab.open().unwrap();
    assert_eq!(store.reload("admin").unwrap(), ReloadOutcome::Unchanged { revision: 1 });
    assert_eq!(store.history().unwrap().len(), 1);
}

#[test]
fn a_revision_going_backwards_is_refused_and_the_current_policy_stays() {
    let lab = Lab::new("backwards");
    lab.write(&policy("p", 5, "allow"));
    let store = lab.open().unwrap();

    lab.write(&policy("p", 4, "deny"));
    assert!(matches!(
        store.reload("admin"),
        Err(PolicyStoreError::RevisionWentBackwards { current: 5, proposed: 4 })
    ));
    assert_eq!(store.current().metadata().revision(), 5);
}

#[test]
fn changed_content_without_a_new_revision_is_refused() {
    let lab = Lab::new("bump");
    lab.write(&policy("p", 1, "allow"));
    let store = lab.open().unwrap();

    lab.write(&policy("p", 1, "deny"));
    assert!(matches!(
        store.reload("admin"),
        Err(PolicyStoreError::ContentChangedWithoutRevision { revision: 1 })
    ));
}

#[test]
fn a_different_policy_id_is_refused() {
    let lab = Lab::new("id");
    lab.write(&policy("p", 1, "allow"));
    let store = lab.open().unwrap();

    lab.write(&policy("other", 2, "allow"));
    assert!(matches!(store.reload("admin"), Err(PolicyStoreError::PolicyIdChanged { .. })));
}

#[test]
fn an_invalid_file_keeps_the_last_good_policy() {
    let lab = Lab::new("invalid");
    lab.write(&policy("p", 1, "allow"));
    let store = lab.open().unwrap();

    lab.write("{ not json");
    assert!(matches!(store.reload("admin"), Err(PolicyStoreError::Load(_))));
    assert_eq!(store.current().metadata().revision(), 1);
    assert_eq!(store.history().unwrap().len(), 1);
}

#[test]
fn restarting_on_an_older_revision_is_refused() {
    let lab = Lab::new("rollback");
    lab.write(&policy("p", 1, "allow"));
    let store = lab.open().unwrap();
    lab.write(&policy("p", 2, "deny"));
    store.reload("admin").unwrap();
    drop(store);

    // Someone restores the old file and restarts: the gateway must not start.
    lab.write(&policy("p", 1, "allow"));
    assert!(matches!(
        lab.open(),
        Err(PolicyStoreError::RevisionWentBackwards { current: 2, proposed: 1 })
    ));
}

#[test]
fn restarting_on_the_same_revision_does_not_duplicate_history() {
    let lab = Lab::new("restart");
    lab.write(&policy("p", 1, "allow"));
    drop(lab.open().unwrap());
    let store = lab.open().unwrap();
    assert_eq!(store.history().unwrap().len(), 1);
}
