//! Test helpers shared by integration tests.

use agent_access_control_lab::digest::sha256_hex;
use agent_access_control_lab::identity::{CredentialError, CredentialStore};

/// Replaces every `"token": "<plain>"` with `"token_sha256": "<hash>"`, so
/// fixtures stay readable while the store only ever sees hashes.
pub fn hashed(json: &str) -> String {
    const KEY: &str = "\"token\": \"";
    let mut out = String::new();
    let mut rest = json;
    while let Some(start) = rest.find(KEY) {
        out.push_str(&rest[..start]);
        let after = &rest[start + KEY.len()..];
        let end = after.find('"').expect("unterminated token in fixture");
        out.push_str(&format!("\"token_sha256\": \"{}\"", sha256_hex(after[..end].as_bytes())));
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

/// Parses a fixture written with plaintext tokens.
pub fn parse(json: &str) -> Result<CredentialStore, CredentialError> {
    CredentialStore::parse(&hashed(json))
}
