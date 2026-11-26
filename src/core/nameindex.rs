/* ************************************************************************** */
/*                                                                            */
/*                                                          :::      :::::::: */
/*   nameindex.rs                                         :+:      :+:    :+: */
/*                                                        +:+ +:+         +:+ */
/*   By: dlesieur <dev.pro.photo@gmail.com>                +#+  +:+       +#+ */
/*                                                          +#+#+#+#+#+   +#+ */
/*   Created: 2026/11/25 00:00:00 by dlesieur                      #+#    #+# */
/*   Updated: 2026/11/25 00:00:00 by dlesieur               ###   ########.fr */
/*                                                                            */
/* ************************************************************************** */

//! Opaque server handles, and the encrypted index that turns them back into names.
//!
//! The server has to key a row by something. When that something is the path the user typed,
//! the vault's *contents* are secret and its *names* are not: `secrets.path` holds
//! `prod/stripe` in the clear. So a write now addresses an opaque handle instead — a UUIDv5
//! of `(owner, path)` under the same namespace `derived secret ids` use — and the name the
//! user knows the secret by lives only in [`NameIndex`], which is sealed to this identity
//! before it is pushed. The server ends up holding a row it cannot name.
//!
//! The handle is derived, not stored, so `get` works on a machine that has never seen the
//! index. The index exists for `ls`, which cannot ask the server "what did I call this?".
//!
//! `__42ctl/s/index` is the index itself. It is a reserved path like the project manifests and
//! chunk lists, which is also why `is_internal` says so: `ls` must not offer it as a secret.

use serde::{Deserialize, Serialize};

/// The reserved first segment every 42ctl-owned path shares.
pub const RESERVED_PREFIX: &str = crate::core::projpath::RESERVED_PREFIX;

/// The prefix of a personal-secret handle.
pub const SECRET_HANDLES: &str = "__42ctl/s/";

/// The prefix of an environment-secret handle.
pub const ENV_HANDLES: &str = "__42ctl/e/";

/// Where the encrypted name index lives. One per owner namespace, so no project id is needed.
pub const INDEX_PATH: &str = "__42ctl/s/index";

/// The opaque handle for a personal secret.
///
/// A UUIDv5 over `(principal, path)`: stable across machines and runs (so `get` needs nothing
/// but the name), unique per owner, and unrelated to the bytes of the name it stands for.
pub fn secret_handle(principal: &str, path: &str) -> String {
    format!(
        "{SECRET_HANDLES}{}",
        crate::adapters::derive::secret_id(principal, path)
    )
}

/// The opaque handle for an environment secret, keyed by its scope owner.
pub fn env_handle(owner: &str, path: &str) -> String {
    format!(
        "{ENV_HANDLES}{}",
        crate::adapters::derive::secret_id(owner, path)
    )
}

/// Whether `path` is a personal-secret handle.
pub fn is_secret_handle(path: &str) -> bool {
    path.starts_with(SECRET_HANDLES)
}

/// Whether `path` is one of 42ctl's own records (a manifest, chunk list, note, tree blob,
/// private file, or the name index) rather than a secret somebody stored.
///
/// The secret handles live under the same reserved prefix, so this cannot be "starts with
/// `__42ctl`" any more — that would hide every secret from `ls` and refuse to delete it.
pub fn is_internal(path: &str) -> bool {
    // The index lives under the handle prefix, so it has to be named before the handle rule
    // can claim it: `__42ctl/s/index` is 42ctl's record, not a secret called `index`.
    if path == INDEX_PATH {
        return true;
    }
    path.starts_with(&format!("{RESERVED_PREFIX}/")) && !is_secret_handle(path)
}

/// One labelled handle: the name the user knows the secret by, and its last seen revision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Label {
    pub handle: String,
    pub label: String,
    pub rev: u64,
}

/// The encrypted name index: every handle this identity has written, with its label.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NameIndex {
    pub entries: Vec<Label>,
}

impl NameIndex {
    /// Record `handle` as `label` at `rev`, replacing any earlier entry for the handle.
    pub fn upsert(&mut self, handle: &str, label: &str, rev: u64) {
        self.entries.retain(|entry| entry.handle != handle);
        self.entries.push(Label {
            handle: handle.to_string(),
            label: label.to_string(),
            rev,
        });
        self.sort();
    }

    /// Drop `handle` from the index, when it is there.
    pub fn remove(&mut self, handle: &str) {
        self.entries.retain(|entry| entry.handle != handle);
    }

    /// The label for `handle`, if this identity ever recorded one.
    pub fn label_of(&self, handle: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|entry| entry.handle == handle)
            .map(|entry| entry.label.as_str())
    }

    /// Take every entry of `other` this index does not have yet, keeping our own for a shared
    /// handle. Used when an index write loses a race: the other writer's labels are new
    /// secrets, not a contradiction, so both survive.
    pub fn absorb(&mut self, other: &NameIndex) {
        for entry in &other.entries {
            if self.label_of(&entry.handle).is_none() {
                self.entries.push(entry.clone());
            }
        }
        self.sort();
    }

    /// Serialize for sealing. Labels are not secrets, but they are the user's business, so the
    /// blob is sealed like any other before it reaches the server.
    pub fn to_bytes(&self) -> anyhow::Result<Vec<u8>> {
        Ok(serde_json::to_vec(self)?)
    }

    /// Parse a decrypted index blob.
    pub fn from_bytes(bytes: &[u8]) -> anyhow::Result<Self> {
        Ok(serde_json::from_slice(bytes)?)
    }

    /// Keep a stable order, so the sealed bytes are deterministic for the same content.
    fn sort(&mut self) {
        self.entries.sort_by(|a, b| a.label.cmp(&b.label));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_handle_reveals_nothing_and_is_stable() {
        let one = secret_handle("principal", "prod/stripe");
        assert_eq!(one, secret_handle("principal", "prod/stripe"));
        assert!(is_secret_handle(&one));
        assert!(
            !one.contains("stripe"),
            "the handle must not carry the name"
        );
        assert_ne!(one, secret_handle("principal", "prod/other"));
        assert_ne!(one, secret_handle("another", "prod/stripe"));
    }

    /// The handle is what `ls` has to recognise: it is not an internal record, and every
    /// genuinely internal kind still is.
    #[test]
    fn secret_handles_are_not_internal_records() {
        assert!(!is_internal(&secret_handle("p", "a/b")));
        for internal in [
            "__42ctl/m/project",
            "__42ctl/nb/project/8ce9",
            "__42ctl/b/p/id",
            "__42ctl/f/id",
            "__42ctl/p/me/tree",
            INDEX_PATH,
        ] {
            assert!(is_internal(internal), "{internal} must stay internal");
        }
        assert!(!is_internal("app/DB_URL"));
        assert!(!is_internal("__42ctl"));
    }

    #[test]
    fn the_index_round_trips_and_remembers() {
        let mut index = NameIndex::default();
        index.upsert("h1", "prod/stripe", 2);
        index.upsert("h2", "app/db", 1);
        index.upsert("h1", "prod/stripe", 3);
        assert_eq!(
            index.entries.len(),
            2,
            "an upsert replaces, never duplicates"
        );
        assert_eq!(index.label_of("h1"), Some("prod/stripe"));
        assert_eq!(
            index
                .entries
                .iter()
                .find(|e| e.handle == "h1")
                .map(|e| e.rev),
            Some(3)
        );
        let back = NameIndex::from_bytes(&index.to_bytes().expect("bytes")).expect("parse");
        assert_eq!(back, index);
        index.remove("h1");
        assert_eq!(index.label_of("h1"), None);
    }

    /// A raced index write keeps both writers' labels.
    #[test]
    fn absorbing_another_writer_keeps_both() {
        let mut mine = NameIndex::default();
        mine.upsert("a", "alpha", 1);
        let mut theirs = NameIndex::default();
        theirs.upsert("b", "beta", 1);
        mine.absorb(&theirs);
        assert_eq!(mine.label_of("a"), Some("alpha"));
        assert_eq!(mine.label_of("b"), Some("beta"));
    }
}
