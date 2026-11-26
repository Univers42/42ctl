/* ************************************************************************** */
/*                                                                            */
/*                                                          :::      :::::::: */
/*   pins.rs                                              :+:      :+:    :+: */
/*                                                        +:+ +:+         +:+ */
/*   By: dlesieur <dev.pro.photo@gmail.com>                +#+  +:+       +#+ */
/*                                                          +#+#+#+#+#+ */
/*   Created: 2026/11/25 00:00:00 by dlesieur                      #+#    #+# */
/*   Updated: 2026/11/25 00:00:00 by dlesieur               ###   ########.fr */
/*                                                                            */
/* ************************************************************************** */

//! What this machine has already seen, so a server cannot answer "latest" with an older
//! revision.
//!
//! Every other anti-rollback check in the tree is stateless: the label the transport attaches
//! must equal the revision signed inside the envelope, and a read that NAMES a revision passes
//! it as `min_rev`. Both are real, and both are blind to the case that matters most — a bare
//! latest read, where the client has no revision to expect and the server is free to serve
//! revision 2 of a secret that is at 9. Nothing is forged, every signature verifies, and the
//! user reads an old value believing it is current.
//!
//! There is no way to see that from the server's answer alone. It is visible only against
//! local state, so this module keeps it: the highest revision this machine has accepted for a
//! handle, and the author key it first saw there.
//!
//! Three rules, and each one exists because of a way the naive version is wrong:
//!
//! * A revision BELOW the pin is refused. That is the rollback.
//! * A revision AT OR ABOVE it is accepted and raises the pin. Two machines writing at once
//!   only ever move it up, and a machine that has not seen the newest revision simply learns it.
//! * A handle this machine DELETED may go backwards exactly once. `rm` removes the rows, so the
//!   next write legitimately starts at revision 1 — without this exception every
//!   delete-then-recreate would look like an attack. The exception is local, written at the
//!   moment the server confirmed the tombstone, and no server can set it.
//!
//! The residual, stated rather than hidden: after a local `rm`, this machine will accept one
//! lower revision for that handle, so a server that reacts to the delete by serving the old
//! revision instead of the new write is believed once. The window closes on the next accepted
//! read, which raises the pin again.
//!
//! `FT_ACCEPT_ROLLBACK=1` overrides a refusal, names it on stderr, and lowers the pin. It
//! exists because a RESTORE — putting a backup back on the server — is a legitimate rollback
//! that no client can tell from an attack. Restores are rare and deliberate; a silent one is
//! not worth supporting.
//!
//! What the pin does NOT cover: a server that rewinds before this machine's first read (there
//! is nothing to compare against), and a read of an explicit older revision, which is asking
//! for history and is allowed to be old.

use crate::adapters::api::Session;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// The namespace a secret shared TO this identity lands in (written by the sharer, not by us).
const SHARED_PREFIX: &str = "shared/";

/// Set to `1` to accept a revision below this machine's pin (a restore, not an attack).
pub const ACCEPT_ROLLBACK: &str = "FT_ACCEPT_ROLLBACK";

/// Set to `1` to accept a changed author key for a shared secret.
pub const ACCEPT_NEW_AUTHOR: &str = "FT_ACCEPT_NEW_AUTHOR";

/// What this machine knows about one handle.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// The highest revision accepted here. `0` means "nothing seen yet".
    #[serde(default)]
    pub seen: u64,
    /// Set at `rm`: the next write for this handle may start below the pin, once.
    #[serde(default)]
    pub released: bool,
    /// The author key first seen for a shared secret, hex. `None` until the first read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
}

/// The whole pin book: principal → handle → entry. One file per machine, so several identities
/// on one account stay apart.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinBook {
    #[serde(default)]
    pub principals: BTreeMap<String, BTreeMap<String, Entry>>,
}

impl PinBook {
    /// Refuse `served` when it is below the pin, then record it.
    ///
    /// `accept_rollback` is passed in rather than read here so the policy can be tested
    /// without touching process environment.
    pub fn check(
        &mut self,
        principal: &str,
        handle: &str,
        served: u64,
        accept_rollback: bool,
    ) -> anyhow::Result<()> {
        let entry = self.entry(principal, handle);
        if entry.released {
            // Our own delete, confirmed by the server, is the one legitimate reason for a
            // revision to go backwards: there are no rows left, so the next write starts at 1.
            entry.released = false;
            entry.seen = served;
            return Ok(());
        }
        if served < entry.seen {
            let pinned = entry.seen;
            if !accept_rollback {
                anyhow::bail!(
                    "the server answered revision {served} for {handle}, but this machine has \
                     already read revision {pinned} — refusing what looks like a rollback. Two \
                     things produce this without an attack: a restore of the server's state, and a \
                     delete performed on ANOTHER machine (that delete restarts this secret at \
                     revision 1). If it is one of those, re-run with {ACCEPT_ROLLBACK}=1."
                );
            }
            eprintln!(
                "warning: {handle} went back from revision {pinned} to {served}; accepting it \
                 because {ACCEPT_ROLLBACK} is set"
            );
            entry.seen = served;
            return Ok(());
        }
        entry.seen = served;
        Ok(())
    }

    /// Record a revision this machine produced or read explicitly, without the floor check.
    ///
    /// Used after a push (the revision is new, so it can only raise the pin) and for a read of
    /// an older revision the caller asked for by number.
    pub fn record(&mut self, principal: &str, handle: &str, rev: u64) {
        let entry = self.entry(principal, handle);
        entry.seen = entry.seen.max(rev);
    }

    /// Mark `handle` as deleted by this machine, so one lower revision is expected next.
    pub fn release(&mut self, principal: &str, handle: &str) {
        self.entry(principal, handle).released = true;
    }

    /// Pin the author key of a SHARED secret on first read, and refuse a later change.
    ///
    /// Personal secrets do not go through this: their author must be the caller's own key,
    /// which is known locally, so there is nothing to trust on first use (see
    /// `Session::check_own_author`).
    pub fn check_author(
        &mut self,
        principal: &str,
        handle: &str,
        author_hex: &str,
        accept_change: bool,
    ) -> anyhow::Result<()> {
        let entry = self.entry(principal, handle);
        match entry.author.clone() {
            None => {
                entry.author = Some(author_hex.to_string());
                Ok(())
            }
            Some(pinned) if pinned == author_hex => Ok(()),
            Some(pinned) => {
                if !accept_change {
                    anyhow::bail!(
                        "the author key for {handle} changed: this machine pinned {pinned}, the \
                         server now offers {author_hex}. A re-share by somebody else looks \
                         exactly like this; so does a substitution. Re-run with \
                         {ACCEPT_NEW_AUTHOR}=1 once you know which it is."
                    );
                }
                eprintln!(
                    "warning: the author key for {handle} changed from {pinned} to {author_hex}; \
                     accepting it because {ACCEPT_NEW_AUTHOR} is set"
                );
                entry.author = Some(author_hex.to_string());
                Ok(())
            }
        }
    }

    /// The entry for `(principal, handle)`, created empty if this is the first sight of it.
    fn entry(&mut self, principal: &str, handle: &str) -> &mut Entry {
        self.principals
            .entry(principal.to_string())
            .or_default()
            .entry(handle.to_string())
            .or_default()
    }

    /// Read the book. A missing file is an empty book — the first run on a machine has no
    /// pins, and inventing them from the server would defeat the point.
    pub fn load() -> anyhow::Result<Self> {
        match std::fs::read(path()?) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|error| {
                anyhow::anyhow!(
                    "the revision pins at {} are unreadable ({error}). They are this machine's \
                     record of what it has already read; delete the file to re-adopt whatever \
                     the server says now, which forfeits the rollback check until it rebuilds.",
                    path().map(|p| p.display().to_string()).unwrap_or_default()
                )
            }),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error.into()),
        }
    }

    /// Persist the book, owner-readable only. Failure is reported by the caller as a note:
    /// losing a pin loses protection, and it does not lose the secret.
    pub fn save(&self) -> anyhow::Result<()> {
        crate::adapters::privatefile::write(&path()?, &serde_json::to_vec_pretty(self)?)
    }

    /// Whether a rollback override is set for this process.
    pub fn accept_rollback() -> bool {
        flag(ACCEPT_ROLLBACK)
    }

    /// Whether a changed-author override is set for this process.
    pub fn accept_new_author() -> bool {
        flag(ACCEPT_NEW_AUTHOR)
    }
}

/// Session glue: the pin book is read, applied and written in one place per call site, so no
/// caller can check without recording, or record without a chance to refuse.
impl Session {
    /// Refuse a LATEST answer below this machine's pin, then record it.
    ///
    /// Latest only: a read that names an older revision is asking for history, which is
    /// allowed to be old.
    pub(crate) fn check_latest(&self, handle: &str, served: u64) -> anyhow::Result<()> {
        let mut book = PinBook::load()?;
        book.check(&self.principal, handle, served, PinBook::accept_rollback())?;
        note_if_unsaved(&book);
        Ok(())
    }

    /// Record a revision this machine produced or asked for by number.
    pub(crate) fn record_revision(&self, handle: &str, rev: u64) {
        match PinBook::load() {
            Ok(mut book) => {
                book.record(&self.principal, handle, rev);
                note_if_unsaved(&book);
            }
            Err(error) => eprintln!(
                "note: revision {rev} of {handle} was not recorded locally ({error}); a later \
                 rollback of it would go unnoticed here"
            ),
        }
    }

    /// Mark a handle this machine just deleted, so its next revision may restart below the pin.
    pub(crate) fn release_handle(&self, handle: &str) {
        match PinBook::load() {
            Ok(mut book) => {
                book.release(&self.principal, handle);
                note_if_unsaved(&book);
            }
            Err(error) => eprintln!("note: the delete of {handle} was not recorded: {error}"),
        }
    }

    /// Require the author of a blob in this identity's OWN namespace to be this identity.
    ///
    /// No first-use trust is involved: the caller's own author key is known locally, so a
    /// server substituting a key it chose is caught on the very first fetch. A SHARED secret is
    /// somebody else's by construction, so there the author is pinned on first read instead and
    /// a change is refused.
    pub(crate) fn check_author(&self, handle: &str, author_pubkey: &[u8]) -> anyhow::Result<()> {
        if !handle.starts_with(SHARED_PREFIX) {
            return crate::adapters::decrypt::require_own_author(&self.identity, author_pubkey);
        }
        let mut book = PinBook::load()?;
        book.check_author(
            &self.principal,
            handle,
            &hex::encode(author_pubkey),
            PinBook::accept_new_author(),
        )?;
        note_if_unsaved(&book);
        Ok(())
    }
}

/// Warn, rather than fail, when a pin could not be written.
///
/// Losing a pin loses a check and does not lose the secret; failing the command would report
/// the secret as broken when it is sitting there readable.
fn note_if_unsaved(book: &PinBook) {
    if let Err(error) = book.save() {
        eprintln!(
            "note: this machine's revision pins could not be saved ({error}); a rollback of a \
             secret read in this run would go unnoticed"
        );
    }
}

/// Whether the named override is set to `1`.
fn flag(name: &str) -> bool {
    matches!(std::env::var(name).as_deref(), Ok("1"))
}

/// The pin file: beside the keystore and the contract, so one config or `FT_CONFIG` isolates
/// it. It holds handles and revisions, never a secret or a name.
fn path() -> anyhow::Result<PathBuf> {
    Ok(crate::adapters::creds::token_dir().join("revisions.json"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The rollback itself: a lower revision than this machine has already read.
    #[test]
    fn a_revision_below_the_pin_is_refused() {
        let mut book = PinBook::default();
        book.check("p", "h", 9, false).expect("first read");
        let error = book
            .check("p", "h", 2, false)
            .expect_err("revision 2 must be refused after 9");
        assert!(error.to_string().contains("rollback"), "{error}");
    }

    /// The positive control: a higher revision is accepted and raises the pin. Without this,
    /// a checker that refused everything would satisfy the test above.
    #[test]
    fn a_higher_revision_is_accepted_and_raises_the_pin() {
        let mut book = PinBook::default();
        book.check("p", "h", 2, false).expect("first read");
        book.check("p", "h", 9, false).expect("a newer revision");
        assert_eq!(book.principals["p"]["h"].seen, 9);
        book.check("p", "h", 9, false).expect("the same revision");
        assert!(book.check("p", "h", 8, false).is_err());
    }

    /// `rm` then `set` is not an attack: the deleted handle may restart below the pin, once.
    #[test]
    fn a_deleted_handle_may_restart_once() {
        let mut book = PinBook::default();
        book.check("p", "h", 7, false).expect("read");
        book.release("p", "h");
        book.check("p", "h", 0, false)
            .expect("the head after our own delete");
        assert!(
            !book.principals["p"]["h"].released,
            "the exception is used up"
        );
        book.record("p", "h", 1);
        let error = book
            .check("p", "h", 0, false)
            .expect_err("a second backwards step must be refused");
        assert!(error.to_string().contains("rollback"), "{error}");
    }

    /// The override accepts the restore and lowers the pin, so the next read compares against
    /// what was actually accepted rather than refusing forever.
    #[test]
    fn the_override_accepts_a_restore_and_moves_the_pin() {
        let mut book = PinBook::default();
        book.check("p", "h", 9, false).expect("read");
        book.check("p", "h", 4, true).expect("restore accepted");
        assert_eq!(book.principals["p"]["h"].seen, 4);
        book.check("p", "h", 5, false).expect("forward again");
    }

    /// Two identities on one machine keep separate floors for the same handle.
    #[test]
    fn pins_are_per_principal() {
        let mut book = PinBook::default();
        book.check("one", "h", 5, false).expect("one");
        book.check("two", "h", 1, false)
            .expect("two, its own floor");
        assert!(book.check("one", "h", 1, false).is_err());
    }

    /// A shared secret's author is pinned on first read; a change is refused, an explicit
    /// override accepts it.
    #[test]
    fn a_changed_author_is_refused_until_said_so() {
        let mut book = PinBook::default();
        book.check_author("p", "shared/x", "aa", false)
            .expect("pin");
        book.check_author("p", "shared/x", "aa", false)
            .expect("same");
        assert!(book.check_author("p", "shared/x", "bb", false).is_err());
        book.check_author("p", "shared/x", "bb", true)
            .expect("override");
        book.check_author("p", "shared/x", "bb", false)
            .expect("the new key is the pin now");
    }

    /// The file round-trips, and the shape is stable enough to read after an upgrade.
    #[test]
    fn the_book_round_trips() {
        let mut book = PinBook::default();
        book.check("p", "__42ctl/s/abc", 3, false).expect("check");
        book.release("p", "__42ctl/s/abc");
        book.check_author("p", "shared/q", "ff", false)
            .expect("author");
        let text = serde_json::to_vec(&book).expect("bytes");
        let back: PinBook = serde_json::from_slice(&text).expect("parse");
        assert_eq!(back, book);
    }
}
