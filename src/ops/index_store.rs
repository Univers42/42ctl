/* ************************************************************************** */
/*                                                                            */
/*                                                          :::      :::::::: */
/*   index_store.rs                                       :+:      :+:    :+: */
/*                                                        +:+ +:+         +:+ */
/*   By: dlesieur <dev.pro.photo@gmail.com>                +#+  +:+       +#+ */
/*                                                          +#+#+#+#+#+   +#+ */
/*   Created: 2026/11/25 00:00:00 by dlesieur                      #+#    #+# */
/*   Updated: 2026/11/25 00:00:00 by dlesieur               ###   ########.fr */
/*                                                                            */
/* ************************************************************************** */

//! Reading and writing the sealed name index at `__42ctl/s/index`.
//!
//! The index is a normal self-sealed envelope, so the server stores it exactly like a secret:
//! opaque bytes under a reserved path. `ls` reads it to recover the labels of the handles it
//! found; `set` and `rm` update it after the secret itself has moved.
//!
//! An index update is deliberately **not** part of the secret's success. The handle is derived,
//! so a secret whose label failed to record is still readable by name — only `ls` would show the
//! handle until the next write. Failing the command would report a lost secret that is sitting
//! there, which is the wrong thing to be alarmist about; a warning names what actually happened.

use crate::adapters::api::Session;
use crate::adapters::compose::{self, SelfSeal};
use crate::core::nameindex::{NameIndex, INDEX_PATH};
use crate::ops::sync::is_not_found;

/// How many times a raced index write is retried before giving up.
const INDEX_ATTEMPTS: usize = 5;

impl Session {
    /// Load this identity's name index; absent means empty (a fresh vault has no index).
    pub(crate) async fn load_index(&mut self) -> anyhow::Result<NameIndex> {
        match self.fetch_blob(INDEX_PATH).await {
            Ok(bytes) => NameIndex::from_bytes(&bytes),
            Err(error) if is_not_found(&error) => Ok(NameIndex::default()),
            Err(error) => Err(error),
        }
    }

    /// Push `index` at the next revision, absorbing a concurrent writer's entries on a conflict.
    ///
    /// Two machines adding secrets at once should end up with both labels; neither write is
    /// wrong, they simply raced. A lost update here is a missing label, not a missing secret,
    /// which is why the merge is by union rather than last-writer-wins.
    pub(crate) async fn save_index(&mut self, index: &NameIndex) -> anyhow::Result<()> {
        let mut merged = index.clone();
        for _ in 0..INDEX_ATTEMPTS {
            let rev = self.current_version(INDEX_PATH).await?;
            let envelope = compose::self_envelope(
                &self.identity,
                &SelfSeal {
                    owner: &self.principal,
                    path: INDEX_PATH,
                    rev: rev + 1,
                    plaintext: &merged.to_bytes()?,
                },
            )?;
            match self
                .push_blob(INDEX_PATH, envelope, rev, "/vault.v1.Vault/Push")
                .await
            {
                Ok(()) => return Ok(()),
                Err(error) if is_conflict(&error) => {
                    merged.absorb(&self.load_index().await?);
                }
                Err(error) => return Err(error),
            }
        }
        anyhow::bail!("the name index changed under us {INDEX_ATTEMPTS} times; try again")
    }

    /// Record `handle` as `label`, warning (not failing) when the index cannot be written.
    pub(crate) async fn remember(&mut self, handle: &str, label: &str, rev: u64) {
        let index = match self.load_index().await {
            Ok(mut index) => {
                index.upsert(handle, label, rev);
                index
            }
            Err(error) => {
                eprintln!("note: {label} is stored, but its name could not be indexed: {error}");
                return;
            }
        };
        if let Err(error) = self.save_index(&index).await {
            eprintln!("note: {label} is stored, but its name could not be indexed: {error}");
        }
    }

    /// Drop `handle` from the index, warning (not failing) when the index cannot be written.
    pub(crate) async fn forget(&mut self, handle: &str) {
        let mut index = match self.load_index().await {
            Ok(index) => index,
            Err(error) => {
                eprintln!("note: the secret is gone, but its name could not be unindexed: {error}");
                return;
            }
        };
        index.remove(handle);
        if let Err(error) = self.save_index(&index).await {
            eprintln!("note: the secret is gone, but its name could not be unindexed: {error}");
        }
    }
}

/// Whether `error` is the server's optimistic-concurrency refusal (`failed_precondition`).
fn is_conflict(error: &anyhow::Error) -> bool {
    error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<tonic::Status>())
        .any(|status| {
            status.code() == tonic::Code::FailedPrecondition
                && status.message().contains("conflict")
        })
}
