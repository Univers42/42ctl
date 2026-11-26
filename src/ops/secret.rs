/* ************************************************************************** */
/*                                                                            */
/*                                                          :::      :::::::: */
/*   secret.rs                                            :+:      :+:    :+: */
/*                                                        +:+ +:+         +:+ */
/*   By: dlesieur <dev.pro.photo@gmail.com>                +#+  +:+       +#+ */
/*                                                          +#+#+#+#+#+   +#+ */
/*   Created: 2026/06/19 00:00:00 by dlesieur                      #+#    #+# */
/*   Updated: 2026/11/25 00:00:00 by dlesieur               ###   ########.fr */
/*                                                                            */
/* ************************************************************************** */

//! `set` and `get` (plus the shared `current_version`/`fetch_open` helpers). `set` seals the
//! plaintext locally for the caller and pushes the opaque envelope with optimistic concurrency
//! (expected_prev = current head). `get` fetches the envelope and decrypts it locally — the
//! server sees neither plaintext nor a DEK at any point.
//!
//! The **name** is the other half. A secret is stored under an opaque handle
//! (`__42ctl/s/<uuidv5 of principal:path>`), so `secrets.path` never holds `prod/stripe`; the
//! readable label is sealed into the name index instead ([`super::index_store`]). `get` needs
//! nothing but the label because the handle is derived from it.
//!
//! Secrets written before handles existed live under their plaintext name. Reads fall back to
//! that name — while saying so on stderr — and every write moves a path to its handle, so the
//! leak only ever shrinks.

use crate::adapters::api::Session;
use crate::adapters::compose::{self, SelfSeal};
use crate::adapters::{decrypt, derive};
use crate::core::nameindex::{self, is_secret_handle, secret_handle};
use crate::ops::sync::is_not_found;
use crate::ui;
use tonic::Request;
use vault42_proto::vault::v1::{GetRequest, PushRequest};
use zeroize::Zeroizing;

impl Session {
    /// The server-side path for a user-named secret.
    ///
    /// A plain name becomes an opaque handle. A path that is already a location — a share in
    /// another owner's namespace, or one of 42ctl's own records — is used verbatim, because it
    /// is not a name this identity owns and re-hashing it would make it unreachable.
    pub(crate) fn wire_path(&self, path: &str) -> String {
        let reserved = format!("{}/", nameindex::RESERVED_PREFIX);
        if path.starts_with("shared/") || path.starts_with(&reserved) {
            path.to_string()
        } else {
            secret_handle(&self.principal, path)
        }
    }

    /// Seal `plaintext` for this identity and push it at the next version of `path`'s handle.
    pub async fn cmd_set(
        &mut self,
        path: &str,
        plaintext: Zeroizing<Vec<u8>>,
    ) -> anyhow::Result<()> {
        let wire = self.wire_path(path);
        let current = self.current_version(&wire).await?;
        let envelope = compose::self_envelope(
            &self.identity,
            &SelfSeal {
                owner: &self.principal,
                path: &wire,
                rev: current + 1,
                plaintext: plaintext.as_slice(),
            },
        )?;
        let mut request = Request::new(PushRequest {
            path: wire.clone(),
            envelope,
            expected_prev_rev: current,
        });
        self.authorize(&mut request, "/vault.v1.Vault/Push")?;
        let version = self.client.push(request).await?.into_inner().version;
        self.record_revision(&wire, version);
        self.remember(&wire, path, version).await;
        ui::success(&format!("pushed {path} (v{version})"));
        Ok(())
    }

    /// Fetch and locally decrypt a secret version (`0` ⇒ latest) to stdout.
    ///
    /// A missing handle falls back to the plaintext path once, for a secret an older client
    /// wrote; the note on stderr is the difference between a migration path and a silent
    /// continuation of the leak.
    pub async fn cmd_get(&mut self, path: &str, version: u64) -> anyhow::Result<()> {
        let wire = self.wire_path(path);
        let plaintext = match self.fetch_open(&wire, version).await {
            Ok(plaintext) => plaintext,
            Err(error) if is_secret_handle(&wire) && version == 0 && is_not_found(&error) => {
                let plaintext = self.fetch_open(path, 0).await?;
                eprintln!(
                    "note: {path} was stored by an older client under its plaintext name, which \
                     the server can see. Re-run `42ctl vault set {path}` to move it to an opaque \
                     handle."
                );
                plaintext
            }
            Err(error) => return Err(error),
        };
        use std::io::Write;
        std::io::stdout().write_all(&plaintext)?;
        Ok(())
    }

    /// The current head version for the server-side `path`, or 0 if it does not exist yet.
    ///
    /// Takes a wire path, not a label: callers in this module pass a handle, and the project
    /// machinery passes its own opaque paths.
    pub(crate) async fn current_version(&mut self, path: &str) -> anyhow::Result<u64> {
        let mut request = Request::new(GetRequest {
            path: path.to_string(),
            version: 0,
        });
        self.authorize(&mut request, "/vault.v1.Vault/Get")?;
        match self.client.get(request).await {
            Ok(resp) => {
                let head = resp.into_inner().version;
                // A write is built on the head the server reports, so a rewound head would let
                // this machine append an old revision over a newer one. Same floor as a read.
                self.check_latest(path, head)?;
                Ok(head)
            }
            Err(status) if status.code() == tonic::Code::NotFound => Ok(0),
            Err(status) => Err(status.into()),
        }
    }

    /// Fetch and locally decrypt the caller's own copy of `path` (shared with `share`/`rotate`).
    pub(crate) async fn fetch_plaintext(
        &mut self,
        path: &str,
    ) -> anyhow::Result<Zeroizing<Vec<u8>>> {
        let wire = self.wire_path(path);
        self.fetch_open(&wire, 0).await
    }

    /// Fetch and locally decrypt one version of `path` (`0` ⇒ latest), by label.
    ///
    /// The label is resolved to its handle first, so collection walks history without ever
    /// sending a name. The read scope pins the derived secret id and — when a revision is
    /// named — that revision as the floor, and the response label is checked against the
    /// envelope's signed `rev` inside `decrypt::open_envelope`.
    pub(crate) async fn fetch_version(
        &mut self,
        path: &str,
        version: u64,
    ) -> anyhow::Result<Zeroizing<Vec<u8>>> {
        let wire = self.wire_path(path);
        self.fetch_open(&wire, version).await
    }

    /// Open one revision of a server-side path, binding the read to that exact secret id.
    pub(crate) async fn fetch_open(
        &mut self,
        path: &str,
        version: u64,
    ) -> anyhow::Result<Zeroizing<Vec<u8>>> {
        let expected = derive::secret_id(&self.principal, path);
        let mut request = Request::new(GetRequest {
            path: path.to_string(),
            version,
        });
        self.authorize(&mut request, "/vault.v1.Vault/Get")?;
        let resp = self.client.get(request).await?.into_inner();
        // Local state, applied before decryption: the author must be who this namespace says,
        // and a bare latest answer must not be older than what this machine has read.
        self.check_author(path, &resp.author_pubkey)?;
        if version == 0 {
            self.check_latest(path, resp.version)?;
        } else {
            self.record_revision(path, resp.version);
        }
        decrypt::open_envelope(&self.identity, &resp, &expected, version)
    }
}
