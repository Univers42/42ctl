/* ************************************************************************** */
/*                                                                            */
/*                                                          :::      :::::::: */
/*   manage.rs                                            :+:      :+:    :+: */
/*                                                        +:+ +:+         +:+ */
/*   By: dlesieur <dev.pro.photo@gmail.com>                +#+  +:+       +#+ */
/*                                                          +#+#+#+#+#+   +#+ */
/*   Created: 2026/06/19 00:00:00 by dlesieur                      #+#    #+# */
/*   Updated: 2026/11/25 00:00:00 by dlesieur               ###   ########.fr */
/*                                                                            */
/* ************************************************************************** */

//! `ls`, `rm`, and `rotate`. Listing and removal are owner-scoped by the server to the
//! calling identity; `rotate` re-seals a secret under a fresh DEK and pushes it at the
//! next version. All of it is signed + contract-bound and, for rotate, sealed locally.
//!
//! The store only knows handles, so `ls` reads the sealed name index to show the labels the
//! user typed. Two views exist and they are deliberately different: the default is *named*
//! (labels), and `db ls` is *record-level* (raw server rows), which is what an operator needs
//! when a label is missing or the server's view is the question.

use crate::adapters::api::Session;
use crate::adapters::compose::{self, SelfSeal};
use crate::cmd::bulk;
use crate::core::nameindex::{self, is_secret_handle};
use crate::ui;
use tonic::Request;
use vault42_proto::vault::v1::{LsRequest, PushRequest, RmRequest};

/// One row of the named view. `label` is what the user typed; the opaque handle it resolves
/// to is re-derived by whoever needs to fetch it, so it is not carried around.
pub(crate) struct Labelled {
    pub label: String,
    pub version: u64,
    pub updated_at: i64,
}

impl Session {
    /// The caller's secrets under `prefix`, named through the sealed index.
    ///
    /// The server can only filter by the (opaque) path, so the prefix is applied here, to the
    /// label. A handle with no label — written before the index existed, or by a client that
    /// could not write it — keeps its handle as the label rather than disappearing: a secret
    /// nobody can name is still a secret, and hiding it would be the worse failure.
    pub(crate) async fn labelled(&mut self, prefix: &str) -> anyhow::Result<Vec<Labelled>> {
        let mut request = Request::new(LsRequest {
            prefix: String::new(),
        });
        self.authorize(&mut request, "/vault.v1.Vault/Ls")?;
        let listed = self.client.ls(request).await?.into_inner().secrets;
        let index = self.load_index().await.unwrap_or_default();
        let mut out: Vec<Labelled> = listed
            .into_iter()
            .filter(|secret| !is_own_record(&secret.path))
            .map(|secret| Labelled {
                label: index
                    .label_of(&secret.path)
                    .unwrap_or(&secret.path)
                    .to_string(),
                version: secret.version,
                updated_at: secret.updated_at,
            })
            .filter(|row| row.label.starts_with(prefix))
            .collect();
        out.sort_by(|a, b| a.label.cmp(&b.label));
        Ok(out)
    }

    /// List the caller's secrets: `Path Version Updated`. The default view is the labels; `all`
    /// is the record-level view (`vault ls --all`, and always for `db ls`): every row the owner
    /// has, 42ctl's own records included.
    ///
    /// Both views name their rows through the sealed index, and both filter the prefix on the
    /// LABEL. The server can only filter on the stored path, which is an opaque handle, so a
    /// server-side prefix would match nothing a user typed — and it would hide the labelled
    /// rows while still returning the unlabelled ones, which is the wrong half.
    ///
    /// `--format`/`--filter` take precedence. Without them a pipe still gets the historical
    /// tab-separated `path version updated_at` lines, so scripts written against that keep
    /// working, and an empty vault on a terminal still gets its hint.
    pub async fn cmd_ls(
        &mut self,
        scope: (&str, bool),
        shape: ui::Shape<'_>,
    ) -> anyhow::Result<()> {
        let (prefix, all) = scope;
        let mut rows: Vec<Labelled> = if all {
            let mut request = Request::new(LsRequest {
                prefix: String::new(),
            });
            self.authorize(&mut request, "/vault.v1.Vault/Ls")?;
            let listed = self.client.ls(request).await?.into_inner().secrets;
            // A handle is not a name. Resolve the ones the index knows and keep the handle for
            // the rest: an own record (a manifest, the index itself) has no label, and a secret
            // whose index write was lost still has to be visible rather than vanish.
            let index = self.load_index().await.unwrap_or_default();
            listed
                .into_iter()
                .map(|secret| Labelled {
                    label: index
                        .label_of(&secret.path)
                        .unwrap_or(&secret.path)
                        .to_string(),
                    version: secret.version,
                    updated_at: secret.updated_at,
                })
                .filter(|row| row.label.starts_with(prefix))
                .collect()
        } else {
            self.labelled(prefix).await?
        };
        rows.sort_by(|a, b| a.label.cmp(&b.label));
        let unshaped = shape.is_default();
        if unshaped && !ui::styled() {
            for row in &rows {
                println!("{}\t{}\t{}", row.label, row.version, row.updated_at);
            }
            return Ok(());
        }
        if unshaped && rows.is_empty() {
            println!(
                "{}",
                ui::dim("no secrets yet — add one with `42ctl vault set <path>`")
            );
            return Ok(());
        }
        let rows = rows
            .iter()
            .map(|row| {
                serde_json::json!({
                    "Path": row.label, "Version": row.version, "Updated": ui::reltime(row.updated_at),
                })
            })
            .collect();
        ui::render(&["Path", "Version", "Updated"], rows, shape)
    }

    /// Remove every version of each path, continuing past one that fails.
    pub async fn cmd_rm(&mut self, paths: &[String]) -> anyhow::Result<()> {
        let attempt = bulk::targets(paths);
        let mut failed = Vec::new();
        for path in &attempt {
            if let Err(error) = self.rm_one(path).await {
                bulk::failure(path, &error);
                failed.push(path.clone());
            }
        }
        bulk::report(&failed, attempt.len())
    }

    /// Remove every version of one `path`: the opaque handle, and any copy an older client left
    /// under the plaintext name. A path that is not there is reported, not an error: the vault
    /// holds nothing under it either way, which is what the caller asked for.
    async fn rm_one(&mut self, path: &str) -> anyhow::Result<()> {
        if is_own_record(path) {
            anyhow::bail!(
                "this is 42ctl's own record (a note, a push's manifest, chunk list or the name \
                 index) — removing it loses what it holds; `42ctl note rm` removes a note"
            );
        }
        let wire = self.wire_path(path);
        let mut targets = vec![wire.clone()];
        if wire != path {
            targets.push(path.to_string());
        }
        let mut removed = false;
        for target in &targets {
            let mut request = Request::new(RmRequest {
                path: target.clone(),
                version: 0,
            });
            self.authorize(&mut request, "/vault.v1.Vault/Rm")?;
            if self.client.rm(request).await?.into_inner().tombstoned {
                // The rows are gone, so the next write legitimately restarts at revision 1.
                // Recording the delete is what keeps that from looking like a rollback.
                self.release_handle(target);
                removed = true;
            }
        }
        if is_secret_handle(&wire) {
            self.forget(&wire).await;
        }
        if removed {
            ui::success(&format!("removed {path}"));
        } else {
            println!("{}", ui::warn(&format!("{path}: not found")));
        }
        Ok(())
    }

    /// Re-seal the secret at `path` under a fresh DEK and push it at the next version.
    pub async fn cmd_rotate(&mut self, path: &str) -> anyhow::Result<()> {
        let wire = self.wire_path(path);
        let current = self.current_version(&wire).await?;
        if current == 0 {
            anyhow::bail!(
                "no secret at {path} to rotate — if it was written by an older client under its \
                 plaintext name, re-run `42ctl vault set {path}` first"
            );
        }
        let plaintext = self.fetch_plaintext(path).await?;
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
        self.authorize(&mut request, "/vault.v1.Vault/Rotate")?;
        let version = self.client.rotate(request).await?.into_inner().version;
        self.remember(&wire, path, version).await;
        ui::success(&format!("rotated {path} to v{version}"));
        Ok(())
    }
}

/// Whether `path` is one of 42ctl's own records — notes, a push's manifest and chunk lists, a
/// tree blob, a member's private manifest, or the name index — rather than a secret somebody
/// stored. Those live under the reserved prefix that no project path may use, so a secret can
/// never be mistaken for one.
///
/// Secret *handles* share that prefix and are deliberately not records: they are the secrets.
pub(super) fn is_own_record(path: &str) -> bool {
    nameindex::is_internal(path)
}

#[cfg(test)]
mod tests {
    use super::is_own_record;

    /// Only an internal reserved kind marks a record; a secret — under its plaintext name or
    /// under its opaque handle — is not one.
    #[test]
    fn only_the_reserved_prefix_is_a_record() {
        assert!(is_own_record("__42ctl/m/project"));
        assert!(is_own_record("__42ctl/nb/project/8ce9"));
        assert!(is_own_record("__42ctl/s/index"));
        assert!(
            !is_own_record("__42ctl/s/0f8fad5b-d9cb-469f-a165-70867728950e"),
            "a secret handle is a secret, not a record"
        );
        assert!(!is_own_record("app/__42ctl/m/project"));
        assert!(!is_own_record("__42ctl_backup/x"));
        assert!(!is_own_record("__42ctl"));
        assert!(!is_own_record("app/DB_URL"));
    }
}
