/* ************************************************************************** */
/*                                                                            */
/*                                                          :::      :::::::: */
/*   scope_secret.rs                                     :+:      :+:    :+: */
/*                                                        +:+ +:+         +:+ */
/*   By: dlesieur <dev.pro.photo@gmail.com>                +#+  +:+       +#+ */
/*                                                          +#+#+#+#+#+   +#+ */
/*   Created: 2026/06/22 00:00:00 by dlesieur                      #+#    #+# */
/*   Updated: 2026/06/22 00:00:00 by dlesieur               ###   ########.fr */
/*                                                                            */
/* ************************************************************************** */

//! `env secret set` / `get` — shared per-environment secrets. `set` seals stdin to the env's
//! PUBLIC scope key (so any wrapped member can later read it, but the caller need not be one)
//! and pushes the opaque envelope with optimistic concurrency. `get` recovers the env scope
//! SECRET from the caller's own wrap and decrypts the fetched envelope locally with it.
//! Zero-knowledge throughout: the server stores only the scope-sealed blob and never a DEK.
//!
//! The variable's **name** is not the store's key either. It is stored under an opaque handle
//! (`__42ctl/e/<uuidv5 of scope:path>`), so `env_secrets.path` holds no `DATABASE_URL`. There is
//! no `env secret ls` to label, so no index is needed: `get` derives the handle from the name.
//! A name written by an older client is still readable once, with a note saying so.

use crate::adapters::api::Session;
use crate::adapters::compose::{self, ScopeSeal};
use crate::adapters::scope as crypto;
use crate::adapters::scope_env_grpc::EnvSecretPut;
use crate::adapters::{decrypt, derive};
use crate::cmd::scope::Ctx;
use crate::cmd::scope_recover::recover_scope_secret;
use crate::cmd::vault::read_input;
use crate::core::nameindex::env_handle;
use crate::ui;
use vault42_core::ReadScope;

/// Seal stdin to the env's scope public key at `path`'s handle and store it at the next
/// version. The scope is the sole recipient, so the caller seals without holding the scope
/// secret.
pub async fn set_env(session: &mut Session, ctx: &Ctx, path: &str) -> anyhow::Result<()> {
    let scope_id = crypto::scope_id(&ctx.project, &ctx.env_name)?;
    let epoch = ctx.scope_epoch.max(1);
    let owner = hex::encode(scope_id);
    let scope_pub = scope_public(ctx)?;
    let plaintext = read_input(None)?;
    let wire = env_handle(&owner, path);
    let current = head_version(session, &owner, epoch, &wire).await?;
    let envelope = compose::scope_envelope(
        &session.identity,
        &ScopeSeal {
            owner: &owner,
            vault_path: &wire,
            project_id: &owner,
            scope_pub,
            rev: current + 1,
            plaintext: plaintext.as_slice(),
        },
    )?;
    let version = session
        .put_env_secret(EnvSecretPut {
            scope_id: &owner,
            epoch,
            path: &wire,
            envelope,
            expected_prev_rev: current,
        })
        .await?;
    ui::success(&format!("set {path} (v{version})"));
    Ok(())
}

/// Recover the scope secret, fetch the env secret at `path`, decrypt it with the scope
/// secret, and write the plaintext to stdout. Errors if the path has no version.
pub async fn get_env(session: &mut Session, ctx: &Ctx, path: &str) -> anyhow::Result<()> {
    let scope_id = crypto::scope_id(&ctx.project, &ctx.env_name)?;
    let epoch = ctx.scope_epoch.max(1);
    let owner = hex::encode(scope_id);
    let secret =
        recover_scope_secret(session, scope_id, epoch, ctx.scope_pubkey.as_deref()).await?;
    let wire = env_handle(&owner, path);
    let (source, fetched) = match session.get_env_secret(&owner, epoch, &wire, 0).await? {
        Some(fetched) => (wire.as_str(), fetched),
        None => {
            let fetched = session
                .get_env_secret(&owner, epoch, path, 0)
                .await?
                .ok_or_else(|| anyhow::anyhow!("no env secret '{path}' for this env"))?;
            eprintln!(
                "note: {path} was stored by an older client under its plaintext name, which the \
                 server can see. Re-run `42ctl env secret set <path>` to move it to an opaque \
                 handle."
            );
            (path, fetched)
        }
    };
    let (envelope, author, version) = fetched;
    let expected = derive::secret_id(&owner, source);
    let scope = ReadScope {
        secret_id: &expected,
        min_rev: 0,
    };
    let plaintext =
        decrypt::open_env_envelope_at_version(&secret, &envelope, &author, scope, version)?;
    use std::io::Write;
    std::io::stdout().write_all(&plaintext)?;
    Ok(())
}

/// Decode the env's published base64 scope public key into a wrap target, erroring when the
/// env has no scope key yet (run `env init` first).
fn scope_public(ctx: &Ctx) -> anyhow::Result<vault42_core::RecipientPublicKey> {
    let b64 = ctx
        .scope_pubkey
        .as_deref()
        .filter(|k| !k.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "env '{}' has no scope key — run `env init` first",
                ctx.env_name
            )
        })?;
    crypto::x25519_pub(b64)
}

/// The current head version of `path` within `(scope_id, epoch)`, or 0 if it does not exist
/// yet — the optimistic-concurrency token for the next put.
async fn head_version(
    session: &mut Session,
    owner: &str,
    epoch: u32,
    path: &str,
) -> anyhow::Result<u64> {
    Ok(session
        .list_env_secrets(owner, epoch)
        .await?
        .into_iter()
        .find(|entry| entry.path == path)
        .map(|entry| entry.version)
        .unwrap_or(0))
}
