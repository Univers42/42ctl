/* ************************************************************************** */
/*                                                                            */
/*                                                          :::      :::::::: */
/*   share.rs                                             :+:      :+:    :+: */
/*                                                        +:+ +:+         +:+ */
/*   By: dlesieur <dev.pro.photo@gmail.com>                +#+  +:+       +#+ */
/*                                                          +#+#+#+#+#+   +#+ */
/*   Created: 2026/06/19 00:00:00 by dlesieur                      #+#    #+# */
/*   Updated: 2026/11/25 00:00:00 by dlesieur               ###   ########.fr */
/*                                                                            */
/* ************************************************************************** */

//! `share` — grant another identity read access by re-sealing the secret for their
//! address. The sharer fetches and locally decrypts their own copy, then seals a fresh
//! envelope addressed to the friend's X25519 key under the friend's owner space, at
//! `shared/<sharer>/<opaque id>` so it can never collide with the friend's own secrets — and
//! never tells the server what the secret is called. The friend reads it there with their own
//! key, at the path `share` prints. Re-sealing (not key-sharing) keeps it zero-knowledge.

use crate::adapters::address;
use crate::adapters::api::Session;
use crate::adapters::compose::{self, SharedSeal};
use crate::adapters::derive;
use tonic::Request;
use vault42_proto::vault::v1::ShareRequest;

impl Session {
    /// Re-seal `path` for the identity at `to`, depositing it at `shared/<self>/<opaque id>`
    /// in the recipient's owner space, and print that path so it can be handed over.
    pub async fn cmd_share(&mut self, path: &str, to: &str) -> anyhow::Result<()> {
        let (friend_principal, friend_enc) = address::decode(to)?;
        let plaintext = self.fetch_plaintext(path).await?;
        // The deposit's location is derived from the sharer's own handle, so it is stable
        // (re-sharing overwrites the same slot) and unrelated to the name the user typed.
        let id = derive::secret_id(&self.principal, &self.wire_path(path));
        let shared_path = format!("shared/{}/{id}", self.principal);
        let envelope = compose::shared_envelope(
            &self.identity,
            &SharedSeal {
                owner: &friend_principal,
                path: &shared_path,
                friend: friend_enc,
                plaintext: plaintext.as_slice(),
            },
        )?;
        let mut request = Request::new(ShareRequest {
            path: shared_path.clone(),
            envelope,
            expected_prev_rev: 0,
        });
        self.authorize(&mut request, "/vault.v1.Vault/Share")?;
        self.client.share(request).await?;
        println!(
            "shared {path} to {} — they read it with `42ctl vault get {shared_path}`",
            address::short(to)
        );
        Ok(())
    }
}
