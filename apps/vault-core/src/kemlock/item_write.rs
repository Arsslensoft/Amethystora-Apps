//! The signed item write (`crypto.md`, "Signed item writes"): the writing account signs every `kem1` write, so that a server
//! can pass a signature on and can neither make nor alter one.
//!
//! ```text
//! statement = "kemlock/v1/item-write" ‖ owner (17) ‖ item id (16) ‖ lp(kind) ‖ u64be(revision) ‖ u64be(revision - 1)
//!             ‖ u8(deleted) ‖ envelope hash (32) ‖ writer account id (16) ‖ u32be(writer key version)
//!             ‖ u8(0), or u8(1) ‖ collection id (16) for an item of a space
//! envelope hash = SHA-256(u32be(key version) ‖ lp(ciphertext) ‖ lp(item key)), or 32 zero bytes for a tombstone
//! ```
//!
//! The signature is made with the writer's own signing key, of the kind their bundle names (`sig1` or `sig2`), under the
//! context "item-write". The vault writes items of its own vault only, which name no collection.

use sha2::{Digest, Sha256};

use super::Result;
use super::conv::{Uuid, b64_encode, put_lp};
use super::item::{Kem1Body, Kem1Item, WireItem};
use super::sig2::Signs;

pub const CONTEXT: &str = "item-write";
const LABEL: &[u8] = b"kemlock/v1/item-write";

/// The hash of the envelope as it is written: its key version, its ciphertext and its wrapped item key
pub fn envelope_hash(item: &Kem1Item) -> [u8; 32] {
    let Kem1Body::Live { ciphertext, item_key } = &item.body else {
        return [0; 32];
    };
    let mut envelope = item.key_version.to_be_bytes().to_vec();
    put_lp(&mut envelope, ciphertext);
    put_lp(&mut envelope, item_key);
    Sha256::digest(&envelope).into()
}

/// What the writer signs for this write
pub fn statement(item: &Kem1Item, writer: &Uuid, writer_key_version: u32, collection: Option<&Uuid>) -> Vec<u8> {
    let mut out = LABEL.to_vec();
    out.extend_from_slice(&item.owner.to_bytes());
    out.extend_from_slice(item.id.as_bytes());
    put_lp(&mut out, item.kind.as_bytes());
    out.extend_from_slice(&item.revision.to_be_bytes());
    out.extend_from_slice(&item.revision.saturating_sub(1).to_be_bytes());
    out.push(u8::from(item.deleted()));
    out.extend_from_slice(&envelope_hash(item));
    out.extend_from_slice(writer.as_bytes());
    out.extend_from_slice(&writer_key_version.to_be_bytes());
    match collection {
        Some(collection) => {
            out.push(1);
            out.extend_from_slice(collection.as_bytes());
        }
        None => out.push(0),
    }
    out
}

/// The write as the server takes it, with its writer's signature
pub fn signed(item: &Kem1Item, writer: &Uuid, writer_key_version: u32, key: &impl Signs) -> Result<WireItem> {
    let signature = key.signature(CONTEXT, &statement(item, writer, writer_key_version, None))?;
    Ok(WireItem { writer: Some(writer.to_string()), writer_key_version: Some(writer_key_version), write_signature: Some(b64_encode(&signature)), ..item.to_wire() })
}

#[cfg(test)]
mod tests {
    use super::super::conv::{Owner, b64_decode};
    use super::super::keys::PrivateKeys;
    use super::super::sig2::Verifies;
    use super::super::Key;
    use super::*;

    #[test]
    fn a_write_is_signed_with_the_accounts_key_of_either_kind() {
        let writer = Uuid::random_v4();
        for keys in [PrivateKeys::generate(), PrivateKeys::generate_sig2()] {
            let item = Kem1Item::seal(&Key::random(), 2, Uuid::random_v4(), Owner::user(writer), "login", 3, b"{}").unwrap();
            let wire = signed(&item, &writer, 2, &keys.signing).unwrap();
            assert_eq!((wire.writer.as_deref(), wire.writer_key_version), (Some(writer.to_string().as_str()), Some(2)));
            let signature = b64_decode(wire.write_signature.as_deref().unwrap()).unwrap();
            let public = keys.signing.public_key();
            public.check(CONTEXT, &statement(&item, &writer, 2, None), &signature).unwrap();
            // Another revision of the same envelope is another write
            let replayed = Kem1Item { revision: 4, ..item.clone() };
            assert!(public.check(CONTEXT, &statement(&replayed, &writer, 2, None), &signature).is_err());
        }
    }
}
