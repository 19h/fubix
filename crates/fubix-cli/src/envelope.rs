//! Text envelopes for artifacts that travel between people.
//!
//! An Invitation, a Grant offer, and a completed Grant all have to cross a
//! channel this protocol does not control — a message, an email, a piece of
//! paper. They are therefore rendered as one self-describing token with a typed
//! prefix and a checksum, so that pasting the wrong one into the wrong command is
//! an immediate, specific error rather than a confusing failure later.
//!
//! The prefix is part of the checksummed input, so a token cannot be relabelled.

use fubix_proto::codec::{Decode, Encode, Reader, Writer};
use fubix_proto::crypto::{Signature, VerifyingKey, hash};

use crate::error::{CliError, Result};

/// Prefix for an Invitation.
pub(crate) const INVITATION: &str = "fbxinv1";
/// Prefix for a signed Grant offer.
pub(crate) const OFFER: &str = "fbxoff1";
/// Prefix for a completed, countersigned Grant.
pub(crate) const GRANT: &str = "fbxgrt1";

const CHECKSUM_LEN: usize = 4;
const DOMAIN: &[u8] = b"fubix/cli-envelope-v5";

/// Renders `value` as a typed, checksummed token.
pub(crate) fn encode<T: Encode>(prefix: &str, value: &T) -> String {
    let mut body = value.to_canonical();
    let checksum = hash::tagged(DOMAIN, &[prefix.as_bytes(), &body]);
    body.extend_from_slice(&checksum.as_bytes()[..CHECKSUM_LEN]);
    format!("{prefix}{}", data_encoding::BASE64URL_NOPAD.encode(&body))
}

/// Parses a token, requiring the expected type.
pub(crate) fn decode<T: Decode>(prefix: &str, text: &str) -> Result<T> {
    let text = text.trim();
    let encoded = text.strip_prefix(prefix).ok_or_else(|| {
        CliError::Usage(format!(
            "that is not a {} token; it should start with `{prefix}`",
            describe(prefix)
        ))
    })?;
    let raw = data_encoding::BASE64URL_NOPAD
        .decode(encoded.as_bytes())
        .map_err(|_| CliError::Usage("that token is not valid base64url".into()))?;
    let split = raw
        .len()
        .checked_sub(CHECKSUM_LEN)
        .ok_or_else(|| CliError::Usage("that token is truncated".into()))?;
    let (body, checksum) = raw.split_at(split);
    let expected = hash::tagged(DOMAIN, &[prefix.as_bytes(), body]);
    if checksum != &expected.as_bytes()[..CHECKSUM_LEN] {
        return Err(CliError::Usage(
            "that token is truncated or mistyped".into(),
        ));
    }
    T::from_canonical(body).map_err(|_| CliError::Usage("that token is malformed".into()))
}

fn describe(prefix: &str) -> &'static str {
    match prefix {
        INVITATION => "invitation",
        OFFER => "grant offer",
        GRANT => "grant",
        _ => "fubix",
    }
}

/// A Grant offer together with the grantor's Persona and signature.
///
/// The three travel as one token because a delegate needs all three to verify:
/// the offer says what is being granted, the Persona says who is granting it, and
/// the signature ties the two together (§15.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SignedOffer {
    /// The offer.
    pub offer: fubix_proto::objects::GrantOffer,
    /// The grantor's Persona for this Drop.
    pub grantor_persona: VerifyingKey,
    /// The grantor's signature over the canonical offer.
    pub signature: Signature,
}

impl Encode for SignedOffer {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(3);
        self.offer.encode(map.key(1));
        self.grantor_persona.encode(map.key(2));
        self.signature.encode(map.key(3));
        map.finish();
    }
}

impl Decode for SignedOffer {
    fn decode(reader: &mut Reader<'_>) -> fubix_proto::codec::Result<Self> {
        let mut map = reader.map()?;
        let offer = fubix_proto::objects::GrantOffer::decode(map.key(1)?)?;
        let grantor_persona = VerifyingKey::decode(map.key(2)?)?;
        let signature = Signature::decode(map.key(3)?)?;
        map.end()?;
        Ok(Self {
            offer,
            grantor_persona,
            signature,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fubix_proto::crypto::{SigningKey, SymmetricKey};
    use fubix_proto::ids::InvitationId;
    use fubix_proto::objects::Invitation;
    use fubix_proto::rights::Rights;
    use fubix_proto::suite::{Suite, Version};
    use fubix_proto::time::Timestamp;

    fn invitation() -> Invitation {
        let (_, public, authority) = Invitation::derive_keys(
            &SymmetricKey::new([1; 32]),
            InvitationId::from_bytes([2; 16]),
            Suite::Classical,
        );
        Invitation::create(
            Version::CURRENT,
            InvitationId::from_bytes([2; 16]),
            public,
            &authority,
            Rights::EDITOR,
            Timestamp::from_secs(1_700_003_600),
            "hello",
        )
    }

    #[test]
    fn tokens_round_trip() {
        let original = invitation();
        let token = encode(INVITATION, &original);
        assert!(token.starts_with(INVITATION));
        assert_eq!(decode::<Invitation>(INVITATION, &token).unwrap(), original);
        assert_eq!(
            decode::<Invitation>(INVITATION, &format!("  {token}\n")).unwrap(),
            original
        );
    }

    /// A token cannot be relabelled: the prefix is checksummed with the body.
    #[test]
    fn a_token_of_one_type_is_not_accepted_as_another() {
        let token = encode(INVITATION, &invitation());
        let relabelled = format!("{OFFER}{}", token.trim_start_matches(INVITATION));
        assert!(decode::<Invitation>(OFFER, &relabelled).is_err());
        assert!(decode::<Invitation>(OFFER, &token).is_err());
    }

    #[test]
    fn a_truncated_or_mistyped_token_is_rejected() {
        let token = encode(INVITATION, &invitation());
        for cut in 1..12 {
            let truncated = &token[..token.len() - cut];
            assert!(decode::<Invitation>(INVITATION, truncated).is_err());
        }
        let mut characters: Vec<char> = token.chars().collect();
        let position = characters.len() - 6;
        characters[position] = if characters[position] == 'A' {
            'B'
        } else {
            'A'
        };
        let mistyped: String = characters.into_iter().collect();
        assert!(decode::<Invitation>(INVITATION, &mistyped).is_err());
    }

    #[test]
    fn signed_offers_round_trip() {
        let key = SigningKey::from_seed(&SymmetricKey::new([5; 32]));
        let secrets = fubix_proto::keys::DropSecrets::generate().unwrap();
        let capabilities = fubix_proto::objects::WrappedCapabilities {
            scope: secrets.scope,
            locator_key: secrets.root.locator_key(),
            epochs: std::collections::BTreeMap::from([(0, secrets.root.epoch_key(0))]),
            attribution: fubix_proto::objects::AttributionMode::Audit,
        };
        let invitation = invitation();
        let offer = fubix_proto::objects::GrantOffer::create(
            Version::CURRENT,
            fubix_proto::ids::GrantId::from_bytes([3; 16]),
            fubix_proto::objects::TargetScope::Drop(secrets.scope),
            Rights::EDITOR,
            Timestamp::from_secs(1_700_000_000),
            Timestamp::from_secs(1_700_003_600),
            0,
            &invitation,
            None,
            0,
            &capabilities,
        )
        .unwrap();
        let signed = SignedOffer {
            grantor_persona: key.verifying_key(),
            signature: key.sign(
                fubix_proto::labels::GRANT_OFFER_SIGNATURE,
                &offer.to_canonical(),
            ),
            offer,
        };
        let token = encode(OFFER, &signed);
        assert_eq!(decode::<SignedOffer>(OFFER, &token).unwrap(), signed);
    }
}
