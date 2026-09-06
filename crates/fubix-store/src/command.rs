//! Commands submitted to the store.
//!
//! Each command carries the client's [`SignedRequest`] verbatim. The store
//! verifies it *inside* the transaction that applies it, so authorization is
//! evaluated against exactly the state the mutation lands on — never against a
//! snapshot that a concurrent revocation has already invalidated.

use fubix_proto::codec::{Encode as _, Writer};
use fubix_proto::crypto::{Digest, hash};
use fubix_proto::ids::{Locator, RequestNonce};
use fubix_proto::objects::ObjectKind;
use fubix_proto::time::Timestamp;
use fubix_proto::wire::{
    PurgeManifest, PurgeRequest, ServerAuthority, SignedRequest, destructive_request_commitment,
};

/// A mutation phase with its own idempotent effect.
///
/// Child authorization and persistence are deliberately separate: an accepted
/// authorization record can never be interpreted as proof that the ciphertext
/// was persisted, even when both phases happen on the same shard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IdempotencyNamespace {
    Create = 1,
    ChildAuthorize = 2,
    ChildPersist = 3,
    CompareAndSwap = 4,
    PurgeAuthorize = 5,
}

impl IdempotencyNamespace {
    pub(crate) const fn code(self) -> u8 {
        self as u8
    }

    pub(crate) const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Create),
            2 => Some(Self::ChildAuthorize),
            3 => Some(Self::ChildPersist),
            4 => Some(Self::CompareAndSwap),
            5 => Some(Self::PurgeAuthorize),
            _ => None,
        }
    }
}

/// Exact external command identity persisted beside every cached response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IdempotencyBinding {
    pub(crate) namespace: IdempotencyNamespace,
    pub(crate) locator: Locator,
    pub(crate) nonce: RequestNonce,
    pub(crate) request_commitment: Digest,
}

fn command_commitment(tag: u64, encode: impl FnOnce(&mut Writer)) -> Digest {
    let mut writer = Writer::with_capacity(1024);
    let mut map = writer.map(2);
    map.key(1).uint(tag);
    encode(map.key(2));
    map.finish();
    hash::tagged(fubix_proto::labels::IDEMPOTENCY, &[&writer.into_vec()])
}

/// Create a new object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateCommand {
    /// Where the object will live.
    pub locator: Locator,
    /// What kind of object it is.
    pub kind: ObjectKind,
    /// The canonical encoding of the sealed payload.
    pub payload: Vec<u8>,
    /// The authorities to register, including the key that signs this request.
    pub authorities: Vec<ServerAuthority>,
    /// The signed request context.
    pub request: SignedRequest,
    /// The server's clock.
    pub now: Timestamp,
    /// Stable current-management anchor for an immutable child.
    pub control_anchor: Option<Locator>,
}

/// Replace a mutable object's payload at an expected generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasCommand {
    /// The object to update.
    pub locator: Locator,
    /// The canonical encoding of the new sealed payload.
    pub payload: Vec<u8>,
    /// The complete replacement authority set, or `None` to leave it unchanged.
    pub authorities: Option<Vec<ServerAuthority>>,
    /// The signed request context, carrying the expected generation.
    pub request: SignedRequest,
    /// The server's clock.
    pub now: Timestamp,
}

/// Purge ciphertext, or delete objects outright.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PurgeCommand {
    /// The primary object, whose authorities gate the whole request.
    pub locator: Locator,
    /// Complete canonical Purge target plan. Empty for inventory-driven Delete.
    pub targets: Vec<Locator>,
    /// The signed request context.
    pub request: SignedRequest,
    /// The server's clock.
    pub now: Timestamp,
    /// Full operation identity and target-set commitment.
    pub manifest: PurgeManifest,
    /// Reserved start index; protocol v10.1 accepts only zero.
    pub batch_index: u32,
    /// Required complete-plan marker; protocol v10.1 accepts only true.
    pub finalize: bool,
    /// Exact signed snapshot cutover, present only for `CompactHistory`.
    pub compaction: Option<Box<fubix_proto::wire::CasRequest>>,
}

impl CreateCommand {
    /// The locator whose shard this command belongs to.
    pub const fn shard_key(&self) -> Locator {
        self.locator
    }

    /// Binds every externally supplied field, including the signature and exact
    /// ciphertext, while excluding only the server's local receipt clock.
    pub(crate) fn idempotency(&self, namespace: IdempotencyNamespace) -> IdempotencyBinding {
        let request_commitment = command_commitment(1, |writer| {
            let mut map = writer.map(6);
            self.locator.encode(map.key(1));
            self.kind.encode(map.key(2));
            map.key(3).bytes(&self.payload);
            let mut authorities = map.key(4).array(self.authorities.len());
            for authority in &self.authorities {
                authority.encode(authorities.item());
            }
            authorities.finish();
            self.request.encode(map.key(5));
            match self.control_anchor {
                None => map.key(6).null(),
                Some(anchor) => anchor.encode(map.key(6)),
            }
            map.finish();
        });
        IdempotencyBinding {
            namespace,
            locator: self.locator,
            nonce: self.request.context.request_nonce,
            request_commitment,
        }
    }
}

impl CasCommand {
    /// The locator whose shard this command belongs to.
    pub const fn shard_key(&self) -> Locator {
        self.locator
    }

    /// Exact command identity for CAS response replay.
    pub(crate) fn idempotency(&self) -> IdempotencyBinding {
        let request_commitment = command_commitment(2, |writer| {
            let mut map = writer.map(4);
            self.locator.encode(map.key(1));
            map.key(2).bytes(&self.payload);
            match &self.authorities {
                None => map.key(3).null(),
                Some(values) => {
                    let mut authorities = map.key(3).array(values.len());
                    for authority in values {
                        authority.encode(authorities.item());
                    }
                    authorities.finish();
                }
            }
            self.request.encode(map.key(4));
            map.finish();
        });
        IdempotencyBinding {
            namespace: IdempotencyNamespace::CompareAndSwap,
            locator: self.locator,
            nonce: self.request.context.request_nonce,
            request_commitment,
        }
    }
}

impl PurgeCommand {
    /// Exact wire request retained for replay and authorization validation.
    pub(crate) fn wire_request(&self) -> PurgeRequest {
        PurgeRequest {
            request: self.request,
            targets: self.targets.clone(),
            manifest: self.manifest,
            batch_index: self.batch_index,
            finalize: self.finalize,
            compaction: self.compaction.clone(),
        }
    }

    /// The locator whose shard this command belongs to.
    pub const fn shard_key(&self) -> Locator {
        self.locator
    }

    /// Exact identity of the one signed destructive begin command.
    pub(crate) fn idempotency(&self) -> IdempotencyBinding {
        let request_commitment = command_commitment(3, |writer| {
            let mut map = writer.map(2);
            self.locator.encode(map.key(1));
            PurgeRequest {
                request: self.request,
                targets: self.targets.clone(),
                manifest: self.manifest,
                batch_index: self.batch_index,
                finalize: self.finalize,
                compaction: self.compaction.clone(),
            }
            .encode(map.key(2));
            map.finish();
        });
        IdempotencyBinding {
            namespace: IdempotencyNamespace::PurgeAuthorize,
            locator: self.locator,
            nonce: self.request.context.request_nonce,
            request_commitment,
        }
    }

    /// Wire-visible exact signed request commitment returned in terminal receipts.
    pub(crate) fn destructive_request_commitment(&self) -> Digest {
        destructive_request_commitment(&PurgeRequest {
            request: self.request,
            targets: self.targets.clone(),
            manifest: self.manifest,
            batch_index: self.batch_index,
            finalize: self.finalize,
            compaction: self.compaction.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fubix_proto::crypto::{Signature, SigningKey, SymmetricKey};
    use fubix_proto::ids::{GrantId, ROOT_GRANT_ID};
    use fubix_proto::rights::Rights;
    use fubix_proto::suite::PROTOCOL_VERSION;
    use fubix_proto::time::Duration;
    use fubix_proto::wire::{Operation, RequestContext, authority_set_hash};

    fn key(byte: u8) -> SigningKey {
        SigningKey::from_seed(&SymmetricKey::new([byte; 32]))
    }

    fn request(locator: Locator) -> SignedRequest {
        RequestContext {
            protocol_version: PROTOCOL_VERSION,
            operation: Operation::HeadEdit,
            locator,
            expected_generation: 7,
            request_nonce: RequestNonce::from_bytes([9; 16]),
            body_hash: Digest::from_bytes([10; 32]),
            requested_expiry: Timestamp::from_secs(1_800_000_000),
            grant_id: ROOT_GRANT_ID,
            key_epoch: 4,
            authority_set_hash: authority_set_hash(None),
            control_anchor: None,
            expected_manifest: Some(Digest::from_bytes([11; 32])),
            object_kind: ObjectKind::Head,
        }
        .sign(&key(1))
    }

    fn authority(byte: u8) -> ServerAuthority {
        ServerAuthority {
            grant_id: GrantId::from_bytes([byte; 16]),
            grant_hash: Digest::from_bytes([byte; 32]),
            envelope: Some(Locator::from_bytes([byte; 32])),
            parent_grant_hash: None,
            depth: 0,
            public_key: key(byte).verifying_key(),
            delegate_persona: Some(key(byte).verifying_key()),
            rights: Rights::EDITOR,
            valid_from: Timestamp::EPOCH,
            valid_until: Timestamp::EPOCH.saturating_add(Duration::from_days(1)),
            quota: fubix_proto::objects::GrantQuota::FAIR,
            revoked: false,
        }
    }

    fn assert_request_field_matrix(mut command: CasCommand) {
        let baseline = command.idempotency().request_commitment;
        let original = command.clone();
        macro_rules! changed {
            ($mutation:expr) => {{
                command = original.clone();
                $mutation;
                assert_ne!(command.idempotency().request_commitment, baseline);
            }};
        }
        changed!(command.request.context.protocol_version += 1);
        changed!(command.request.context.operation = Operation::Delete);
        changed!(command.request.context.locator = Locator::from_bytes([2; 32]));
        changed!(command.request.context.expected_generation += 1);
        changed!(command.request.context.request_nonce = RequestNonce::from_bytes([3; 16]));
        changed!(command.request.context.body_hash = Digest::from_bytes([4; 32]));
        changed!(command.request.context.requested_expiry = Timestamp::from_secs(1));
        changed!(command.request.context.grant_id = GrantId::from_bytes([5; 16]));
        changed!(command.request.context.key_epoch += 1);
        changed!(command.request.context.authority_set_hash = Digest::from_bytes([6; 32]));
        changed!(command.request.context.control_anchor = Some(Locator::from_bytes([7; 32])));
        changed!(command.request.context.expected_manifest = Some(Digest::from_bytes([8; 32])));
        changed!(command.request.context.object_kind = ObjectKind::CatalogSlot);
        changed!(command.request.signature = Signature::from_bytes([12; 64]));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the field-coverage matrix deliberately keeps every command mutation visible"
    )]
    fn idempotency_commitments_cover_every_command_and_request_field() {
        let locator = Locator::from_bytes([1; 32]);
        let cas = CasCommand {
            locator,
            payload: vec![1, 2, 3],
            authorities: Some(vec![authority(2)]),
            request: request(locator),
            now: Timestamp::EPOCH,
        };
        assert_request_field_matrix(cas.clone());
        let baseline = cas.idempotency().request_commitment;
        let mut changed = cas.clone();
        changed.locator = Locator::from_bytes([13; 32]);
        assert_ne!(changed.idempotency().request_commitment, baseline);
        changed = cas.clone();
        changed.payload.push(4);
        assert_ne!(changed.idempotency().request_commitment, baseline);
        changed = cas.clone();
        changed.authorities = None;
        assert_ne!(changed.idempotency().request_commitment, baseline);
        changed = cas.clone();
        changed.now = Timestamp::from_secs(99);
        assert_eq!(changed.idempotency().request_commitment, baseline);

        let create = CreateCommand {
            locator,
            kind: ObjectKind::Head,
            payload: vec![1],
            authorities: vec![authority(2)],
            request: request(locator),
            now: Timestamp::EPOCH,
            control_anchor: None,
        };
        let create_id = create.idempotency(IdempotencyNamespace::Create);
        for variant in [
            CreateCommand {
                locator: Locator::from_bytes([2; 32]),
                ..create.clone()
            },
            CreateCommand {
                kind: ObjectKind::Revision,
                ..create.clone()
            },
            CreateCommand {
                payload: vec![2],
                ..create.clone()
            },
            CreateCommand {
                authorities: vec![],
                ..create.clone()
            },
            CreateCommand {
                request: request(Locator::from_bytes([3; 32])),
                ..create.clone()
            },
            CreateCommand {
                control_anchor: Some(locator),
                ..create.clone()
            },
        ] {
            assert_ne!(
                variant
                    .idempotency(IdempotencyNamespace::Create)
                    .request_commitment,
                create_id.request_commitment
            );
        }
        assert_ne!(
            create.idempotency(IdempotencyNamespace::Create).namespace,
            create
                .idempotency(IdempotencyNamespace::ChildPersist)
                .namespace
        );

        let purge = PurgeCommand {
            compaction: None,
            locator,
            targets: vec![Locator::from_bytes([4; 32])],
            request: request(locator),
            now: Timestamp::EPOCH,
            manifest: PurgeManifest {
                operation_id: RequestNonce::from_bytes([5; 16]),
                target_set_hash: Digest::from_bytes([6; 32]),
                total_targets: 1,
                batch_count: 1,
            },
            batch_index: 0,
            finalize: false,
        };
        let purge_id = purge.idempotency().request_commitment;
        for variant in [
            PurgeCommand {
                locator: Locator::from_bytes([7; 32]),
                ..purge.clone()
            },
            PurgeCommand {
                targets: vec![Locator::from_bytes([8; 32])],
                ..purge.clone()
            },
            PurgeCommand {
                request: request(Locator::from_bytes([9; 32])),
                ..purge.clone()
            },
            PurgeCommand {
                manifest: PurgeManifest {
                    operation_id: RequestNonce::from_bytes([10; 16]),
                    ..purge.manifest
                },
                ..purge.clone()
            },
            PurgeCommand {
                manifest: PurgeManifest {
                    target_set_hash: Digest::from_bytes([11; 32]),
                    ..purge.manifest
                },
                ..purge.clone()
            },
            PurgeCommand {
                manifest: PurgeManifest {
                    total_targets: 2,
                    ..purge.manifest
                },
                ..purge.clone()
            },
            PurgeCommand {
                manifest: PurgeManifest {
                    batch_count: 2,
                    ..purge.manifest
                },
                ..purge.clone()
            },
            PurgeCommand {
                batch_index: 1,
                ..purge.clone()
            },
            PurgeCommand {
                finalize: true,
                ..purge.clone()
            },
        ] {
            assert_ne!(variant.idempotency().request_commitment, purge_id);
        }
    }
}
