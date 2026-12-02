#![no_main]

use fubix_proto::capability::Capability;
use fubix_proto::codec::Decode;
use fubix_proto::objects::{
    CatalogSlot, Document, Grant, HeadManifest, HeadState, Revision, SealedObject, VisibilityEvent,
    WitnessCheckpoint,
};
use fubix_proto::witness::{SignedTreeHead, WitnessKeyRotation, WitnessPolicy};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = HeadState::from_canonical(data);
    let _ = HeadManifest::from_canonical(data);
    let _ = Revision::from_canonical(data);
    let _ = Document::from_canonical(data);
    let _ = Grant::from_canonical(data);
    let _ = CatalogSlot::from_canonical(data);
    let _ = SealedObject::from_canonical(data);
    let _ = VisibilityEvent::from_canonical(data);
    let _ = WitnessCheckpoint::from_canonical(data);
    let _ = SignedTreeHead::from_canonical(data);
    let _ = WitnessPolicy::from_canonical(data);
    let _ = WitnessKeyRotation::from_canonical(data);
    if let Ok(text) = core::str::from_utf8(data) {
        let _ = Capability::parse(text);
    }
});
