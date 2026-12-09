#![no_main]

use fubix_proto::codec::Decode;
use fubix_proto::node::SignedDestructiveReceipt;
use fubix_proto::wire::{
    CasRequest, CreateRequest, DestructiveReceipt, FetchRequest, PurgeRequest, QuotaRequest,
    ResponseKind,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = CreateRequest::from_canonical(data);
    let _ = CasRequest::from_canonical(data);
    let _ = FetchRequest::from_canonical(data);
    let _ = PurgeRequest::from_canonical(data);
    let _ = QuotaRequest::from_canonical(data);
    let _ = ResponseKind::from_canonical(data);
    let _ = DestructiveReceipt::from_canonical(data);
    let _ = SignedDestructiveReceipt::from_canonical(data);
});
