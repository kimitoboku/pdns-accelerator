#![no_main]

use handler_protocol::ResolveRequest;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Ok(request) = ResolveRequest::decode(data) else {
        return;
    };
    let Ok(encoded) = request.encode() else {
        return;
    };
    let roundtrip = ResolveRequest::decode(&encoded);
    // A decoded request must survive encode/decode unchanged; this is the
    // deliberate invariant this target checks.
    assert_eq!(
        roundtrip.as_ref(),
        Ok(&request),
        "ResolveRequest encode/decode roundtrip mismatch"
    );
});
