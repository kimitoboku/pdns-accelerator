#![no_main]

use handler_protocol::{
    decode_frame, decode_hello_response, Opcode, ResolveRequest, ResolveResponse, MAX_RESPONSE,
};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Ok(frame) = decode_frame(data, MAX_RESPONSE) else {
        return;
    };

    match frame.opcode {
        Opcode::Hello => {
            let _ = decode_hello_response(&frame.payload);
        }
        Opcode::Ping => {}
        Opcode::ResolveContext => {
            // Both directions share the RESOLVE_CONTEXT opcode; exercise each
            // bounded decoder and ignore payload-shape mismatches.
            let _ = ResolveRequest::decode(&frame.payload);
            let _ = ResolveResponse::decode(&frame.payload);
        }
    }
});
