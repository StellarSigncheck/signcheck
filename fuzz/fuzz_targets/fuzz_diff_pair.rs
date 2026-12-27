#![no_main]

use libfuzzer_sys::fuzz_target;
use signcheck_xdr::{diff_bytes, DiffOptions, InputFormat, NetworkAlias, NetworkContext, PayloadType};

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        return;
    }
    let split_seed = u16::from_le_bytes([data[0], data[1]]) as usize;
    let body = &data[2..];
    let split = if body.is_empty() {
        0
    } else {
        split_seed % (body.len() + 1)
    };
    let (left, right) = body.split_at(split);

    let net_none = NetworkContext::none();
    let _ = diff_bytes(
        left,
        right,
        InputFormat::Auto,
        PayloadType::Auto,
        &net_none,
        &DiffOptions::default(),
        "0.1.0",
    );

    if let Ok(net_test) = NetworkContext::resolve(Some(NetworkAlias::Testnet), None) {
        let _ = diff_bytes(
            left,
            right,
            InputFormat::Binary,
            PayloadType::Envelope,
            &net_test,
            &DiffOptions {
                ignore_sequence: true,
                ignore_time_bounds_shift: true,
            },
            "0.1.0",
        );
    }
});
