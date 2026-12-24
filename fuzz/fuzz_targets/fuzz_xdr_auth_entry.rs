#![no_main]

use libfuzzer_sys::fuzz_target;
use signcheck_xdr::{
    inspect_bytes, InputFormat, NetworkAlias, NetworkContext, PayloadType,
};

fuzz_target!(|data: &[u8]| {
    let net_none = NetworkContext::none();
    let _ = inspect_bytes(data, InputFormat::Binary, PayloadType::AuthEntry, &net_none, "0.1.0");
    let _ = inspect_bytes(data, InputFormat::Base64, PayloadType::AuthEntry, &net_none, "0.1.0");

    if let Ok(net_test) = NetworkContext::resolve(Some(NetworkAlias::Testnet), None) {
        let _ = inspect_bytes(data, InputFormat::Binary, PayloadType::AuthEntry, &net_test, "0.1.0");
    }
});
