// The proxy reads the first TLS record of every connection a wrapped command makes: bytes from the network.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = capyshield_proxy::sni::parse(data);
    let _ = capyshield_proxy::sni::parse_server_hello(data);
});
