// capyshield.yaml, written by people and pulled from CapyShield Cloud.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = capyshield_policy::Config::parse(text);
    }
});
