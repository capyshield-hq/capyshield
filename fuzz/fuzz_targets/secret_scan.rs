// The secret scanner runs over request bodies and every file `scan` reads: arbitrary bytes.
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

static SCANNER: LazyLock<capyshield_scanner::Scanner> = LazyLock::new(|| {
    let env = [("DEMO_API_KEY".to_string(), "fuzz-fingerprint-value-1234".to_string())];
    capyshield_scanner::Scanner::new(&capyshield_policy::Scan::default(), env)
});

fuzz_target!(|data: &[u8]| {
    let _ = SCANNER.scan(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = SCANNER.scan_entropy(text);
    }
});
