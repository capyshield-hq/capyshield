// `vex --input` reads Trivy, Grype or OSV-Scanner JSON, and the VEX rules file: both come from outside the binary.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        for scanner in [None, Some("trivy"), Some("grype"), Some("osv")] {
            let _ = capyshield_vex::parse_report(text, scanner);
        }
        let _ = capyshield_vex::parse_rules(text);
    }
});
