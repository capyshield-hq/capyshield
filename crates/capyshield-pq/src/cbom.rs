//! CycloneDX 1.6 CBOM (cryptography bill of materials) from observed and probed TLS.

use crate::HostResult;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// NIST quantum security level (FIPS 203 / FIPS 204 categories) of a group or certificate key; 0 for classical.
fn level(name: &str) -> u8 {
    match name {
        "MLKEM512" => 1,
        "ML-DSA-44" => 2,
        "X25519MLKEM768" | "SecP256r1MLKEM768" | "MLKEM768" | "X25519Kyber768Draft00" | "ML-DSA-65" => 3,
        "SecP384r1MLKEM1024" | "MLKEM1024" | "ML-DSA-87" => 5,
        _ => 0,
    }
}

fn slug(s: &str) -> String {
    s.replace(' ', "-")
}

fn asset(bom_ref: &str, name: &str, crypto: Value) -> Value {
    json!({ "type": "cryptographic-asset", "bom-ref": bom_ref, "name": name, "cryptoProperties": crypto })
}

fn algorithm_asset(bom_ref: &str, name: &str, primitive: &str, level: u8) -> Value {
    asset(
        bom_ref,
        name,
        json!({ "assetType": "algorithm", "algorithmProperties": { "primitive": primitive, "nistQuantumSecurityLevel": level } }),
    )
}

/// The CBOM: one cryptographic asset per protocol version, key-exchange group and certificate key seen, one service
/// per host, and dependencies from each service to the assets it uses. Same input and timestamp, same bytes.
pub fn cbom(results: &[HostResult], timestamp: &str) -> Value {
    let mut assets: BTreeMap<String, Value> = BTreeMap::new();
    let mut services: BTreeMap<String, (Value, BTreeSet<String>)> = BTreeMap::new();
    for r in results {
        let mut uses = BTreeSet::new();
        if let Some(v) = &r.tls_version {
            let id = format!("crypto/protocol/tls-{v}");
            let crypto = json!({ "assetType": "protocol", "protocolProperties": { "type": "tls", "version": v } });
            assets.entry(id.clone()).or_insert_with(|| asset(&id, &format!("TLS {v}"), crypto));
            uses.insert(id);
        }
        if let Some(g) = &r.group {
            let id = format!("crypto/kex/{}", slug(g));
            let primitive = if level(g) > 0 { "kem" } else { "key-agree" };
            assets
                .entry(id.clone())
                .or_insert_with(|| algorithm_asset(&id, g, primitive, level(g)));
            uses.insert(id);
        }
        if let Some(k) = &r.cert_key {
            let id = format!("crypto/sig/{}", slug(k));
            assets
                .entry(id.clone())
                .or_insert_with(|| algorithm_asset(&id, k, "signature", level(k)));
            uses.insert(id);
        }
        let host = if r.host.contains(':') {
            format!("[{}]", r.host)
        } else {
            r.host.clone()
        };
        let id = format!("service/{host}:{}", r.port);
        let service = json!({ "bom-ref": id, "name": r.host, "endpoints": [format!("https://{host}:{}", r.port)] });
        services.insert(id, (service, uses));
    }
    let components: Vec<Value> = assets.into_values().collect();
    let dependencies: Vec<Value> = services
        .iter()
        .map(|(id, (_, uses))| json!({ "ref": id, "dependsOn": uses }))
        .collect();
    let services: Vec<Value> = services.into_values().map(|(s, _)| s).collect();
    let tools = json!({ "components": [{ "type": "application", "name": "capyshield", "version": env!("CARGO_PKG_VERSION") }] });
    let body = json!({ "timestamp": timestamp, "components": components, "services": services, "dependencies": dependencies });
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial(&body),
        "version": 1,
        "metadata": { "timestamp": timestamp, "tools": tools },
        "components": components,
        "services": services,
        "dependencies": dependencies,
    })
}

/// A name-based (version 5 layout) UUID from the content hash, so identical input gives an identical serial.
fn serial(content: &Value) -> String {
    let mut b: [u8; 16] = Sha256::digest(content.to_string()).as_slice()[..16].try_into().unwrap();
    b[6] = (b[6] & 0x0f) | 0x50;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex::encode(b);
    format!("urn:uuid:{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
}
