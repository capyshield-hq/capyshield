//! TLS handshake parsing: offered groups (ClientHello) and the selected version and group (ServerHello).

use capyshield_proxy::sni::*;

/// A TLS record holding one handshake message of type `ty` with the given body prefix and extensions (type, data).
fn record(ty: u8, version: [u8; 2], prefix: &[u8], exts: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut body = prefix.to_vec();
    let mut ext = vec![];
    for (t, data) in exts {
        ext.extend(t.to_be_bytes());
        ext.extend((data.len() as u16).to_be_bytes());
        ext.extend(data);
    }
    body.extend((ext.len() as u16).to_be_bytes());
    body.extend(ext);
    let mut hs = vec![ty, 0];
    hs.extend((body.len() as u16).to_be_bytes());
    hs.extend(body);
    let mut rec = vec![0x16, version[0], version[1]];
    rec.extend((hs.len() as u16).to_be_bytes());
    rec.extend(hs);
    rec
}

fn client_hello(exts: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut prefix = vec![0x03, 0x03];
    prefix.extend([0u8; 32]); // random
    prefix.push(0); // session id
    prefix.extend([0x00, 0x02, 0x13, 0x01]); // one cipher suite
    prefix.extend([0x01, 0x00]); // compression
    record(1, [0x03, 0x01], &prefix, exts)
}

fn groups_ext(groups: &[u16]) -> (u16, Vec<u8>) {
    let mut d = ((groups.len() * 2) as u16).to_be_bytes().to_vec();
    for g in groups {
        d.extend(g.to_be_bytes());
    }
    (10, d)
}

#[test]
fn offered_groups_detect_pq() {
    let hello = client_hello(&[groups_ext(&[0x11EC, 0x001D])]);
    assert_eq!(client_groups(&hello), Some(vec![0x11EC, 0x001D]));
    assert!(client_groups(&hello).unwrap().iter().any(|g| is_pq(*g)));
}

#[test]
fn offered_groups_classical_only() {
    let hello = client_hello(&[groups_ext(&[0x001D, 0x0017])]);
    assert!(!client_groups(&hello).unwrap().iter().any(|g| is_pq(*g)));
}

#[test]
fn sni_still_parses_next_to_groups() {
    let mut sni = vec![0x00, 0x0e, 0x00, 0x00, 0x0b];
    sni.extend(b"example.com");
    let hello = client_hello(&[groups_ext(&[0x001D]), (0, sni)]);
    assert_eq!(parse(&hello), Hello::Sni(Some("example.com".into())));
}

#[test]
fn group_names() {
    assert_eq!(group_name(0x11EC), "X25519MLKEM768");
    assert_eq!(group_name(0x001D), "x25519");
    assert_eq!(group_name(0xBEEF), "0xbeef");
    assert!(is_pq(0x6399) && is_draft(0x6399) && !is_draft(0x11EC));
    assert!(is_pq_name("X25519MLKEM768") && !is_pq_name("x25519"));
}

#[test]
fn client_groups_never_panics_on_garbage() {
    for n in 0..64 {
        let junk: Vec<u8> = (0..n).map(|i| (i * 37 % 251) as u8).collect();
        let _ = client_groups(&junk);
    }
    assert_eq!(client_groups(&client_hello(&[])), Some(vec![]));
}

const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB,
    0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

fn server_hello(random: [u8; 32], exts: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut prefix = vec![0x03, 0x03];
    prefix.extend(random);
    prefix.push(0); // session id
    prefix.extend([0x13, 0x01, 0x00]); // cipher suite, compression
    record(2, [0x03, 0x03], &prefix, exts)
}

fn tls13() -> (u16, Vec<u8>) {
    (43, vec![0x03, 0x04])
}

fn key_share(group: u16) -> (u16, Vec<u8>) {
    let mut d = group.to_be_bytes().to_vec();
    d.extend([0x00, 0x04, 1, 2, 3, 4]);
    (51, d)
}

fn hello(version: &'static str, group: Option<u16>) -> ServerHello {
    ServerHello::Hello { version, group }
}

#[test]
fn tls13_pq() {
    let sh = server_hello([7; 32], &[tls13(), key_share(0x11EC)]);
    assert_eq!(parse_server_hello(&sh), hello("1.3", Some(0x11EC)));
}

#[test]
fn hello_retry_request_selected_group() {
    // A HelloRetryRequest's key_share carries only the selected group (2 bytes).
    let sh = server_hello(HRR_RANDOM, &[tls13(), (51, 0x11ECu16.to_be_bytes().to_vec())]);
    assert_eq!(parse_server_hello(&sh), hello("1.3", Some(0x11EC)));
}

#[test]
fn tls12_has_no_supported_versions() {
    assert_eq!(parse_server_hello(&server_hello([7; 32], &[])), hello("1.2", None));
}

#[test]
fn partial_needs_more_and_garbage_is_unknown() {
    let sh = server_hello([7; 32], &[tls13(), key_share(0x001D)]);
    assert_eq!(parse_server_hello(&sh[..10]), ServerHello::NeedMore);
    assert_eq!(parse_server_hello(&sh[..3]), ServerHello::NeedMore);
    assert_eq!(parse_server_hello(&[0x17, 0x03, 0x03, 0, 1, 0]), ServerHello::Unknown);
    assert_eq!(
        parse_server_hello(&[0x16, 0x03, 0x03, 0x50, 0x00]),
        ServerHello::Unknown,
        "over 16 KB"
    );
    for n in 0..64 {
        let junk: Vec<u8> = (0..n).map(|i| (i * 53 % 251) as u8).collect();
        let _ = parse_server_hello(&junk);
    }
}

#[test]
fn truncated_handshake_is_no_sni_not_a_panic() {
    // A complete record whose handshake is shorter than its 4-byte header (found by fuzz/tls_hello).
    let record = [0x16, 0x88, 0x00, 0x00, 0x02, 0x01, 0x00];
    assert_eq!(capyshield_proxy::sni::parse(&record), capyshield_proxy::sni::Hello::Sni(None));
    assert_eq!(capyshield_proxy::sni::client_groups(&record), None);
}
