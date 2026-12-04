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
