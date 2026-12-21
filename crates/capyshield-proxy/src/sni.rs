//! Minimal TLS handshake parser: the ClientHello's SNI and offered groups, and the ServerHello's version and
//! selected group. Nothing is decrypted.

#[derive(Debug, PartialEq, Eq)]
pub enum Hello {
    NeedMore,
    NotTls,
    /// A ClientHello; `None` when it carries no server_name (e.g. IP literal).
    Sni(Option<String>),
}

pub fn parse(buf: &[u8]) -> Hello {
    match buf.first() {
        None => return Hello::NeedMore,
        Some(&0x16) => {}
        Some(_) => return Hello::NotTls,
    }
    if buf.len() < 5 {
        return Hello::NeedMore;
    }
    let len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if buf.len() < 5 + len {
        return Hello::NeedMore;
    }
    let hs = &buf[5..5 + len];
    if hs.first() != Some(&1) {
        return Hello::NotTls;
    }
    // ponytail: a ClientHello split across several records parses as "no SNI"; reassemble if seen in the wild.
    // A handshake shorter than its 4-byte header is malformed: no SNI, never a panic (found by fuzz/tls_hello).
    Hello::Sni(hs.get(4..).and_then(server_name).flatten())
}

fn server_name(body: &[u8]) -> Option<Option<String>> {
    let Some((_, data)) = extensions(client_extensions(body)?).find(|(ty, _)| *ty == 0) else {
        return Some(None);
    };
    let mut d = Reader(data);
    d.u16()?; // list length
    if d.u8()? != 0 {
        return Some(None);
    }
    let n = d.u16()? as usize;
    Some(String::from_utf8(d.take(n)?.to_vec()).ok())
}

/// Groups listed in the ClientHello's supported_groups (type 10): empty when absent, None when unparsable.
pub fn client_groups(buf: &[u8]) -> Option<Vec<u16>> {
    if buf.first() != Some(&0x16) {
        return None;
    }
    let len = u16::from_be_bytes([*buf.get(3)?, *buf.get(4)?]) as usize;
    let hs = buf.get(5..5 + len)?;
    if hs.first() != Some(&1) {
        return None;
    }
    let Some((_, data)) = extensions(client_extensions(hs.get(4..)?)?).find(|(ty, _)| *ty == 10) else {
        return Some(vec![]);
    };
    let mut r = Reader(data);
    let n = r.u16()? as usize;
    Some(r.take(n)?.as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes(*c)).collect())
}

/// The ClientHello body's extensions block (empty when it has none), or None when malformed.
fn client_extensions(body: &[u8]) -> Option<&[u8]> {
    let mut r = Reader(body);
    r.take(2 + 32)?; // client_version, random
    let n = r.u8()? as usize;
    r.take(n)?; // session_id
    let n = r.u16()? as usize;
    r.take(n)?; // cipher_suites
    let n = r.u8()? as usize;
    r.take(n)?; // compression_methods
    if r.0.is_empty() {
        return Some(&[]);
    }
    let n = r.u16()? as usize;
    r.take(n)
}

/// (type, data) for each extension in a block; stops at the first malformed entry.
fn extensions(block: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    let mut r = Reader(block);
    std::iter::from_fn(move || {
        let (ty, len) = (r.u16()?, r.u16()? as usize);
        Some((ty, r.take(len)?))
    })
}

/// TLS Supported Groups we name (IANA registry, checked 2026-12-04); the flag marks post-quantum ones.
const GROUPS: &[(u16, &str, bool)] = &[
    (0x0017, "secp256r1", false),
    (0x0018, "secp384r1", false),
    (0x0019, "secp521r1", false),
    (0x001D, "x25519", false),
    (0x001E, "x448", false),
    (0x0100, "ffdhe2048", false),
    (0x0101, "ffdhe3072", false),
    (0x0200, "MLKEM512", true),
    (0x0201, "MLKEM768", true),
    (0x0202, "MLKEM1024", true),
    (0x11EB, "SecP256r1MLKEM768", true),
    (0x11EC, "X25519MLKEM768", true),
    (0x11ED, "SecP384r1MLKEM1024", true),
    (0x6399, "X25519Kyber768Draft00", true),
];

/// Registry name of a group, or `0x....` when we don't know it.
pub fn group_name(g: u16) -> String {
    GROUPS
        .iter()
        .find(|x| x.0 == g)
        .map_or_else(|| format!("{g:#06x}"), |x| x.1.to_string())
}

pub fn is_pq(g: u16) -> bool {
    GROUPS.iter().any(|x| x.0 == g && x.2)
}

/// `is_pq` by the name `group_name` returns.
pub fn is_pq_name(name: &str) -> bool {
    GROUPS.iter().any(|x| x.1 == name && x.2)
}

/// Pre-standard Kyber draft: still post-quantum, but obsolete.
pub fn is_draft(g: u16) -> bool {
    g == 0x6399
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum ServerHello {
    NeedMore,
    /// Not a readable ServerHello: not TLS, split across records, over 16 KB, or malformed.
    Unknown,
    Hello {
        version: &'static str,
        group: Option<u16>,
    },
}

/// Reads the server's first record: the TLS version (supported_versions, else the legacy field) and, for TLS 1.3, the
/// selected group (key_share; a HelloRetryRequest carries the selected group alone). Never panics.
pub fn parse_server_hello(buf: &[u8]) -> ServerHello {
    match buf.first() {
        None => return ServerHello::NeedMore,
        Some(&0x16) => {}
        Some(_) => return ServerHello::Unknown,
    }
    if buf.len() < 5 {
        return ServerHello::NeedMore;
    }
    let len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if len > 16 * 1024 {
        return ServerHello::Unknown;
    }
    match buf.get(5..5 + len) {
        Some(hs) => server_hello_body(hs).unwrap_or(ServerHello::Unknown),
        None => ServerHello::NeedMore,
    }
}

fn server_hello_body(hs: &[u8]) -> Option<ServerHello> {
    if *hs.first()? != 2 {
        return None;
    }
    let mut r = Reader(hs.get(4..)?);
    let mut version = match r.u16()? {
        0x0303 => "1.2",
        0x0302 => "1.1",
        0x0301 => "1.0",
        _ => return None,
    };
    r.take(32)?; // random (a HelloRetryRequest uses a fixed value; the parse is the same)
    let n = r.u8()? as usize;
    r.take(n)?; // session_id
    r.take(2 + 1)?; // cipher_suite, compression_method
    let mut group = None;
    if !r.0.is_empty() {
        let n = r.u16()? as usize;
        for (ty, data) in extensions(r.take(n)?) {
            match ty {
                43 if data == [0x03, 0x04] => version = "1.3",
                51 if data.len() >= 2 => group = Some(u16::from_be_bytes([data[0], data[1]])),
                _ => {}
            }
        }
    }
    if version != "1.3" {
        group = None; // TLS 1.2 picks its group in ServerKeyExchange; it's legacy either way
    }
    Some(ServerHello::Hello { version, group })
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
}
