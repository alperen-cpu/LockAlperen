//! KDBX 3.1 import tests. The keepass crate cannot write KDBX 3, so these
//! files are built here, field by field, as KeePass 2.x (before 2.35) wrote
//! them: AES-KDF, AES-256-CBC, a hashed block stream, Salsa20 for protected
//! values. Every header field and length can be broken on purpose.

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes::Aes256;
use base64::Engine as _;
use cipher::{block_padding::Pkcs7, BlockModeEncrypt, KeyIvInit, StreamCipher};
use sha2::{Digest, Sha256};

use super::*;

const PASSWORD: &str = "eski-keepass";
const AES_CIPHER: [u8; 16] = [
    0x31, 0xc1, 0xf2, 0xe6, 0xbf, 0x71, 0x43, 0x50, 0xbe, 0x58, 0x05, 0x21, 0x6a, 0xfc, 0x5a, 0xff,
];
const SALSA20_NONCE: [u8; 8] = [0xe8, 0x30, 0x09, 0x4b, 0x97, 0x20, 0x5d, 0x2a];

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// What can be varied in a generated file.
struct Opts {
    rounds: u64,
    gzip: bool,
    /// Replaces the header (after the 12 signature bytes) when set.
    header: Option<Vec<u8>>,
    xml: String,
}

impl Default for Opts {
    fn default() -> Self {
        Self {
            rounds: 1000,
            gzip: true,
            header: None,
            xml: sample_xml(),
        }
    }
}

fn field(out: &mut Vec<u8>, id: u8, data: &[u8]) {
    out.push(id);
    out.extend_from_slice(&(data.len() as u16).to_le_bytes());
    out.extend_from_slice(data);
}

const MASTER_SEED: [u8; 32] = [1; 32];
const TRANSFORM_SEED: [u8; 32] = [2; 32];
const IV: [u8; 16] = [3; 16];
const STREAM_KEY: [u8; 32] = [4; 32];
const STREAM_START: [u8; 32] = [5; 32];

fn header(rounds: u64, gzip: bool) -> Vec<u8> {
    let mut h = Vec::new();
    field(&mut h, 2, &AES_CIPHER);
    field(&mut h, 3, &u32::from(gzip).to_le_bytes());
    field(&mut h, 4, &MASTER_SEED);
    field(&mut h, 5, &TRANSFORM_SEED);
    field(&mut h, 6, &rounds.to_le_bytes());
    field(&mut h, 7, &IV);
    field(&mut h, 8, &STREAM_KEY);
    field(&mut h, 9, &STREAM_START);
    field(&mut h, 10, &2u32.to_le_bytes()); // Salsa20
    field(&mut h, 0, b"\r\n\r\n");
    h
}

/// A protected value as KeePass stores it: XOR with the Salsa20 stream
/// (key = SHA-256 of the protected stream key), in document order.
struct Protector(salsa20::Salsa20);

impl Protector {
    fn new() -> Self {
        let key = sha256(&[&STREAM_KEY]);
        Self(salsa20::Salsa20::new(&key.into(), &SALSA20_NONCE.into()))
    }
    fn protect(&mut self, s: &str) -> String {
        let mut b = s.as_bytes().to_vec();
        self.0.apply_keystream(&mut b);
        base64::engine::general_purpose::STANDARD.encode(b)
    }
}

fn uuid_b64(n: u8) -> String {
    base64::engine::general_purpose::STANDARD.encode([n; 16])
}

fn sample_xml() -> String {
    let mut p = Protector::new();
    let pw1 = p.protect("eski parola ğüş");
    let pw2 = p.protect("ikinci");
    let attachment = {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz, b"kurtarma kodlari").unwrap();
        base64::engine::general_purpose::STANDARD.encode(gz.finish().unwrap())
    };
    format!(
        r#"<?xml version="1.0" encoding="utf-8" standalone="yes"?>
<KeePassFile>
<Meta>
<Generator>KeePass</Generator>
<DatabaseName>Eski kasa</DatabaseName>
<Binaries><Binary ID="0" Compressed="True">{attachment}</Binary></Binaries>
</Meta>
<Root>
<Group>
<UUID>{root}</UUID>
<Name>Eski kasa</Name>
<Entry>
<UUID>{e1}</UUID>
<Tags>iş;eski</Tags>
<String><Key>Title</Key><Value>GitHub</Value></String>
<String><Key>UserName</Key><Value>ayse</Value></String>
<String><Key>Password</Key><Value Protected="True">{pw1}</Value></String>
<String><Key>URL</Key><Value>https://github.com</Value></String>
<String><Key>Notes</Key><Value>not &amp; satır</Value></String>
<String><Key>PIN</Key><Value>1234</Value></String>
<Binary><Key>kurtarma.txt</Key><Value Ref="0" /></Binary>
</Entry>
<Group>
<UUID>{g2}</UUID>
<Name>Banka</Name>
<Entry>
<UUID>{e2}</UUID>
<String><Key>Title</Key><Value>Banka</Value></String>
<String><Key>UserName</Key><Value>123</Value></String>
<String><Key>Password</Key><Value Protected="True">{pw2}</Value></String>
</Entry>
</Group>
</Group>
</Root>
</KeePassFile>"#,
        root = uuid_b64(10),
        e1 = uuid_b64(11),
        g2 = uuid_b64(12),
        e2 = uuid_b64(13),
    )
}

/// Builds the whole file: header, AES-KDF, hashed blocks, AES-CBC.
fn kdbx3(o: &Opts) -> Vec<u8> {
    let mut file = Vec::new();
    file.extend_from_slice(&KDBX_SIG1);
    file.extend_from_slice(&KDBX_SIG2);
    file.extend_from_slice(&1u16.to_le_bytes()); // minor: 3.1
    file.extend_from_slice(&3u16.to_le_bytes()); // major
    file.extend(o.header.clone().unwrap_or_else(|| header(o.rounds, o.gzip)));

    let body = if o.gzip {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz, o.xml.as_bytes()).unwrap();
        gz.finish().unwrap()
    } else {
        o.xml.clone().into_bytes()
    };
    let mut plain = STREAM_START.to_vec();
    plain.extend_from_slice(&0u32.to_le_bytes());
    plain.extend_from_slice(&sha256(&[&body]));
    plain.extend_from_slice(&(body.len() as u32).to_le_bytes());
    plain.extend_from_slice(&body);
    plain.extend_from_slice(&1u32.to_le_bytes());
    plain.extend_from_slice(&[0; 32]);
    plain.extend_from_slice(&0u32.to_le_bytes());

    // Composite key: SHA-256 over SHA-256(password); then AES-KDF.
    let composite = sha256(&[&sha256(&[PASSWORD.as_bytes()])]);
    let kdf = Aes256::new(&TRANSFORM_SEED.into());
    let (mut b1, mut b2) = (
        <[u8; 16]>::try_from(&composite[..16]).unwrap().into(),
        <[u8; 16]>::try_from(&composite[16..]).unwrap().into(),
    );
    for _ in 0..o.rounds {
        kdf.encrypt_block(&mut b1);
        kdf.encrypt_block(&mut b2);
    }
    let transformed = sha256(&[b1.as_slice(), b2.as_slice()]);
    let master = sha256(&[&MASTER_SEED, &transformed]);
    let enc = cbc::Encryptor::<Aes256>::new(&master.into(), &IV.into());
    file.extend(enc.encrypt_padded_vec::<Pkcs7>(&plain));
    file
}

#[test]
fn a_kdbx3_file_imports_with_everything_in_it() {
    let file = kdbx3(&Opts::default());
    assert_eq!(precheck(&file), Ok(()));
    let db = open(&file, PASSWORD, None).expect("opens");
    let mut data = VaultData::new("hedef");
    let s = convert(&db, &mut data, "KeePass (3.1)").unwrap();
    assert_eq!(
        (s.entries, s.groups, s.attachments, s.custom_fields),
        (2, 1, 1, 1)
    );

    let gh = data.entries.iter().find(|e| e.title == "GitHub").unwrap();
    assert_eq!(gh.username, "ayse");
    assert_eq!(gh.password.expose(), "eski parola ğüş");
    assert_eq!(gh.url, "https://github.com");
    assert_eq!(gh.notes.expose(), "not & satır");
    assert_eq!(gh.tags, ["iş", "eski"]);
    assert_eq!(gh.fields[0].name, "PIN");
    assert_eq!(gh.attachments[0].name, "kurtarma.txt");
    assert_eq!(gh.attachments[0].data.expose(), b"kurtarma kodlari");
    assert!(gh.icon_on_request);

    let bank = data.entries.iter().find(|e| e.title == "Banka").unwrap();
    // The second protected value continues the same Salsa20 stream.
    assert_eq!(bank.password.expose(), "ikinci");
}

#[test]
fn an_uncompressed_kdbx3_file_imports_too() {
    let file = kdbx3(&Opts {
        gzip: false,
        ..Opts::default()
    });
    assert!(open(&file, PASSWORD, None).is_ok());
}

#[test]
fn a_wrong_password_is_refused() {
    let file = kdbx3(&Opts::default());
    assert_eq!(open(&file, "yanlış", None).err(), Some(OPEN_FAILED));
}

#[test]
fn kdbx3_aes_rounds_above_the_limit_are_refused_before_any_work() {
    let mut h = header(1000, true);
    // Rewrite field 6 (transform rounds) in place: id 6, len 8, value.
    let at = h.windows(3).position(|w| w == [6, 8, 0]).unwrap() + 3;
    h[at..at + 8].copy_from_slice(&(MAX_AES_ROUNDS + 1).to_le_bytes());
    let file = kdbx3(&Opts {
        header: Some(h),
        ..Opts::default()
    });
    assert_eq!(precheck(&file), Err(UNSAFE_KDF));
}

/// Fixed-size fields of the wrong size: the crate reads some of them with
/// byteorder and would panic; precheck must refuse first.
#[test]
fn malformed_kdbx3_headers_are_refused_not_crashed() {
    let bad: [(u8, &[u8]); 6] = [
        (3, &[0, 0]),    // compression: 2 bytes instead of 4
        (6, &[1, 2, 3]), // rounds: 3 bytes instead of 8
        (10, &[2]),      // inner stream: 1 byte
        (2, &[0; 4]),    // cipher id: 4 bytes
        (4, &[0; 3]),    // master seed: 3 bytes
        (99, &[0; 4]),   // unknown field
    ];
    for (id, data) in bad {
        let mut h = Vec::new();
        for (fid, fdata) in [
            (2u8, AES_CIPHER.to_vec()),
            (3, 1u32.to_le_bytes().to_vec()),
            (4, MASTER_SEED.to_vec()),
            (5, TRANSFORM_SEED.to_vec()),
            (6, 1000u64.to_le_bytes().to_vec()),
            (7, IV.to_vec()),
            (8, STREAM_KEY.to_vec()),
            (9, STREAM_START.to_vec()),
            (10, 2u32.to_le_bytes().to_vec()),
        ] {
            if fid == id {
                field(&mut h, id, data);
            } else {
                field(&mut h, fid, &fdata);
            }
        }
        if id == 99 {
            field(&mut h, 99, data);
        }
        field(&mut h, 0, b"\r\n\r\n");
        let file = kdbx3(&Opts {
            header: Some(h),
            ..Opts::default()
        });
        assert_eq!(precheck(&file), Err(OPEN_FAILED), "field {id}");
        assert_eq!(
            open(&file, PASSWORD, None).err(),
            Some(OPEN_FAILED),
            "field {id}"
        );
    }

    // A missing required field.
    let mut h = Vec::new();
    field(&mut h, 2, &AES_CIPHER);
    field(&mut h, 0, b"\r\n\r\n");
    assert_eq!(
        precheck(&kdbx3(&Opts {
            header: Some(h),
            ..Opts::default()
        })),
        Err(OPEN_FAILED)
    );

    // Truncated anywhere in the header: never a panic.
    let file = kdbx3(&Opts::default());
    for n in 12..200 {
        let _ = precheck(&file[..n]);
        let _ = open(&file[..n], PASSWORD, None);
    }
}

/// Many compressed attachments that each inflate a lot: together they hit
/// the per-file budget (vendor/keepass), not the machine's memory.
#[test]
fn many_compressed_attachments_share_one_decompression_budget() {
    let big = {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        std::io::Write::write_all(&mut gz, &vec![0u8; 100 * 1024 * 1024]).unwrap();
        base64::engine::general_purpose::STANDARD.encode(gz.finish().unwrap())
    };
    let binaries: String = (0..5)
        .map(|i| format!(r#"<Binary ID="{i}" Compressed="True">{big}</Binary>"#))
        .collect();
    let xml = sample_xml().replace(
        r#"<Binaries><Binary ID="0""#,
        &format!(r#"<Binaries>{binaries}<Binary ID="9""#),
    );
    let file = kdbx3(&Opts {
        xml,
        ..Opts::default()
    });
    assert!(file.len() < MAX_KDBX_BYTES);
    // 5 x 100 MiB > 384 MiB in total: refused.
    assert_eq!(open(&file, PASSWORD, None).err(), Some(OPEN_FAILED));
}
