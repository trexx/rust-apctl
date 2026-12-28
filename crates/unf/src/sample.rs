//! Backups made by hand, for tests.

use std::io::Write;

use aes::Aes128;
use aes::cipher::{BlockModeEncrypt, KeyIvInit, block_padding::NoPadding};

use crate::{CENTRAL_HEADER, DESCRIPTOR, IV, KEY, LOCAL_HEADER};

/// A BSON document of these fields, encoded by hand.
pub fn bson(fields: &[(&str, Bson)]) -> Vec<u8> {
    let mut body = Vec::new();
    for (name, value) in fields {
        body.push(value.kind());
        body.extend_from_slice(name.as_bytes());
        body.push(0);
        value.write(&mut body);
    }
    body.push(0);
    let mut doc = ((body.len() + 4) as i32).to_le_bytes().to_vec();
    doc.extend(body);
    doc
}

/// A field's value.
pub enum Bson {
    Str(&'static str),
    Int(i32),
    Long(i64),
    Double(f64),
    Bool(bool),
    Oid([u8; 12]),
    Date(i64),
    Doc(Vec<u8>),
    Array(Vec<u8>),
    Null,
}

impl Bson {
    fn kind(&self) -> u8 {
        match self {
            Bson::Double(_) => 1,
            Bson::Str(_) => 2,
            Bson::Doc(_) => 3,
            Bson::Array(_) => 4,
            Bson::Oid(_) => 7,
            Bson::Bool(_) => 8,
            Bson::Date(_) => 9,
            Bson::Null => 0x0A,
            Bson::Int(_) => 0x10,
            Bson::Long(_) => 0x12,
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Bson::Double(v) => out.extend_from_slice(&v.to_le_bytes()),
            Bson::Str(s) => {
                out.extend_from_slice(&((s.len() + 1) as i32).to_le_bytes());
                out.extend_from_slice(s.as_bytes());
                out.push(0);
            }
            Bson::Doc(d) | Bson::Array(d) => out.extend_from_slice(d),
            Bson::Oid(o) => out.extend_from_slice(o),
            Bson::Bool(b) => out.push(u8::from(*b)),
            Bson::Date(ms) | Bson::Long(ms) => out.extend_from_slice(&ms.to_le_bytes()),
            Bson::Null => {}
            Bson::Int(v) => out.extend_from_slice(&v.to_le_bytes()),
        }
    }
}

/// The document before each collection's.
pub fn select(collection: &'static str) -> Vec<u8> {
    bson(&[("__cmd", Bson::Str("select")), ("collection", Bson::Str(collection))])
}

pub fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

/// A zip as Java's ZipOutputStream writes one: deflated entries with data
/// descriptors, then a central directory (left out: the reader never gets there).
pub fn zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, data) in entries {
        let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(data).unwrap();
        let deflated = e.finish().unwrap();
        out.extend_from_slice(LOCAL_HEADER);
        out.extend_from_slice(&[20, 0, 8, 0, 8, 0, 0, 0, 0, 0]); // version, flags (descriptor), deflate, time, date
        out.extend_from_slice(&[0; 12]); // crc and sizes: in the descriptor
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&deflated);
        out.extend_from_slice(DESCRIPTOR);
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&(deflated.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    }
    out.extend_from_slice(CENTRAL_HEADER);
    out
}

/// Encrypted as the official controller writes a backup, padded to whole blocks.
pub fn unf(zip: &[u8]) -> Vec<u8> {
    let mut buf = zip.to_vec();
    buf.resize(zip.len().div_ceil(16) * 16, 0);
    let len = buf.len();
    cbc::Encryptor::<Aes128>::new(KEY.into(), IV.into()).encrypt_padded::<NoPadding>(&mut buf, len).unwrap();
    buf
}

/// A backup of a made-up site: an AP with its key, an SSID, a named client, and what an
/// import leaves out.
/// (Its MACs are not of the 02:00:00 range `informdump sanitize` writes.)
pub fn backup() -> Vec<u8> {
    let oid = |n: u8| Bson::Oid([n; 12]);
    let mut db = Vec::new();
    for doc in [
        select("site"),
        bson(&[("_id", oid(1)), ("name", Bson::Str("default")), ("desc", Bson::Str("Default"))]),
        select("stat_5minutes"),
        bson(&[("_id", oid(9)), ("bytes", Bson::Long(1))]),
        select("admin"),
        bson(&[("_id", oid(8)), ("name", Bson::Str("root")), ("x_shadow", Bson::Str("$6$secret"))]),
        select("setting"),
        bson(&[("_id", oid(2)), ("key", Bson::Str("mgmt")), ("site_id", Bson::Str("s")), ("x_ssh_password", Bson::Str("pw"))]),
        bson(&[("_id", oid(3)), ("key", Bson::Str("super_smtp")), ("x_password", Bson::Str("mail"))]),
        select("device"),
        bson(&[
            ("_id", oid(4)),
            ("mac", Bson::Str("0a:00:00:00:00:01")),
            ("x_authkey", Bson::Str("00112233445566778899aabbccddeeff")),
            ("x_ssh_password", Bson::Str("left out")),
            ("radio_table", Bson::Array(bson(&[("0", Bson::Doc(bson(&[("radio", Bson::Str("na")), ("channel", Bson::Int(36))])))]))),
            ("adopted", Bson::Bool(true)),
            ("ip", Bson::Null),
        ]),
        select("user"),
        bson(&[("_id", oid(5)), ("mac", Bson::Str("0a:00:00:00:00:02")), ("name", Bson::Str("TV")), ("first_seen", Bson::Date(0))]),
        bson(&[("_id", oid(6)), ("mac", Bson::Str("0a:00:00:00:00:03")), ("hostname", Bson::Str("phone"))]),
        select("wlanconf"),
        bson(&[("_id", oid(7)), ("name", Bson::Str("Home")), ("minrate_ng_data_rate_kbps", Bson::Double(1000.5))]),
    ] {
        db.extend(doc);
    }
    unf(&zip(&[("db.gz", &gzip(&db)), ("db_stat.gz", &gzip(&[7; 1000])), ("sites/", b""), ("format", b"bson"), ("version", b"10.6.106")]))
}
