//! Vaults written by older releases must open, unchanged, with today's code.
//!
//! The files in `tests/fixtures/compat/` were produced by the code of the
//! release in their name (see the README there). They are never regenerated:
//! if this test fails, the code broke compatibility, not the fixture.

use std::fs;
use std::path::{Path, PathBuf};

use lav_core::{Entry, Vault};

const PASSWORD: &str = "uyumluluk-parolası-ğüş";
const KEYFILE_PASSWORD: &str = "anahtar-parolası";
/// 2026-01-01T00:00:00Z, the generator's base time.
const T: i64 = 1_767_225_600;

fn keyfile() -> Vec<u8> {
    (0u8..64)
        .map(|i| i.wrapping_mul(37).wrapping_add(11))
        .collect()
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/compat")
        .join(name)
}

/// A private copy, so opening / saving never touches the committed file.
struct Copy(PathBuf);

impl Copy {
    fn of(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("lav-compat-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join(name);
        fs::copy(fixture(name), &file).unwrap();
        Self(file)
    }
}

impl Drop for Copy {
    fn drop(&mut self) {
        if let Some(dir) = self.0.parent() {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

fn open(name: &str, keyed: bool) -> Vault {
    let path = fixture(name);
    if keyed {
        Vault::open_file(&path, KEYFILE_PASSWORD, Some(&keyfile())).unwrap()
    } else {
        Vault::open_file(&path, PASSWORD, None).unwrap()
    }
}

fn entry<'a>(v: &'a Vault, title: &str) -> &'a Entry {
    v.data
        .entries
        .iter()
        .find(|e| e.title == title)
        .unwrap_or_else(|| panic!("entry {title:?} missing"))
}

/// Everything the 0.2.0 generator wrote; later fixtures contain it too.
fn check_base(v: &Vault, name: &str) {
    let d = &v.data;
    assert_eq!(d.schema, 1);
    assert_eq!(d.name, name);
    assert_eq!(d.created, T);

    let root = d.groups.iter().find(|g| g.id == d.root).expect("root");
    assert_eq!(root.parent, None);
    let web = d
        .groups
        .iter()
        .find(|g| g.name == "Web siteleri")
        .expect("group");
    assert_eq!(web.parent, Some(d.root));
    assert_eq!(web.icon.as_deref(), Some("globe"));
    assert_eq!((web.created, web.modified), (T, T + 1));
    let sub = d
        .groups
        .iter()
        .find(|g| g.name == "İç içe klasör ğüşıöç")
        .expect("nested group");
    assert_eq!(sub.parent, Some(web.id));

    let e = entry(v, "Örnek site");
    assert_eq!(e.group, web.id);
    assert_eq!(e.username, "ayse@ornek.com.tr");
    assert_eq!(e.password.expose(), "p@ss wörd \u{1F511} \"quoted\"");
    assert_eq!(e.url, "https://ornek.com.tr/giris?x=1&y=2");
    assert_eq!(e.notes.expose(), "Satır 1\nSatır 2\n\tsekme");
    assert_eq!(
        e.totp.as_ref().map(|t| t.expose()),
        Some("otpauth://totp/Ornek:ayse?secret=JBSWY3DPEHPK3PXP&issuer=Ornek")
    );
    assert_eq!(e.tags, ["iş", "önemli"]);
    assert_eq!(e.fields.len(), 2);
    assert_eq!(
        (
            e.fields[0].name.as_str(),
            e.fields[0].value.expose(),
            e.fields[0].protected
        ),
        ("PIN", "1234", true)
    );
    assert_eq!(
        (
            e.fields[1].name.as_str(),
            e.fields[1].value.expose(),
            e.fields[1].protected
        ),
        ("Müşteri no", "987654", false)
    );
    assert_eq!(e.attachments.len(), 1);
    assert_eq!(e.attachments[0].name, "kurtarma.txt");
    assert_eq!(
        e.attachments[0].data.expose(),
        (0u8..=255).collect::<Vec<_>>()
    );
    assert!(e.favorite);
    assert_eq!(e.expires, Some(T + 86_400 * 365));
    assert_eq!((e.created, e.modified), (T, T + 100));
    assert_eq!(e.history.len(), 1);
    let h = &e.history[0];
    assert_eq!(
        (
            h.title.as_str(),
            h.username.as_str(),
            h.password.expose(),
            h.url.as_str()
        ),
        ("Eski başlık", "eski", "eski-parola", "http://eski.example")
    );
    assert_eq!(h.modified, T + 50);

    let p = entry(v, "Boş alanlı kayıt");
    assert_eq!(p.group, sub.id);
    assert!(p.username.is_empty() && p.password.is_empty() && p.totp.is_none());
    assert!(p.attachments.is_empty() && p.history.is_empty());
}

/// Fields that did not exist in 0.2.0 read as their defaults.
fn check_defaults_for_new_fields(v: &Vault) {
    let d = &v.data;
    assert_eq!(d.recycle_bin, None);
    assert!(d.description.is_empty());
    assert_eq!(d.history_limit, None);
    assert!(d.deleted.is_empty());
    assert!(d.groups.iter().all(|g| g.moved == 0));
    let e = entry(v, "Örnek site");
    assert!(e.icon.is_none() && !e.icon_on_request && e.autotype.is_none());
    assert!(e.fg_color.is_none() && e.bg_color.is_none() && e.moved == 0);
}

/// Everything the 0.12.0 generator added on top of the base.
fn check_full(v: &Vault) {
    let d = &v.data;
    assert_eq!(d.description, "Açıklama metni");
    assert_eq!(d.history_limit, Some(7));
    assert_eq!(d.deleted.len(), 1);
    assert_eq!(
        d.deleted[0].id,
        uuid::Uuid::from_u128(0x1234_5678_9abc_def0_1234_5678_9abc_def0)
    );
    assert_eq!(d.deleted[0].at, T + 70);
    assert!(d.groups.iter().all(|g| g.moved == T + 5));

    let e = entry(v, "Örnek site");
    let icon = e.icon.as_ref().expect("icon");
    assert_eq!(icon.png, [0x89, b'P', b'N', b'G', 1, 2, 3]);
    assert_eq!(icon.fetched, T + 10);
    assert!(e.icon_on_request);
    let at = e.autotype.as_ref().expect("autotype");
    assert_eq!(at.sequence, "{USERNAME}{TAB}{PASSWORD}{ENTER}");
    assert_eq!(at.window, "*Örnek*");
    assert!(!at.enabled);
    assert_eq!(e.fg_color.as_deref(), Some("#c62828"));
    assert_eq!(e.bg_color.as_deref(), Some("#fff3c4"));
    assert_eq!(e.moved, T + 60);
}

#[test]
fn v0_2_0_vaults_open_with_every_field_intact() {
    let v = open("v0.2.0-password.lav", false);
    assert_eq!(v.data.modified, T + 200);
    check_base(&v, "Uyumluluk kasası");
    check_defaults_for_new_fields(&v);

    let k = open("v0.2.0-keyfile.lav", true);
    check_base(&k, "Anahtar dosyalı");
    check_defaults_for_new_fields(&k);
}

#[test]
fn v0_12_0_vaults_open_with_every_field_intact() {
    let v = open("v0.12.0-password.lav", false);
    assert_eq!(v.data.modified, T + 200);
    check_base(&v, "Uyumluluk kasası");
    check_full(&v);

    let k = open("v0.12.0-keyfile.lav", true);
    check_base(&k, "Anahtar dosyalı");
    check_full(&k);
}

#[test]
fn old_vaults_still_refuse_wrong_credentials() {
    for name in ["v0.2.0-password.lav", "v0.12.0-password.lav"] {
        assert!(
            Vault::open_file(&fixture(name), "yanlış", None).is_err(),
            "{name}"
        );
    }
    for name in ["v0.2.0-keyfile.lav", "v0.12.0-keyfile.lav"] {
        // Right password, no key file / wrong key file.
        assert!(Vault::open_file(&fixture(name), KEYFILE_PASSWORD, None).is_err());
        assert!(Vault::open_file(&fixture(name), KEYFILE_PASSWORD, Some(&[0u8; 64])).is_err());
    }
}

/// Opening an old vault, editing and saving it with today's code keeps
/// everything and leaves the original as `.bak`, still openable.
#[test]
fn old_vaults_upgrade_in_place_without_losing_anything() {
    for (name, full) in [
        ("v0.2.0-password.lav", false),
        ("v0.12.0-password.lav", true),
    ] {
        let copy = Copy::of(name);
        let original = fs::read(&copy.0).unwrap();

        let mut v = Vault::open_file(&copy.0, PASSWORD, None).unwrap();
        let root = v.data.root;
        v.data.add_entry(Entry::new(root, "Yeni kayıt")).unwrap();
        v.save_file(&copy.0).unwrap();

        let again = Vault::open_file(&copy.0, PASSWORD, None).unwrap();
        check_base(&again, "Uyumluluk kasası");
        if full {
            check_full(&again);
        } else {
            check_defaults_for_new_fields(&again);
        }
        entry(&again, "Yeni kayıt");

        let bak = copy.0.with_extension("lav.bak");
        assert_eq!(
            fs::read(&bak).unwrap(),
            original,
            "{name}: .bak is the old file"
        );
        let old = Vault::open_file(&bak, PASSWORD, None).unwrap();
        assert!(old.data.entries.iter().all(|e| e.title != "Yeni kayıt"));
    }
}

/// A newer release may add fields this version does not know; the file must
/// still open (fields are read with defaults, unknown ones are ignored).
#[test]
fn unknown_fields_from_a_newer_release_are_tolerated() {
    use ciborium::value::Value;

    let v = open("v0.12.0-password.lav", false);
    let mut cbor = Vec::new();
    ciborium::into_writer(&v.data, &mut cbor).unwrap();
    let mut value: Value = ciborium::from_reader(cbor.as_slice()).unwrap();
    let Value::Map(top) = &mut value else {
        panic!("payload is a map")
    };
    top.push((Value::Text("future_field".into()), Value::Integer(7.into())));
    for (k, v) in top.iter_mut() {
        if k.as_text() == Some("entries") {
            for e in v.as_array_mut().unwrap() {
                if let Value::Map(m) = e {
                    m.push((Value::Text("future_entry_field".into()), Value::Bool(true)));
                }
            }
        }
    }
    let mut payload = Vec::new();
    ciborium::into_writer(&value, &mut payload).unwrap();
    let parsed: Result<lav_core::VaultData, _> = ciborium::from_reader(payload.as_slice());
    let parsed = parsed.expect("unknown fields must be ignored");
    assert_eq!(parsed.entries.len(), v.data.entries.len());
}

#[test]
fn a_fixture_is_never_silently_replaced() {
    // The committed files are the evidence; a regenerated one would prove
    // nothing. Their sizes are pinned so a rewrite shows up in review.
    for (name, len) in [
        ("v0.2.0-password.lav", 1563),
        ("v0.2.0-keyfile.lav", 1561),
        ("v0.12.0-password.lav", 1893),
        ("v0.12.0-keyfile.lav", 1891),
    ] {
        assert_eq!(fs::metadata(fixture(name)).unwrap().len(), len, "{name}");
    }
}
