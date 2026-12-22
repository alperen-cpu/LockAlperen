//! CSV import from other password managers (and our own CSV export).
//!
//! The file is untrusted plain text. It is read with a size limit, parsed by
//! a small RFC 4180 reader (quotes, doubled quotes, CR/LF inside quoted
//! cells, `,` or `;` as separator) with limits on rows, columns and cell
//! size, and the columns are recognised by their header names:
//!
//! | Source | Header |
//! |---|---|
//! | Chrome, Edge, Brave, Opera | `name,url,username,password,note` |
//! | Firefox | `url,username,password,httpRealm,…` |
//! | Bitwarden | `folder,favorite,type,name,notes,fields,…,login_uri,login_username,login_password,login_totp` |
//! | KeePassXC | `Group,Title,Username,Password,URL,Notes,TOTP,…` |
//! | 1Password | `Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes` |
//! | LockAlperen | `Klasör,Başlık,Kullanıcı adı,Parola,Web sitesi,Notlar,TOTP,Etiketler` |
//!
//! Any other column with a value becomes a hidden custom field, except known
//! metadata (dates, ids). Entries go under a new top-level folder; nothing
//! that exists is changed. Site icons of imported entries are fetched only
//! on request (as for KeePass imports).

use lav_core::{CustomField, Entry, SecretString, VaultData};
use serde::Serialize;

use crate::import::{MAX_DEPTH, MAX_ENTRIES, MAX_FIELD_BYTES, MAX_GROUPS};

pub const MAX_CSV_BYTES: usize = 64 * 1024 * 1024;
const MAX_COLUMNS: usize = 256;
/// Nested folders from a "Group" / "folder" path, at most this deep.
const MAX_FOLDER_DEPTH: usize = 16;

pub const NOT_UTF8: &str =
    "CSV dosyası UTF-8 değil. Dosyayı UTF-8 olarak kaydedip yeniden deneyin \
     (Excel: Farklı Kaydet › \"CSV UTF-8\").";
pub const TOO_LARGE: &str = "CSV dosyası çok büyük (en fazla 64 MiB).";
pub const BAD_CSV: &str = "CSV dosyası okunamadı: tırnak işaretleri kapanmıyor ya da biçim bozuk.";
pub const UNKNOWN_COLUMNS: &str = "CSV dosyasının sütunları tanınmadı. İlk satırda en az bir \
     \"password\", \"username\" ya da \"url\" sütunu olmalı (Chrome, Firefox, Bitwarden, KeePassXC, \
     1Password ya da LockAlperen biçimi).";
pub const TOO_MUCH: &str = "CSV dosyası çok fazla satır ya da sütun, ya da çok büyük hücreler \
     içeriyor. İçe aktarılmadı.";
pub const EMPTY: &str = "CSV dosyasında içe aktarılacak kayıt yok.";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    /// The recognised source, shown to the user ("Bitwarden", "Chrome"...).
    pub source: String,
    pub entries: usize,
    pub groups: usize,
    pub totp: usize,
    pub custom_fields: usize,
    /// Rows with nothing in them (or Bitwarden folder-only rows).
    pub skipped_empty: usize,
    pub folder: String,
}

/// Decodes the file: UTF-8 (with or without BOM) only.
pub fn decode(bytes: &[u8]) -> Result<&str, &'static str> {
    if bytes.len() > MAX_CSV_BYTES {
        return Err(TOO_LARGE);
    }
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    std::str::from_utf8(bytes).map_err(|_| NOT_UTF8)
}

/// `,` unless the header line has more `;` than `,` outside quotes (Excel
/// in a Turkish locale saves with `;`).
fn separator(text: &str) -> char {
    let (mut comma, mut semi, mut quoted) = (0, 0, false);
    for c in text.chars() {
        match c {
            '"' => quoted = !quoted,
            ',' if !quoted => comma += 1,
            ';' if !quoted => semi += 1,
            '\n' if !quoted => break,
            _ => {}
        }
    }
    if semi > comma {
        ';'
    } else {
        ','
    }
}

/// RFC 4180 reader with limits. Blank lines are dropped.
pub fn parse(text: &str) -> Result<Vec<Vec<String>>, &'static str> {
    let sep = separator(text);
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut cell = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    let mut end_row = |row: &mut Vec<String>, cell: &mut String| -> Result<(), &'static str> {
        row.push(std::mem::take(cell));
        let blank = row.iter().all(|c| c.trim().is_empty());
        if !blank {
            if rows.len() > MAX_ENTRIES {
                return Err(TOO_MUCH);
            }
            rows.push(std::mem::take(row));
        }
        row.clear();
        Ok(())
    };
    while let Some(c) = chars.next() {
        if quoted {
            match c {
                '"' if chars.peek() == Some(&'"') => {
                    chars.next();
                    cell.push('"');
                }
                '"' => quoted = false,
                _ => cell.push(c),
            }
        } else {
            match c {
                '"' if cell.is_empty() => quoted = true,
                c if c == sep => {
                    row.push(std::mem::take(&mut cell));
                    if row.len() > MAX_COLUMNS {
                        return Err(TOO_MUCH);
                    }
                }
                '\r' if chars.peek() == Some(&'\n') => {}
                '\n' | '\r' => end_row(&mut row, &mut cell)?,
                _ => cell.push(c),
            }
        }
        if cell.len() > MAX_FIELD_BYTES {
            return Err(TOO_MUCH);
        }
    }
    if quoted {
        return Err(BAD_CSV);
    }
    if !cell.is_empty() || !row.is_empty() {
        end_row(&mut row, &mut cell)?;
    }
    Ok(rows)
}

/// Which column holds what. Indexes into a row.
#[derive(Debug, Default)]
struct Columns {
    title: Option<usize>,
    username: Option<usize>,
    password: Option<usize>,
    url: Option<usize>,
    notes: Option<usize>,
    totp: Option<usize>,
    group: Option<usize>,
    tags: Option<usize>,
    /// Bitwarden "fields": `name: value` lines.
    bitwarden_fields: Option<usize>,
    /// Bitwarden "type": rows of type "note", "card"... are kept as entries.
    extra: Vec<(usize, String)>,
}

/// Column names (lowercased, trimmed) that are metadata, never imported.
const IGNORED: &[&str] = &[
    "type",
    "favorite",
    "reprompt",
    "archived",
    "icon",
    "last modified",
    "created",
    "guid",
    "httprealm",
    "formactionorigin",
    "timecreated",
    "timelastused",
    "timepasswordchanged",
    "login_fido2credentials",
];

fn columns(header: &[String]) -> Result<Columns, &'static str> {
    let mut c = Columns::default();
    for (i, raw) in header.iter().enumerate() {
        let name = raw.trim().trim_start_matches('\u{feff}').to_lowercase();
        let slot = match name.as_str() {
            "name" | "title" | "başlık" => &mut c.title,
            "username" | "login_username" | "user name" | "login" | "kullanıcı adı" => {
                &mut c.username
            }
            "password" | "login_password" | "parola" => &mut c.password,
            "url" | "login_uri" | "uri" | "website" | "web site" | "web sitesi" => &mut c.url,
            "note" | "notes" | "notlar" => &mut c.notes,
            "totp" | "login_totp" | "otpauth" | "otp" | "one-time password" => &mut c.totp,
            "folder" | "group" | "grouping" | "klasör" => &mut c.group,
            "tags" | "etiketler" => &mut c.tags,
            "fields" => &mut c.bitwarden_fields,
            n if IGNORED.contains(&n) || n.is_empty() => continue,
            _ => {
                c.extra.push((i, raw.trim().chars().take(255).collect()));
                continue;
            }
        };
        // The first column of a kind wins; a duplicate becomes a field.
        if slot.is_none() {
            *slot = Some(i);
        } else {
            c.extra.push((i, raw.trim().chars().take(255).collect()));
        }
    }
    if c.password.is_none() && c.username.is_none() && c.url.is_none() {
        return Err(UNKNOWN_COLUMNS);
    }
    Ok(c)
}

/// A short name for the source, from the header (shown in the summary).
fn source_name(header: &[String]) -> &'static str {
    let h: Vec<String> = header.iter().map(|s| s.trim().to_lowercase()).collect();
    let has = |n: &str| h.iter().any(|x| x == n);
    if has("login_password") {
        "Bitwarden"
    } else if has("klasör") && has("parola") {
        "LockAlperen"
    } else if has("httprealm") {
        "Firefox"
    } else if has("otpauth") && has("archived") {
        "1Password"
    } else if has("group") && has("title") && has("last modified") {
        "KeePassXC"
    } else if h == ["name", "url", "username", "password", "note"]
        || h == ["name", "url", "username", "password"]
    {
        "Chrome / Edge / Brave"
    } else {
        "CSV"
    }
}

/// Our own export prefixes cells starting with `= + - @ TAB CR` with `'` so
/// spreadsheets do not run them as formulas (session::csv_cell). Undo that.
fn unescape_own(s: &str) -> &str {
    match s.strip_prefix('\'') {
        Some(rest)
            if matches!(
                rest.chars().next(),
                Some('=' | '+' | '-' | '@' | '\t' | '\r')
            ) =>
        {
            rest
        }
        _ => s,
    }
}

/// The host of a URL-ish string, for a title when the file has none.
fn host_of(url: &str) -> Option<String> {
    let u = url.trim();
    let rest = u.split_once("://").map_or(u, |(_, r)| r);
    let host = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?;
    let host = host.split(':').next()?.trim_start_matches("www.");
    (!host.is_empty()).then(|| host.chars().take(255).collect())
}

/// Adds the rows to `data` under a new top-level folder.
pub fn convert(
    rows: &[Vec<String>],
    data: &mut VaultData,
    folder: &str,
) -> Result<Summary, &'static str> {
    let (header, body) = rows.split_first().ok_or(EMPTY)?;
    let cols = columns(header)?;
    let source = source_name(header);
    let own = source == "LockAlperen";
    let keepassxc = source == "KeePassXC";
    let cell = |row: &Vec<String>, i: Option<usize>| -> String {
        let v = i.and_then(|i| row.get(i)).map_or("", |s| s.as_str());
        if own {
            unescape_own(v).to_owned()
        } else {
            v.to_owned()
        }
    };

    let top = data.add_group(data.root, folder).map_err(|_| TOO_MUCH)?;
    let mut s = Summary {
        source: source.to_owned(),
        entries: 0,
        groups: 0,
        totp: 0,
        custom_fields: 0,
        skipped_empty: 0,
        folder: folder.to_owned(),
    };
    // Folder path -> our group id, so each folder is made once.
    let mut made: std::collections::HashMap<Vec<String>, uuid::Uuid> = Default::default();

    for row in body {
        let title = cell(row, cols.title);
        let username = cell(row, cols.username);
        let password = cell(row, cols.password);
        let url = cell(row, cols.url);
        let notes = cell(row, cols.notes);
        let totp = cell(row, cols.totp);
        if [&title, &username, &password, &url, &notes, &totp]
            .iter()
            .all(|v| v.trim().is_empty())
        {
            s.skipped_empty += 1;
            continue;
        }

        // Folder path: "a/b" (Bitwarden, KeePassXC with its root first).
        let mut path: Vec<String> = cell(row, cols.group)
            .split(['/', '\\'])
            .map(|p| p.trim().chars().take(255).collect::<String>())
            .filter(|p| !p.is_empty())
            .collect();
        if keepassxc && path.len() > 1 {
            path.remove(0);
        }
        path.truncate(MAX_FOLDER_DEPTH.min(MAX_DEPTH));
        let mut parent = top;
        for depth in 1..=path.len() {
            let key = path[..depth].to_vec();
            parent = match made.get(&key) {
                Some(id) => *id,
                None => {
                    if made.len() >= MAX_GROUPS {
                        return Err(TOO_MUCH);
                    }
                    let id = data
                        .add_group(parent, key[depth - 1].clone())
                        .map_err(|_| TOO_MUCH)?;
                    made.insert(key, id);
                    s.groups += 1;
                    id
                }
            };
        }

        let shown = if !title.trim().is_empty() {
            title.trim().to_owned()
        } else {
            host_of(&url)
                .or_else(|| (!username.trim().is_empty()).then(|| username.trim().to_owned()))
                .unwrap_or_else(|| "Adsız kayıt".to_owned())
        };
        let mut e = Entry::new(parent, shown);
        e.username = username;
        e.password = SecretString::new(password);
        e.url = url;
        e.notes = SecretString::new(notes);
        e.icon_on_request = true;
        if let Some(t) = cols.tags {
            e.tags = cell(row, Some(t))
                .split([',', ';'])
                .map(|t| t.trim().chars().take(128).collect::<String>())
                .filter(|t| !t.is_empty())
                .take(64)
                .collect();
        }
        let totp = totp.trim();
        if !totp.is_empty() {
            if crate::totp::Totp::parse(totp).is_some() {
                e.totp = Some(SecretString::new(totp));
                s.totp += 1;
            } else {
                // Not a code we can generate: keep it, hidden, as a field.
                e.fields.push(CustomField {
                    name: "TOTP".into(),
                    value: SecretString::new(totp),
                    protected: true,
                });
                s.custom_fields += 1;
            }
        }
        if let Some(i) = cols.bitwarden_fields {
            for line in cell(row, Some(i)).lines().take(256) {
                let (name, value) = line.split_once(": ").unwrap_or(("Alan", line));
                if value.is_empty() {
                    continue;
                }
                e.fields.push(CustomField {
                    name: name.trim().chars().take(255).collect(),
                    value: SecretString::new(value),
                    protected: true,
                });
                s.custom_fields += 1;
            }
        }
        for (i, name) in &cols.extra {
            let v = cell(row, Some(*i));
            if v.trim().is_empty() || e.fields.len() >= 256 {
                continue;
            }
            e.fields.push(CustomField {
                name: name.clone(),
                value: SecretString::new(v),
                protected: true,
            });
            s.custom_fields += 1;
        }
        data.add_entry(e).map_err(|_| TOO_MUCH)?;
        s.entries += 1;
    }
    if s.entries == 0 {
        return Err(EMPTY);
    }
    data.repair_structure();
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn import(text: &str) -> (VaultData, Summary) {
        let mut d = VaultData::new("t");
        let rows = parse(decode(text.as_bytes()).unwrap()).unwrap();
        let s = convert(&rows, &mut d, "CSV").unwrap();
        (d, s)
    }

    fn entry<'a>(d: &'a VaultData, title: &str) -> &'a Entry {
        d.entries.iter().find(|e| e.title == title).unwrap()
    }

    #[test]
    fn reader_handles_quotes_newlines_and_separators() {
        let rows = parse("a,\"b,c\",\"d \"\"q\"\"\"\r\n\"x\ny\",,z\n\n").unwrap();
        assert_eq!(rows, [vec!["a", "b,c", "d \"q\""], vec!["x\ny", "", "z"]]);
        // Excel (Turkish locale) uses ';'.
        let rows = parse("name;password\r\nA;p,1\r\n").unwrap();
        assert_eq!(rows, [vec!["name", "password"], vec!["A", "p,1"]]);
        assert_eq!(parse("a,\"open"), Err(BAD_CSV));
        assert_eq!(parse(""), Ok(vec![]));
    }

    #[test]
    fn reader_limits_columns_and_cells() {
        let wide = vec!["x"; MAX_COLUMNS + 2].join(",");
        assert_eq!(parse(&wide), Err(TOO_MUCH));
        let big = format!("\"{}\"", "a".repeat(MAX_FIELD_BYTES + 1));
        assert_eq!(parse(&big), Err(TOO_MUCH));
    }

    #[test]
    fn decode_needs_utf8_and_drops_the_bom() {
        assert_eq!(decode(b"\xEF\xBB\xBFa,b"), Ok("a,b"));
        assert_eq!(decode(b"\xFE\xFDbad"), Err(NOT_UTF8));
    }

    #[test]
    fn chrome() {
        let (d, s) = import(
            "name,url,username,password,note\n\
             GitHub,https://github.com/login,ayse,gh-pass,kurtarma kodu\n\
             ,https://www.ornek.com:8443/x,ali,p2,\n",
        );
        assert_eq!(s.source, "Chrome / Edge / Brave");
        assert_eq!(s.entries, 2);
        let gh = entry(&d, "GitHub");
        assert_eq!(
            (gh.username.as_str(), gh.password.expose()),
            ("ayse", "gh-pass")
        );
        assert_eq!(gh.notes.expose(), "kurtarma kodu");
        assert!(gh.icon_on_request);
        // No name: the host is the title.
        entry(&d, "ornek.com");
    }

    #[test]
    fn firefox_ignores_its_metadata_columns() {
        let (d, s) = import(
            "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\n\
             \"https://site.example\",\"u\",\"p\",,\"https://site.example\",\"{abc}\",\"1700000000000\",\"1700000000000\",\"1700000000000\"\n",
        );
        assert_eq!(s.source, "Firefox");
        let e = entry(&d, "site.example");
        assert!(e.fields.is_empty(), "no metadata as fields");
    }

    #[test]
    fn bitwarden_folders_fields_and_totp() {
        let (d, s) = import(
            "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
             İş/Sunucular,1,login,VPN,not,\"PIN: 1234\nBölge: eu\",0,https://vpn.example,ayse,vpn-pass,JBSWY3DPEHPK3PXP\n\
             ,,note,Güvenli not,gizli metin,,0,,,,\n\
             İş,,login,Jira,,,0,https://jira.example,ayse,j,otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1\n",
        );
        assert_eq!(s.source, "Bitwarden");
        assert_eq!((s.entries, s.groups, s.totp), (3, 2, 1));
        let vpn = entry(&d, "VPN");
        assert_eq!(vpn.totp.as_ref().unwrap().expose(), "JBSWY3DPEHPK3PXP");
        assert_eq!(vpn.fields.len(), 2);
        assert_eq!(
            (vpn.fields[0].name.as_str(), vpn.fields[0].value.expose()),
            ("PIN", "1234")
        );
        assert!(vpn.fields.iter().all(|f| f.protected));
        let servers = d.groups.iter().find(|g| g.name == "Sunucular").unwrap();
        let work = d.groups.iter().find(|g| g.name == "İş").unwrap();
        assert_eq!(servers.parent, Some(work.id));
        assert_eq!(vpn.group, servers.id);
        assert_eq!(entry(&d, "Jira").group, work.id, "İş made once");
        // An unusable TOTP value is kept as a hidden field.
        let jira = entry(&d, "Jira");
        assert!(jira.totp.is_none());
        assert_eq!(jira.fields[0].name, "TOTP");
        assert_eq!(entry(&d, "Güvenli not").notes.expose(), "gizli metin");
    }

    #[test]
    fn keepassxc_drops_its_root_folder() {
        let (d, s) = import(
            "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\",\"Icon\",\"Last Modified\",\"Created\"\n\
             \"Root/Banka\",\"Banka\",\"123\",\"b\",\"\",\"\",\"\",\"0\",\"2026-01-01T00:00:00Z\",\"2026-01-01T00:00:00Z\"\n\
             \"Root\",\"Kök kayıt\",\"u\",\"p\",\"\",\"\",\"\",\"0\",\"\",\"\"\n",
        );
        assert_eq!(s.source, "KeePassXC");
        assert_eq!(s.groups, 2, "Banka and Root (single-segment path is kept)");
        let bank = d.groups.iter().find(|g| g.name == "Banka").unwrap();
        assert_eq!(entry(&d, "Banka").group, bank.id);
        assert!(entry(&d, "Banka").fields.is_empty());
    }

    #[test]
    fn onepassword_tags_and_otp() {
        let (d, s) = import(
            "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\n\
             Mail,https://mail.example,a,m,otpauth://totp/x?secret=JBSWY3DPEHPK3PXP,false,false,\"iş;önemli\",n\n",
        );
        assert_eq!(s.source, "1Password");
        let m = entry(&d, "Mail");
        assert!(m.totp.is_some());
        assert_eq!(m.tags, ["iş", "önemli"]);
    }

    /// Our own export, including values our formula guard prefixed with '.
    #[test]
    fn our_own_export_round_trips() {
        use crate::session::csv_cell;
        let header = "\"Klasör\",\"Başlık\",\"Kullanıcı adı\",\"Parola\",\"Web sitesi\",\"Notlar\",\"TOTP\",\"Etiketler\"\r\n";
        let row = [
            "Web",
            "Site",
            "@ayse",
            "-p=1+2",
            "https://s.example",
            "=SUM(A1)",
            "",
            "a, b",
        ]
        .map(csv_cell)
        .join(",");
        let (d, s) = import(&format!("\u{feff}{header}{row}\r\n"));
        assert_eq!(s.source, "LockAlperen");
        let e = entry(&d, "Site");
        assert_eq!(e.username, "@ayse");
        assert_eq!(e.password.expose(), "-p=1+2");
        assert_eq!(e.notes.expose(), "=SUM(A1)");
        assert_eq!(e.tags, ["a", "b"]);
    }

    #[test]
    fn unknown_extra_columns_become_hidden_fields() {
        let (d, s) = import("title,password,Security question\nBank,p,Annemin kızlık soyadı\n");
        assert_eq!(s.custom_fields, 1);
        let f = &entry(&d, "Bank").fields[0];
        assert_eq!(f.name, "Security question");
        assert!(f.protected);
    }

    #[test]
    fn unknown_or_empty_files_are_refused() {
        let mut d = VaultData::new("t");
        let rows = parse("a,b,c\n1,2,3\n").unwrap();
        assert_eq!(convert(&rows, &mut d, "CSV").err(), Some(UNKNOWN_COLUMNS));
        let rows = parse("name,password\n,\n").unwrap();
        assert_eq!(convert(&rows, &mut d, "CSV").err(), Some(EMPTY));
        assert_eq!(convert(&[], &mut d, "CSV").err(), Some(EMPTY));
    }
}
