//! Site-wide device settings: the LED and outdoor defaults, the APs' SSH
//! access, remote syslog, SNMP, NTP, country and time zone.
//! Changes go through [`crate::settings::change`], so they can be previewed
//! per AP like SSID and AP edits.

use apcfg::{flag, is_ntp_server};
use axum::extract::State;
use serde_json::{Value, json};
use std::sync::LazyLock;

use crate::api::{ApiError, AppState, Json, Query};
use crate::settings::Kind::{Bool, Enum, Int};
use crate::settings::{COUNTRIES, Patch, PreviewQuery, array_mut, band_name, copy_fields, country, dedup_in_order, docs, docs_mut, illegal_fixed_channel, mgmt_flag, num, pick, radio_width, record_label, setting, setting_mut, str_field, timezone};

/// The servers automatic NTP stands for.
const NTP_POOL: [&str; 4] = ["0.ubnt.pool.ntp.org", "1.ubnt.pool.ntp.org", "2.ubnt.pool.ntp.org", "3.ubnt.pool.ntp.org"];
/// The `ntp` setting's four servers, in order.
const NTP_KEYS: [&str; 4] = ["ntp_server_1", "ntp_server_2", "ntp_server_3", "ntp_server_4"];

/// Sets fixed channels that the site's country and the APs' indoor/outdoor
/// mode no longer allow back to auto, as the official controller does when
/// the country changes. Returns them as "AP 5 GHz channel 44" lines.
fn reset_illegal_channels(state: &mut Value) -> Vec<String> {
    let c = country(state);
    let site_outdoor = mgmt_flag(state, "outdoor_mode_enabled");
    // Each AP's radios' widths, read before the records are borrowed to change them.
    let widths: Vec<Vec<i64>> = docs(state, "devices").map(|d| d["radio_table"].as_array().into_iter().flatten().map(|r| radio_width(state, r)).collect()).collect();
    let mut out = Vec::new();
    for (d, widths) in docs_mut(state, "devices").zip(widths) {
        let o = apcfg::override_of(d, "outdoor_mode_override", site_outdoor);
        let name = record_label(d, "?");
        for (r, width) in d["radio_table"].as_array_mut().into_iter().flatten().zip(widths) {
            if let Some(ch) = illegal_fixed_channel(c, r, width, o) {
                out.push(format!("AP {name} {} channel {ch} → auto", band_name(r["radio"].as_str().unwrap_or(""))));
                r["channel"] = json!("auto");
            }
        }
    }
    out
}

const SECRETS: &[&str] = &["x_ssh_password", "x_ssh_sha512passwd", "x_ssh_md5passwd", "x_password"];

/// The `setting` documents [`apply_site`] can change (Channel AI's follows the country).
const SITE_KEYS: [&str; 8] = ["mgmt", "super_mgmt", "rsyslogd", "ntp", "snmp", "country", "locale", "radio_ai"];

/// Makes the SSH password's SHA-512 hash for a password and rounds, or says why not.
type Hasher<'a> = &'a dyn Fn(&str, u32) -> Result<String, String>;

/// Hashes there and then: for a preview, which runs off the engine, and for tests.
fn hash_now(pw: &str, rounds: u32) -> Result<String, String> {
    Ok(crate::ssh::sha512_crypt(pw, rounds))
}

/// Applies a patch: `{ mgmt: {...}, super_mgmt: {...}, rsyslogd: {...}, snmp: {...}, ntp: {...}, country, timezone }`.
pub fn apply_site(state: &mut Value, p: &Value) -> Result<String, String> {
    apply_site_with(state, p, &hash_now)
}

/// The hashes a save needs, made before it, off the engine: (password, rounds, hash).
type Hashes = Vec<(String, u32, String)>;

/// A save with the hashes made for it: the engine, which handles the APs' informs,
/// runs no SHA-512 (about 50 ms at the most rounds on a laptop, more on a small
/// host). Hashes missing mean the
/// settings changed since they were made (another password stored).
fn apply_site_hashed(state: &mut Value, (p, hashes): &(Value, Hashes)) -> Result<String, String> {
    apply_site_with(state, p, &|pw, rounds| {
        hashes.iter().find(|(p, r, _)| p == pw && *r == rounds).map(|h| h.2.clone()).ok_or_else(|| "the SSH settings changed while saving: try again".to_string())
    })
}

fn apply_site_with(state: &mut Value, p: &Value, hash: Hasher) -> Result<String, String> {
    let before = SITE_KEYS.map(|k| setting(state, k).clone());
    let rules_before = (country(state), mgmt_flag(state, "outdoor_mode_enabled"));
    let mut notes: Vec<String> = Vec::new();
    if !p["mgmt"].is_null() {
        site_mgmt(setting_mut(state, "mgmt"), &p["mgmt"], &mut notes, hash)?;
    }
    if !p["super_mgmt"].is_null() {
        site_analytics(state, &p["super_mgmt"])?;
    }
    if !p["rsyslogd"].is_null() {
        site_syslog(setting_mut(state, "rsyslogd"), &p["rsyslogd"])?;
    }
    if !p["ntp"].is_null() {
        site_ntp(setting_mut(state, "ntp"), &p["ntp"])?;
    }
    if !p["snmp"].is_null() {
        site_snmp(setting_mut(state, "snmp"), &p["snmp"], &mut notes)?;
    }
    site_region(state, p)?;

    // The country and the outdoor default decide which fixed channels are legal:
    // when either changes, fixed channels no longer allowed go back to auto.
    // Other saves leave the channels alone.
    if (country(state), mgmt_flag(state, "outdoor_mode_enabled")) != rules_before {
        notes.extend(reset_illegal_channels(state));
    }
    if country(state) != rules_before.0 && !setting(state, "radio_ai").is_null() {
        // Channel AI's channel lists follow the country.
        crate::channelai::apply_settings(state, &json!({}))?;
    }

    let mut changed = changed_settings(&before, state);
    changed.extend(notes);
    dedup_in_order(&mut changed);
    Ok(if changed.is_empty() { "site settings: nothing changed".into() } else { format!("site settings: {}", changed.join(", ")) })
}

/// The fields of the [`SITE_KEYS`] documents that differ from `before` (taken
/// in that order), as "key.field" (secrets left out: they are summed up as
/// e.g. "SSH password" by the editors).
fn changed_settings(before: &[Value; SITE_KEYS.len()], state: &Value) -> Vec<String> {
    let mut changed = Vec::new();
    for (key, old) in SITE_KEYS.iter().zip(before) {
        for (k, v) in setting(state, key).as_object().into_iter().flatten() {
            if old[k] != *v && !SECRETS.contains(&k.as_str()) && !matches!(k.as_str(), "key" | "site_id") {
                changed.push(match k.as_str() {
                    "x_ssh_keys" => "SSH keys".to_string(),
                    "apctl_ssh_key" => "apctl's SSH key".to_string(),
                    _ => format!("{key}.{k}"),
                });
            }
        }
    }
    changed
}

/// LEDs, the outdoor default and the APs' SSH access (`mgmt`). `apctl_ssh_key` is
/// apctl's own: whether the APs list apctl's SSH key (see `ssh::OwnKey`).
fn site_mgmt(doc: &mut Value, m: &Value, notes: &mut Vec<String>, hash: Hasher) -> Result<(), String> {
    let flags = [("led_enabled", Bool), ("outdoor_mode_enabled", Bool), ("x_ssh_enabled", Bool), ("x_ssh_auth_password_enabled", Bool), ("x_ssh_bind_wildcard", Bool), ("apctl_ssh_key", Bool)];
    copy_fields(m, doc, &flags)?;
    // The official controller turns this on with every save of these settings; the
    // features it gates (band steering, minimum signal and more) need it.
    doc["advanced_feature_enabled"] = json!(true);
    if let Some(u) = str_field(m, "x_ssh_username")?.map(str::trim) {
        let ok = (1..=30).contains(&u.len())
            && u.chars().enumerate().all(|(i, c)| c.is_ascii_alphanumeric() || c == '_' || i > 0 && matches!(c, '-' | '.'))
            && u != "root";
        if !ok {
            return Err("the SSH user name must be 1 to 30 letters, digits, '_', '-' or '.', starting with a letter, digit or '_' (and not root)".into());
        }
        doc["x_ssh_username"] = json!(u);
    }
    // apctl's own: how many rounds the password's hash takes. Not stored; the hash says.
    let rounds = match &m["ssh_hash_rounds"] {
        Value::Null => None,
        r => Some(r.as_u64().and_then(|r| u32::try_from(r).ok()).filter(|r| crate::ssh::SSH_HASH_ROUNDS_RANGE.contains(r)).ok_or_else(|| {
            let (lo, hi) = (crate::ssh::SSH_HASH_ROUNDS_RANGE.start(), crate::ssh::SSH_HASH_ROUNDS_RANGE.end());
            format!("the SSH password hash takes {lo} to {hi} rounds")
        })?),
    };
    if let Some(pw) = str_field(m, "x_ssh_password")? {
        set_ssh_password_with(doc, pw, rounds, hash)?;
        notes.push("SSH password".into());
    } else if let Some(r) = rounds
        && hash_rounds(doc) != Some(r)
    {
        // The same password, hashed again: apctl keeps it for its own logins.
        let pw = doc["x_ssh_password"].as_str().filter(|p| !p.is_empty()).ok_or("apctl has no SSH password to hash again: set one with the new rounds")?.to_string();
        doc["x_ssh_sha512passwd"] = json!(hash(&pw, r)?);
        notes.push("SSH password hash rounds".into());
    }
    if !m["x_ssh_keys"].is_null() {
        let keys = ssh_keys(&m["x_ssh_keys"], &doc["x_ssh_keys"])?;
        doc["x_ssh_keys"] = json!(keys);
    }
    let keys = doc["x_ssh_keys"].as_array().is_some_and(|k| !k.is_empty()) || flag(doc, "apctl_ssh_key", false);
    if flag(doc, "x_ssh_enabled", true) && !flag(doc, "x_ssh_auth_password_enabled", true) && !keys {
        return Err("with password logins off, SSH needs at least one key, or apctl's own".into());
    }
    Ok(())
}

/// Whether the APs send Ubiquiti their reports (`super_mgmt.enable_analytics`,
/// `system.analytics.status` in their config): reboots, faults and crashes.
fn site_analytics(state: &mut Value, m: &Value) -> Result<(), String> {
    if setting(state, "super_mgmt").is_null() {
        // Controller-wide, as the official controller keeps it: in no site.
        array_mut(state, "setting").push(json!({ "key": "super_mgmt" }));
    }
    copy_fields(m, setting_mut(state, "super_mgmt"), &[("enable_analytics", Bool)])
}

/// Remote syslog and netconsole (`rsyslogd`).
fn site_syslog(doc: &mut Value, r: &Value) -> Result<(), String> {
    copy_fields(r, doc, &[("debug", Bool), ("netconsole_enabled", Bool), ("port", Int(1, 65535)), ("netconsole_port", Int(1, 65535))])?;
    // Off, to apctl ("Network Application"), or to a server, saved as the official UI does.
    match str_field(r, "mode")? {
        None => {}
        Some("off") => {
            doc["enabled"] = json!(false);
            doc["log_all_contents"] = json!(true);
        }
        Some("controller") => {
            doc["enabled"] = json!(true);
            doc["this_controller"] = json!(true);
            doc["log_all_contents"] = json!(true);
            doc["netconsole_enabled"] = json!(false);
        }
        Some("server") => {
            doc["enabled"] = json!(true);
            doc["this_controller"] = json!(false);
            doc["log_all_contents"] = json!(true);
        }
        Some(_) => return Err("the syslog mode must be off, controller or server".into()),
    }
    // Off as the official UI saves it, read from the result whatever the patch named
    // (the render, as the official's, sends netconsole with syslog off too).
    if !flag(doc, "enabled", false) {
        for k in ["this_controller", "debug", "netconsole_enabled"] {
            doc[k] = json!(false);
        }
    }
    doc["this_controller_encrypted_only"] = json!(false);
    // The syslog server and the netconsole host: an IPv4 address or a name, as a time server.
    for key in ["ip", "netconsole_host"] {
        if let Some(h) = str_field(r, key)?.map(str::trim) {
            if !h.is_empty() && !is_ntp_server(h) {
                return Err(format!("{h} is not a host name or IPv4 address"));
            }
            doc[key] = json!(h);
        }
    }
    let doc = &*doc;
    let on = |k: &str| flag(doc, k, false);
    if on("enabled") && !on("this_controller") && doc["ip"].as_str().is_none_or(str::is_empty) {
        return Err("remote syslog needs a server".into());
    }
    if on("netconsole_enabled") && doc["netconsole_host"].as_str().is_none_or(str::is_empty) {
        return Err("netconsole needs a host".into());
    }
    Ok(())
}

/// The APs' time servers (`ntp`).
fn site_ntp(doc: &mut Value, n: &Value) -> Result<(), String> {
    let was_manual = reads_manual(doc);
    copy_fields(n, doc, &[("setting_preference", Enum(&["auto", "manual"]))])?;
    // The servers named, checked whatever the mode.
    let mut named: [Option<&str>; 4] = [None; 4];
    for (h, k) in named.iter_mut().zip(NTP_KEYS) {
        *h = str_field(n, k)?.map(str::trim);
        if let Some(h) = h.filter(|h| !h.is_empty() && !is_ntp_server(h)) {
            return Err(format!("{h} is not a host name or IPv4 address"));
        }
    }
    // Servers named on a list that reads as manual (one imported with another preference)
    // are edited as manual, as the form shows it, when the patch names no preference.
    if was_manual && n["setting_preference"].is_null() && named.iter().any(Option::is_some) {
        doc["setting_preference"] = json!("manual");
    }
    if doc["setting_preference"].as_str() == Some("auto") {
        // Automatic is the pool, as the official controller restores it on going back to
        // it: the render sends the stored servers whatever the preference says.
        for (k, h) in NTP_KEYS.iter().zip(NTP_POOL) {
            doc[*k] = json!(h);
        }
        // Automatic uses the pool: other servers named with it are refused (the pool's own, as read back, pass).
        if let Some(h) = named.iter().zip(NTP_KEYS).find_map(|(h, k)| h.filter(|h| !h.is_empty() && doc[k].as_str() != Some(h))) {
            return Err(format!("{h}: time servers are set only with manual NTP"));
        }
    } else if named.iter().any(Option::is_some) || !was_manual && doc["setting_preference"].as_str() == Some("manual") {
        // The servers named replace those stored, and the four close up. Coming
        // from automatic, the pool's servers are no choice of the user's: the
        // ones not named are blank (all four when none is named).
        let mut list = Vec::new();
        for (h, k) in named.into_iter().zip(NTP_KEYS) {
            let h = match h {
                Some(h) => h,
                None if was_manual => doc[k].as_str().unwrap_or_default(),
                None => "",
            };
            if !h.is_empty() {
                list.push(h.to_string());
            }
        }
        for (i, k) in NTP_KEYS.iter().enumerate() {
            doc[*k] = json!(list.get(i).map_or("", String::as_str));
        }
    }
    if doc["setting_preference"].as_str() == Some("manual") && NTP_KEYS.iter().all(|k| doc[*k].as_str().is_none_or(str::is_empty)) {
        return Err("manual NTP needs at least one server".into());
    }
    Ok(())
}

/// Whether the `ntp` setting reads as manual: stored so, or holding servers other than
/// the pool whatever its preference (an import's), which the render sends all the same.
fn reads_manual(n: &Value) -> bool {
    let servers = NTP_KEYS.map(|k| n[k].as_str().unwrap_or_default());
    n["setting_preference"].as_str() == Some("manual") || servers != NTP_POOL && servers.iter().any(|h| !h.trim().is_empty())
}

/// SNMP v1/v2c and v3 (`snmp`).
fn site_snmp(doc: &mut Value, sn: &Value, notes: &mut Vec<String>) -> Result<(), String> {
    copy_fields(sn, doc, &[("enabled", Bool), ("enabledV3", Bool)])?;
    if let Some(c) = str_field(sn, "community")? {
        if c.is_empty() || c.chars().count() > 256 || c.contains(char::is_whitespace) {
            return Err("the SNMP community must be 1 to 256 characters without spaces".into());
        }
        doc["community"] = json!(c);
    }
    if let Some(u) = str_field(sn, "username")?.map(str::trim) {
        if !(1..=30).contains(&u.len()) || !u.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-')) {
            return Err("the SNMPv3 user name must be 1 to 30 letters, digits, '_' or '-'".into());
        }
        doc["username"] = json!(u);
    }
    if let Some(pw) = str_field(sn, "x_password")? {
        if !(8..=32).contains(&pw.chars().count()) || pw.contains(['"', '\'']) {
            return Err("the SNMPv3 password must be 8 to 32 characters without quotes".into());
        }
        doc["x_password"] = json!(pw);
        notes.push("SNMPv3 password".into());
    }
    // Read as the render reads it: no community (or one that is not text) gives the APs
    // "public", so only a stored empty one leaves v1/v2c without one.
    if flag(doc, "enabled", false) && doc["community"].as_str() == Some("") {
        return Err("SNMP v1/v2c needs a community".into());
    }
    if flag(doc, "enabledV3", false) && (doc["username"].as_str().is_none_or(str::is_empty) || doc["x_password"].as_str().is_none_or(str::is_empty)) {
        return Err("SNMPv3 needs a user name and password".into());
    }
    Ok(())
}

/// The country (which channels are legal) and the time zone.
fn site_region(state: &mut Value, p: &Value) -> Result<(), String> {
    if !p["country"].is_null() {
        let code = num(&p["country"]).ok_or("country must be an ISO 3166 numeric code")?;
        if !COUNTRIES.iter().any(|c| c.code == code) {
            return Err(format!("country {code} is not one apctl has channel rules for"));
        }
        setting_mut(state, "country")["code"] = json!(code.to_string());
    }
    if let Some(tz) = str_field(p, "timezone")? {
        if apcfg::tz::posix(tz).is_none() {
            return Err(format!("{tz} is not a time zone apctl knows"));
        }
        setting_mut(state, "locale")["timezone"] = json!(tz);
    }
    Ok(())
}

/// The rounds of the site's SHA-512 SSH password hash: as written in it, else
/// crypt(3)'s default (the official controller's hashes write none).
fn hash_rounds(doc: &Value) -> Option<u32> {
    let rest = doc["x_ssh_sha512passwd"].as_str()?.strip_prefix("$6$")?;
    match rest.strip_prefix("rounds=") {
        Some(r) => r.split('$').next()?.parse().ok(),
        None => Some(5_000),
    }
}

/// The APs' SSH password: kept for apctl's own SSH (adoption) and as the
/// crypt(3) hashes the AP config carries. Hashed with `rounds`, else the rounds
/// the site's hash was given in apctl (written in it), else apctl's default: an
/// official hash, at crypt's default, is not kept to.
pub(crate) fn set_ssh_password(doc: &mut Value, pw: &str, rounds: Option<u32>) -> Result<(), String> {
    set_ssh_password_with(doc, pw, rounds, &hash_now)
}

fn set_ssh_password_with(doc: &mut Value, pw: &str, rounds: Option<u32>, hash: Hasher) -> Result<(), String> {
    // The official rule is 12 or more with upper and lower case, a digit and a
    // symbol; a long password (20 or more, e.g. a generated one) is accepted too.
    let classes = [|c: char| c.is_ascii_uppercase(), |c: char| c.is_ascii_lowercase(), |c: char| c.is_ascii_digit(), |c: char| c.is_ascii_punctuation() || c == ' '];
    let mixed = classes.iter().all(|f| pw.chars().any(f));
    if pw.len() > 128 || !pw.chars().all(|c| (' '..='~').contains(&c)) || !(pw.len() >= 20 || pw.len() >= 12 && mixed) {
        return Err("the SSH password must be at most 128 printable ASCII characters: 12 or more with upper and lower case, a digit and a symbol, or 20 or more of any kind".into());
    }
    doc["x_ssh_password"] = json!(pw);
    let chosen = doc["x_ssh_sha512passwd"].as_str().is_some_and(|h| h.starts_with("$6$rounds=")).then(|| hash_rounds(doc)).flatten();
    let rounds = rounds.or(chosen).filter(|r| crate::ssh::SSH_HASH_ROUNDS_RANGE.contains(r)).unwrap_or(crate::ssh::SSH_HASH_ROUNDS);
    doc["x_ssh_sha512passwd"] = json!(hash(pw, rounds)?);
    // Only firmware without SHA-512 crypt used the MD5 one; a stale copy must not stay.
    if let Some(o) = doc.as_object_mut() {
        o.remove("x_ssh_md5passwd");
    }
    Ok(())
}

/// SSH public keys as `{name, key, type, comment}`; a pasted OpenSSH line
/// (`ssh-ed25519 AAAA... comment`) is split up. A key without a name of its
/// own keeps the one it has in `stored` (the editor sends OpenSSH lines,
/// which have no place for it), else is named after its comment or type.
/// A comment or name given is refused with control characters (the AP config
/// carries the comment, else the name, and can't hold them) or over 255 characters.
fn ssh_keys(v: &Value, stored: &Value) -> Result<Vec<Value>, String> {
    // The official controller takes RSA and Ed25519 keys only.
    const TYPES: &[&str] = &["ssh-ed25519", "ssh-rsa"];
    let text = |what: &str, t: &str| {
        if t.contains(char::is_control) {
            Err(format!("an SSH key's {what} must not hold control characters (tabs, line breaks)"))
        } else if t.chars().count() > 255 {
            Err(format!("an SSH key's {what} can be at most 255 characters"))
        } else {
            Ok(())
        }
    };
    let mut out = Vec::new();
    for k in v.as_array().ok_or("x_ssh_keys must be a list")? {
        let (kind, key, comment) = match k {
            Value::String(line) => {
                let mut parts = line.split_whitespace();
                (parts.next().unwrap_or("").to_string(), parts.next().unwrap_or("").to_string(), parts.collect::<Vec<_>>().join(" "))
            }
            o => (o["type"].as_str().unwrap_or("").to_string(), o["key"].as_str().unwrap_or("").to_string(), o["comment"].as_str().unwrap_or("").to_string()),
        };
        if !TYPES.contains(&kind.as_str()) || key.len() < 32 || !key.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=')) {
            return Err(format!("not an SSH public key: {}", if key.is_empty() { kind } else { format!("{kind} {}…", key.chars().take(12).collect::<String>()) }));
        }
        text("comment", &comment)?;
        if let Some(n) = k["name"].as_str() {
            text("name", n)?;
        }
        let kept = || stored.as_array().into_iter().flatten().find(|s| s["key"].as_str() == Some(key.as_str()))?["name"].as_str().filter(|n| !n.is_empty());
        let name = k["name"].as_str().filter(|n| !n.is_empty()).or_else(kept).map(str::to_string).unwrap_or_else(|| if comment.is_empty() { kind.clone() } else { comment.clone() });
        if !out.iter().any(|o: &Value| o["key"].as_str() == Some(key.as_str())) {
            out.push(json!({ "name": name, "type": kind, "key": key, "comment": comment }));
        }
    }
    Ok(out)
}

/// The site settings as shown, with the choices of country and time zone, and
/// the port apctl takes the APs' syslog on (`null` without a listener), which
/// "to this controller" sends them to.
#[derive(serde::Serialize)]
pub struct SiteView {
    #[serde(flatten)]
    settings: Value,
    countries: &'static Value,
    timezones: &'static Value,
    syslog_port: Option<u16>,
    /// apctl's own SSH key, which `mgmt.apctl_ssh_key` lists on the APs: `{public,
    /// fingerprint}`, `null` while apctl has none (not in active mode).
    ssh_key: Option<Value>,
}

/// GET /api/settings/site. Read-only mode (no users) leaves out the SNMP
/// community, which works as a password.
pub async fn get_site(State(s): State<AppState>) -> Result<Json<SiteView>, ApiError> {
    let state = crate::api::current_state(&s)?;
    let (countries, timezones) = region_choices();
    let ssh_key = s.ssh_key.as_ref().map(|k| json!({ "public": format!("{} apctl", k.public()), "fingerprint": k.fingerprint() }));
    Ok(Json(SiteView { settings: site_view(&state, s.auth.enabled()), countries, timezones, syslog_port: s.syslog_listen, ssh_key }))
}

/// The countries (`{code, name}`) and time zones a site may have. They never change:
/// built once, and serialised from there.
pub(crate) fn region_choices() -> (&'static Value, &'static Value) {
    static COUNTRY_LIST: LazyLock<Value> = LazyLock::new(|| COUNTRIES.iter().map(|c| json!({ "code": c.code, "name": c.name })).collect());
    static TIMEZONES: LazyLock<Value> = LazyLock::new(|| apcfg::tz::names().collect());
    (&COUNTRY_LIST, &TIMEZONES)
}

fn site_view(state: &Value, secrets: bool) -> Value {
    // The flags and the SSH account as the render reads them (its defaults for
    // an unset one), so the form shows what the APs get.
    let m = setting(state, "mgmt");
    let mgmt = json!({
        "led_enabled": flag(m, "led_enabled", true), "outdoor_mode_enabled": flag(m, "outdoor_mode_enabled", false),
        "x_ssh_enabled": flag(m, "x_ssh_enabled", true), "x_ssh_username": apcfg::ssh_username(m),
        "x_ssh_auth_password_enabled": flag(m, "x_ssh_auth_password_enabled", true), "x_ssh_bind_wildcard": flag(m, "x_ssh_bind_wildcard", false),
        "x_ssh_keys": m["x_ssh_keys"], "has_ssh_password": m["x_ssh_password"].as_str().is_some_and(|p| !p.is_empty()),
        "ssh_hash_rounds": hash_rounds(m), "apctl_ssh_key": flag(m, "apctl_ssh_key", false),
    });
    // Off when unset, as the render (and the official controller) reads it.
    let super_mgmt = json!({ "enable_analytics": flag(setting(state, "super_mgmt"), "enable_analytics", false) });
    let r = setting(state, "rsyslogd");
    let mut rsyslogd = Value::Object(pick(r, &["ip", "port", "netconsole_host", "netconsole_port"]));
    rsyslogd["debug"] = json!(flag(r, "debug", false));
    rsyslogd["netconsole_enabled"] = json!(flag(r, "netconsole_enabled", false));
    rsyslogd["mode"] = json!(match (flag(r, "enabled", false), flag(r, "this_controller", false)) {
        (false, _) => "off",
        (true, true) => "controller",
        (true, false) => "server",
    });
    let n = setting(state, "ntp");
    let mut ntp = Value::Object(pick(n, &NTP_KEYS));
    // The render sends the stored servers whatever the preference says (but for those it
    // can't use, as an imported IPv6 one): a list other than the pool shows as manual.
    ntp["setting_preference"] = if reads_manual(n) { json!("manual") } else { n["setting_preference"].clone() };
    let sn = setting(state, "snmp");
    let community = if secrets { json!(sn["community"].as_str().unwrap_or("public")) } else { Value::Null };
    let snmp = json!({
        "enabled": flag(sn, "enabled", false), "enabledV3": flag(sn, "enabledV3", false), "community": community, "username": sn["username"],
        "has_v3_password": sn["x_password"].as_str().is_some_and(|p| !p.is_empty()),
    });
    json!({
        "mgmt": mgmt, "super_mgmt": super_mgmt, "rsyslogd": rsyslogd, "ntp": ntp, "snmp": snmp,
        "country": country(state), "timezone": timezone(state),
    })
}

/// PUT /api/settings/site {patch} (`?preview=true` to see the effect)
pub async fn put_site(State(s): State<AppState>, Query(q): Query<PreviewQuery>, Json(b): Json<Patch>) -> Result<Json<Value>, ApiError> {
    let m = &b.patch["mgmt"];
    // Listed while apctl has no key of its own, the APs would get none: with password
    // logins off, no way in.
    if m["apctl_ssh_key"] == true && s.ssh_key.is_none() {
        return Err(ApiError::bad("apctl has no SSH key of its own: it makes one when it starts in active mode"));
    }
    if q.preview || !s.active || m["x_ssh_password"].is_null() && m["ssh_hash_rounds"].is_null() {
        return crate::settings::change(&s, &q, apply_site, b.patch).await;
    }
    // The same edit on a copy, off the engine, makes the hashes the save needs. Its
    // errors are the save's, which reports them.
    let current = crate::api::current_state(&s)?;
    let patch = b.patch.clone();
    let hashes = tokio::task::spawn_blocking(move || {
        let made = std::cell::RefCell::new(Hashes::new());
        let _ = apply_site_with(&mut (*current).clone(), &patch, &|pw, rounds| {
            let h = crate::ssh::sha512_crypt(pw, rounds);
            made.borrow_mut().push((pw.to_string(), rounds, h.clone()));
            Ok(h)
        });
        made.into_inner()
    })
    .await?;
    crate::settings::change(&s, &q, apply_site_hashed, (b.patch, hashes)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> Value {
        json!({
            "devices": [{ "mac": "02:00:00:00:00:01", "name": "Hall", "site_id": "s1", "radio_table": [{ "radio": "na", "channel": 44, "ht": 80 }, { "radio": "ng", "channel": 13, "ht": 20 }] }],
            "setting": [
                { "key": "country", "code": "276", "site_id": "s1" },
                { "key": "mgmt", "site_id": "s1", "x_ssh_username": "admin", "x_ssh_password": "old-password", "x_ssh_md5passwd": "$1$x$y" },
            ],
        })
    }

    fn edit(s: &mut Value, patch: Value) -> Result<String, String> {
        apply_site(s, &patch)
    }

    #[tokio::test]
    async fn apctls_key_is_listed_only_while_apctl_has_one() {
        let (s, _rx, _dir) = crate::api::tests::state();
        let patch = Patch { patch: json!({ "mgmt": { "apctl_ssh_key": true, "x_ssh_auth_password_enabled": false } }) };
        let Err(ApiError(status, why)) = put_site(State(s), Query(PreviewQuery { preview: true }), Json(patch)).await else { panic!("listed without a key") };
        assert_eq!(status, axum::http::StatusCode::BAD_REQUEST);
        assert!(why.contains("no SSH key of its own"), "{why}");
    }

    #[test]
    fn the_ssh_password_hash_takes_the_rounds_asked_for() {
        let mut s = state();
        let rounds = |s: &Value| site_view(s, false)["mgmt"]["ssh_hash_rounds"].clone();
        let hash = |s: &Value| setting(s, "mgmt")["x_ssh_sha512passwd"].as_str().unwrap_or_default().to_string();
        // No hash yet, then the official controller's: crypt's default, written nowhere.
        assert_eq!(rounds(&s), Value::Null);
        setting_mut(&mut s, "mgmt")["x_ssh_sha512passwd"] = json!(crate::ssh::sha512_crypt("old-password", 5_000).replacen("rounds=5000$", "", 1));
        assert_eq!(rounds(&s), 5_000);
        // A new password leaves it for apctl's default.
        edit(&mut s, json!({ "mgmt": { "x_ssh_password": "a much better passphrase" } })).unwrap();
        assert_eq!(rounds(&s), 50_000);
        // Other rounds hash the same password again, and only when they differ.
        let what = edit(&mut s, json!({ "mgmt": { "ssh_hash_rounds": 6_000 } })).unwrap();
        assert!(what.contains("SSH password hash rounds"), "{what}");
        let h = hash(&s);
        assert!(h.starts_with("$6$rounds=6000$"), "{h}");
        sha_crypt::PasswordVerifier::verify_password(&sha_crypt::ShaCrypt::SHA512, b"a much better passphrase", h.as_str()).unwrap();
        edit(&mut s, json!({ "mgmt": { "ssh_hash_rounds": 6_000 } })).unwrap();
        assert_eq!(hash(&s), h, "the same rounds: the hash is kept");
        // A later password keeps the rounds chosen, unless it comes with others.
        edit(&mut s, json!({ "mgmt": { "x_ssh_password": "another long passphrase" } })).unwrap();
        assert_eq!(rounds(&s), 6_000);
        edit(&mut s, json!({ "mgmt": { "x_ssh_password": "and yet another passphrase", "ssh_hash_rounds": 7_000 } })).unwrap();
        assert_eq!(rounds(&s), 7_000);
        for bad in [json!(4_999), json!(100_001), json!("50000"), json!(-1)] {
            assert!(edit(&mut s, json!({ "mgmt": { "ssh_hash_rounds": bad } })).unwrap_err().contains("5000 to 100000"));
        }
        // Without the password apctl can't hash it again.
        setting_mut(&mut s, "mgmt").as_object_mut().unwrap().remove("x_ssh_password");
        assert!(edit(&mut s, json!({ "mgmt": { "ssh_hash_rounds": 8_000 } })).unwrap_err().contains("no SSH password"));
    }

    #[test]
    fn a_save_uses_the_hashes_made_for_it() {
        let mut s = state();
        let patch = json!({ "mgmt": { "x_ssh_password": "a much better passphrase", "ssh_hash_rounds": 6_000 } });
        // Made beforehand for this password and rounds: used, not made again.
        let made = vec![("a much better passphrase".to_string(), 6_000, "$6$rounds=6000$made$before".to_string())];
        apply_site_hashed(&mut s, &(patch.clone(), made)).unwrap();
        assert_eq!(setting(&s, "mgmt")["x_ssh_sha512passwd"], "$6$rounds=6000$made$before");
        // Made for other settings than the save finds (the rounds again, for another
        // password stored since): no hash is made in the save.
        let made = vec![("old-password".to_string(), 7_000, "$6$rounds=7000$x$y".to_string())];
        let err = apply_site_hashed(&mut s, &(json!({ "mgmt": { "ssh_hash_rounds": 7_000 } }), made)).unwrap_err();
        assert!(err.contains("changed while saving"), "{err}");
        assert_eq!(setting(&s, "mgmt")["x_ssh_sha512passwd"], "$6$rounds=6000$made$before", "nothing saved");
    }

    #[test]
    fn ssh_password_and_keys() {
        let mut s = state();
        let what = edit(&mut s, json!({ "mgmt": { "x_ssh_password": "a much better passphrase" } })).unwrap();
        assert!(what.contains("SSH password") && !what.contains("better"), "{what}");
        edit(&mut s, json!({ "mgmt": { "x_ssh_password": "Sh0rt-but-mixed" } })).unwrap();
        assert!(edit(&mut s, json!({ "mgmt": { "x_ssh_password": "shortbutlonger1" } })).is_err(), "12-19 characters need all four kinds");
        assert_eq!(setting(&s, "mgmt")["advanced_feature_enabled"], true, "kept on, as the official controller does");
        let m = setting(&s, "mgmt");
        assert!(m["x_ssh_sha512passwd"].as_str().unwrap().starts_with("$6$") && m["x_ssh_md5passwd"].is_null());
        assert!(edit(&mut s, json!({ "mgmt": { "x_ssh_password": "short" } })).is_err());
        assert!(edit(&mut s, json!({ "mgmt": { "x_ssh_password": "Aa1!".repeat(33) } })).unwrap_err().contains("at most 128"));
        assert!(edit(&mut s, json!({ "mgmt": { "x_ssh_username": "root" } })).is_err());
        assert!(edit(&mut s, json!({ "mgmt": { "x_ssh_auth_password_enabled": false } })).unwrap_err().contains("key"));
        // apctl's own key counts as one; taking it away again needs another.
        let what = edit(&mut s, json!({ "mgmt": { "apctl_ssh_key": true, "x_ssh_auth_password_enabled": false } })).unwrap();
        assert!(what.contains("apctl's SSH key"), "{what}");
        assert_eq!(site_view(&s, true)["mgmt"]["apctl_ssh_key"], true);
        assert!(edit(&mut s, json!({ "mgmt": { "apctl_ssh_key": false } })).unwrap_err().contains("key"));
        edit(&mut s, json!({ "mgmt": { "apctl_ssh_key": false, "x_ssh_auth_password_enabled": true } })).unwrap();
        assert_eq!(site_view(&s, true)["mgmt"]["apctl_ssh_key"], false);
        let line = format!("ssh-ed25519 {} me@laptop", "A".repeat(68));
        edit(&mut s, json!({ "mgmt": { "x_ssh_keys": [line], "x_ssh_auth_password_enabled": false } })).unwrap();
        assert_eq!(setting(&s, "mgmt")["x_ssh_keys"][0]["name"], "me@laptop");
        assert!(edit(&mut s, json!({ "mgmt": { "x_ssh_keys": ["ssh-dss AAAA"] } })).is_err());
        assert!(edit(&mut s, json!({ "mgmt": { "x_ssh_keys": [format!("ecdsa-sha2-nistp256 {}", "A".repeat(68))] } })).is_err(), "RSA and Ed25519 only");
        assert!(edit(&mut s, json!({ "mgmt": { "x_ssh_username": "-dash" } })).is_err());
        // The same key twice, as a line and as an object: kept once.
        let key = "A".repeat(68);
        edit(&mut s, json!({ "mgmt": { "x_ssh_keys": [format!("ssh-ed25519 {key} me@laptop"), { "type": "ssh-ed25519", "key": key, "name": "again" }] } })).unwrap();
        assert_eq!(setting(&s, "mgmt")["x_ssh_keys"].as_array().unwrap().len(), 1);
        // A comment or name the AP config could not carry as it is: refused.
        let obj = |field: &str, v: String| json!({ "mgmt": { "x_ssh_keys": [{ "type": "ssh-ed25519", "key": key, field: v }] } });
        for (field, v) in [("comment", "laptop\tme".to_string()), ("name", "bell\u{7}".into()), ("comment", "x".repeat(256))] {
            assert!(edit(&mut s, obj(field, v)).unwrap_err().contains(&format!("SSH key's {field}")), "{field}");
        }
        assert!(edit(&mut s, json!({ "mgmt": { "x_ssh_keys": [format!("ssh-ed25519 {key} me\u{7}")] } })).unwrap_err().contains("control characters"));
    }

    #[test]
    fn ssh_keys_keep_their_names_through_the_editor() {
        let mut s = state();
        let (a, b) = ("A".repeat(68), "B".repeat(68));
        // Named in the official controller; the editor sends them back as lines.
        setting_mut(&mut s, "mgmt")["x_ssh_keys"] = json!([
            { "name": "Office laptop", "type": "ssh-ed25519", "key": a, "comment": "me@desk" },
            { "name": "backup", "type": "ssh-rsa", "key": b, "comment": "" },
        ]);
        let new = format!("ssh-ed25519 {} new@host", "C".repeat(68));
        edit(&mut s, json!({ "mgmt": { "x_ssh_keys": [format!("ssh-ed25519 {a} me@desk"), format!("ssh-rsa {b}"), new] } })).unwrap();
        let names: Vec<_> = setting(&s, "mgmt")["x_ssh_keys"].as_array().unwrap().iter().map(|k| k["name"].as_str().unwrap().to_string()).collect();
        assert_eq!(names, ["Office laptop", "backup", "new@host"]);
        // A name given wins.
        edit(&mut s, json!({ "mgmt": { "x_ssh_keys": [{ "type": "ssh-ed25519", "key": a, "name": "renamed" }] } })).unwrap();
        assert_eq!(setting(&s, "mgmt")["x_ssh_keys"][0]["name"], "renamed");
    }

    #[test]
    fn analytics_are_off_unless_turned_on_and_kept_for_the_whole_controller() {
        let mut s = state();
        assert_eq!(site_view(&s, true)["super_mgmt"]["enable_analytics"], false, "unset reads as off");
        let what = edit(&mut s, json!({ "super_mgmt": { "enable_analytics": true } })).unwrap();
        assert!(what.contains("super_mgmt.enable_analytics"), "{what}");
        let doc = setting(&s, "super_mgmt");
        assert_eq!((&doc["enable_analytics"], &doc["site_id"]), (&json!(true), &Value::Null), "made in no site");
        assert_eq!(site_view(&s, true)["super_mgmt"]["enable_analytics"], true);
        edit(&mut s, json!({ "super_mgmt": { "enable_analytics": false } })).unwrap();
        assert_eq!(setting(&s, "super_mgmt")["enable_analytics"], false);
        assert_eq!(s["setting"].as_array().unwrap().iter().filter(|d| d["key"] == "super_mgmt").count(), 1);
        assert!(edit(&mut s, json!({ "super_mgmt": { "enable_analytics": "yes" } })).is_err());
    }

    #[test]
    fn country_and_outdoor_defaults_reset_illegal_channels() {
        let mut s = state();
        // Channel 13 is not allowed in the US: it goes back to auto, as in the official controller.
        let what = edit(&mut s, json!({ "country": 840 })).unwrap();
        assert!(what.contains("AP Hall 2.4 GHz channel 13 → auto"), "{what}");
        assert_eq!(s["devices"][0]["radio_table"][1]["channel"], "auto");
        // An AP without a name is named by its MAC, written aa:bb:.. whatever its record holds.
        let mut s = state();
        (s["devices"][0]["name"], s["devices"][0]["mac"]) = (json!(""), json!("02-00-00-00-00-01"));
        assert!(edit(&mut s, json!({ "country": 840 })).unwrap().contains("AP 02:00:00:00:00:01 2.4 GHz"));
        let mut s = state();
        let what = edit(&mut s, json!({ "mgmt": { "outdoor_mode_enabled": true } })).unwrap();
        assert!(what.contains("5 GHz channel 44 → auto"), "{what}");
        assert!(edit(&mut s, json!({ "country": 999 })).is_err());
        edit(&mut s, json!({ "country": 208, "timezone": "Europe/Copenhagen" })).unwrap();
        assert_eq!((setting(&s, "country")["code"].as_str(), setting(&s, "locale")["timezone"].as_str()), (Some("208"), Some("Europe/Copenhagen")));
        assert!(edit(&mut s, json!({ "timezone": "Mars/Olympus" })).is_err());
        // A fixed channel is judged at the width the radio runs: 160 MHz set on a radio
        // that does 80 at most keeps 149 in the US.
        let mut s = state();
        s["devices"][0]["radio_table"][0] = json!({ "radio": "na", "channel": 149, "ht": 160, "is_11ax": true });
        edit(&mut s, json!({ "country": 840 })).unwrap();
        assert_eq!(s["devices"][0]["radio_table"][0]["channel"], 149);
        s["devices"][0]["radio_table"][0]["has_ht160"] = json!(true);
        edit(&mut s, json!({ "country": 124 })).unwrap();
        assert_eq!(s["devices"][0]["radio_table"][0]["channel"], "auto", "160 MHz has no block at 149");
    }

    #[test]
    fn channel_ai_lists_follow_a_new_country_only() {
        let mut s = state();
        crate::channelai::apply_settings(&mut s, &json!({})).unwrap();
        // The US 5 GHz list has 149, Germany's does not.
        let na = |s: &Value| setting(s, "radio_ai")["channels_na"].clone();
        let has_149 = |s: &Value| na(s).as_array().unwrap().iter().any(|c| crate::settings::num(c) == Some(149));
        assert!(!has_149(&s), "{}", na(&s));
        edit(&mut s, json!({ "country": 840 })).unwrap();
        assert!(has_149(&s), "{}", na(&s));
        // The same country again leaves them as they are.
        setting_mut(&mut s, "radio_ai")["channels_na"] = json!(["36"]);
        assert_eq!(edit(&mut s, json!({ "country": 840, "timezone": "Europe/Berlin" })).unwrap(), "site settings: locale.timezone");
        assert_eq!(na(&s), json!(["36"]));
    }

    #[test]
    fn other_saves_leave_fixed_channels_alone() {
        // An imported country apctl has no rules for, and a 6 GHz radio: nothing to judge.
        let mut s = state();
        s["setting"][0]["code"] = json!("392");
        s["devices"][0]["radio_table"].as_array_mut().unwrap().push(json!({ "radio": "6e", "channel": "37", "ht": "160" }));
        s["devices"][0]["radio_table"][0]["channel"] = json!(149);
        edit(&mut s, json!({ "mgmt": { "outdoor_mode_enabled": true } })).unwrap();
        assert_eq!((s["devices"][0]["radio_table"][0]["channel"].as_i64(), s["devices"][0]["radio_table"][2]["channel"].as_str()), (Some(149), Some("37")));
        // Only a change of country or outdoor default resets channels; an NTP save does not.
        let mut s = state();
        s["devices"][0]["radio_table"][0]["channel"] = json!(149);
        let what = edit(&mut s, json!({ "ntp": { "setting_preference": "auto" } })).unwrap();
        assert!(!what.contains("auto,") && s["devices"][0]["radio_table"][0]["channel"] == 149, "{what}");
        let what = edit(&mut s, json!({ "country": 276 })).unwrap();
        assert!(!what.contains("→"), "the same country: {what}");
        let what = edit(&mut s, json!({ "country": 840 })).unwrap();
        assert!(what.contains("2.4 GHz channel 13 → auto") && !what.contains("5 GHz"), "149 is fine in the US: {what}");
    }

    #[test]
    fn a_bad_key_with_wide_characters_is_refused_not_a_panic() {
        let mut s = state();
        let err = edit(&mut s, json!({ "mgmt": { "x_ssh_keys": [format!("ssh-ed25519 {}", "é".repeat(40))] } })).unwrap_err();
        assert!(err.contains("éééééééééééé…"), "{err}");
    }

    #[test]
    fn snmp_needs_its_credentials() {
        let mut s = state();
        assert!(edit(&mut s, json!({ "snmp": { "enabled": true, "community": "with space" } })).is_err());
        // No community stored: the APs get "public", as the form shows, so switching v1/v2c on
        // without sending one is accepted, and "public" is not written into the setting.
        setting_mut(&mut s, "snmp").as_object_mut().unwrap().remove("community");
        edit(&mut s, json!({ "snmp": { "enabled": true } })).unwrap();
        assert!(setting(&s, "snmp")["community"].is_null());
        assert_eq!(site_view(&s, true)["snmp"]["community"], "public");
        // A stored empty one gives the APs no community at all.
        setting_mut(&mut s, "snmp")["community"] = json!("");
        assert!(edit(&mut s, json!({ "snmp": { "enabled": true } })).unwrap_err().contains("needs a community"));
        edit(&mut s, json!({ "snmp": { "enabled": true, "community": "c0mmunity" } })).unwrap();
        // The community and v3 password are counted in characters, as the render and the official count them.
        edit(&mut s.clone(), json!({ "snmp": { "community": "é".repeat(256) } })).unwrap();
        assert!(edit(&mut s.clone(), json!({ "snmp": { "community": "é".repeat(257) } })).is_err());
        edit(&mut s.clone(), json!({ "snmp": { "x_password": "é".repeat(32) } })).unwrap();
        assert!(edit(&mut s.clone(), json!({ "snmp": { "x_password": "é".repeat(33) } })).is_err());
        // The v3 user name is the official's: 1 to 30 letters, digits, '_' or '-'.
        for bad in ["mon itor", "mon@lab", "ops\"x", "mön", "m".repeat(31).as_str()] {
            assert!(edit(&mut s, json!({ "snmp": { "username": bad } })).unwrap_err().contains("letters, digits"), "{bad}");
        }
        edit(&mut s.clone(), json!({ "snmp": { "username": "-mon_1" } })).unwrap();
        assert!(edit(&mut s, json!({ "snmp": { "enabledV3": true, "username": "mon" } })).unwrap_err().contains("password"));
        assert!(edit(&mut s, json!({ "snmp": { "enabledV3": true, "username": "mon", "x_password": "short" } })).is_err());
        assert!(edit(&mut s, json!({ "snmp": { "enabledV3": true, "username": "mon", "x_password": "pass\tword1" } })).unwrap_err().contains("control characters"));
        assert!(edit(&mut s, json!({ "snmp": { "enabledV3": true, "username": "m\ron", "x_password": "password1" } })).unwrap_err().contains("control characters"));
        let what = edit(&mut s, json!({ "snmp": { "enabledV3": true, "username": "mon", "x_password": "v3-secret-pw" } })).unwrap();
        assert!(what.contains("SNMPv3 password") && !what.contains("v3-secret"), "{what}");
        // Shown to logged-in users; never the v3 password, and nothing in read-only mode.
        assert_eq!(site_view(&s, true)["snmp"]["community"], "c0mmunity");
        assert_eq!(site_view(&s, true)["snmp"]["has_v3_password"], true);
        assert!(site_view(&s, false)["snmp"]["community"].is_null());
        assert!(!site_view(&s, true).to_string().contains("v3-secret"));
    }

    #[test]
    fn the_view_reads_the_flags_and_account_as_the_render_does() {
        let mut s = state();
        let view = |s: &Value| {
            let v = site_view(s, true);
            let (m, r) = (&v["mgmt"], &v["rsyslogd"]);
            [&m["led_enabled"], &m["outdoor_mode_enabled"], &m["x_ssh_enabled"], &m["x_ssh_auth_password_enabled"], &m["x_ssh_bind_wildcard"], &r["debug"], &r["netconsole_enabled"], &m["x_ssh_username"]].map(Value::clone)
        };
        // Unset: the render's defaults.
        setting_mut(&mut s, "mgmt").as_object_mut().unwrap().remove("x_ssh_username");
        assert_eq!(view(&s), [json!(true), json!(false), json!(true), json!(true), json!(false), json!(false), json!(false), json!("ubnt")]);
        // Stored as text (an import): what the text means to the render, not a truthy string.
        for (k, v) in [("led_enabled", "false"), ("x_ssh_enabled", "false"), ("x_ssh_bind_wildcard", "true"), ("x_ssh_username", "admin")] {
            setting_mut(&mut s, "mgmt")[k] = json!(v);
        }
        setting_mut(&mut s, "rsyslogd")["debug"] = json!("true");
        assert_eq!(view(&s), [json!(false), json!(false), json!(false), json!(true), json!(true), json!(true), json!(false), json!("admin")]);
        // SNMP likewise, and the community the APs are given when none is stored.
        let snmp = |s: &Value| {
            let v = site_view(s, true);
            [&v["snmp"]["enabled"], &v["snmp"]["enabledV3"], &v["snmp"]["community"]].map(Value::clone)
        };
        assert_eq!(snmp(&s), [json!(false), json!(false), json!("public")]);
        for (k, v) in [("enabled", "false"), ("enabledV3", "true"), ("community", "c0mmunity")] {
            setting_mut(&mut s, "snmp")[k] = json!(v);
        }
        assert_eq!(snmp(&s), [json!(false), json!(true), json!("c0mmunity")]);
        assert!(site_view(&s, false)["snmp"]["community"].is_null(), "withheld without secrets");
    }

    #[test]
    fn syslog_and_ntp_need_their_servers() {
        let mut s = state();
        assert!(edit(&mut s, json!({ "rsyslogd": { "mode": "server" } })).unwrap_err().contains("server"));
        edit(&mut s, json!({ "rsyslogd": { "mode": "server", "ip": "logs.example.net", "port": 514 } })).unwrap();
        assert!(edit(&mut s, json!({ "rsyslogd": { "port": 70000 } })).is_err());
        assert!(edit(&mut s, json!({ "rsyslogd": { "mode": "server", "ip": "fd00::1" } })).unwrap_err().contains("IPv4 address"), "IPv4 or a name");
        edit(&mut s, json!({ "rsyslogd": { "mode": "controller" } })).unwrap();
        let r = setting(&s, "rsyslogd");
        assert_eq!((r["this_controller"].as_bool(), r["log_all_contents"].as_bool(), r["netconsole_enabled"].as_bool()), (Some(true), Some(true), Some(false)));
        // Off is saved as the official UI saves it: netconsole off too, which the render would send otherwise.
        edit(&mut s, json!({ "rsyslogd": { "mode": "server", "ip": "logs.example.net", "debug": true, "netconsole_enabled": true, "netconsole_host": "192.0.2.9" } })).unwrap();
        edit(&mut s, json!({ "rsyslogd": { "mode": "off", "netconsole_enabled": true } })).unwrap();
        let r = setting(&s, "rsyslogd");
        let off = ["enabled", "this_controller", "debug", "netconsole_enabled", "this_controller_encrypted_only", "log_all_contents"].map(|k| r[k].as_bool());
        assert_eq!(off, [Some(false), Some(false), Some(false), Some(false), Some(false), Some(true)]);
        assert_eq!((r["ip"].as_str(), r["netconsole_host"].as_str()), (Some("logs.example.net"), Some("192.0.2.9")), "the hosts are kept for going back");
        assert_eq!(site_view(&s, false)["rsyslogd"]["mode"], "off");
        // A patch naming no mode on a document stored Off leaves it Off, companions and all.
        edit(&mut s, json!({ "rsyslogd": { "netconsole_enabled": true, "netconsole_host": "192.0.2.10", "debug": true } })).unwrap();
        let r = setting(&s, "rsyslogd");
        assert_eq!(["enabled", "this_controller", "debug", "netconsole_enabled"].map(|k| r[k].as_bool()), [Some(false); 4]);
        assert_eq!(r["netconsole_host"], "192.0.2.10");
        // Stored Off with netconsole on (an import): unticking it alone is accepted.
        setting_mut(&mut s, "rsyslogd")["netconsole_enabled"] = json!(true);
        edit(&mut s, json!({ "rsyslogd": { "netconsole_enabled": false } })).unwrap();
        assert_eq!(setting(&s, "rsyslogd")["netconsole_enabled"], false);

        assert!(edit(&mut s, json!({ "ntp": { "setting_preference": "manual" } })).is_err());
        edit(&mut s, json!({ "ntp": { "setting_preference": "manual", "ntp_server_1": "time.example.net", "ntp_server_2": "", "ntp_server_3": "192.0.2.1" } })).unwrap();
        let n = setting(&s, "ntp");
        assert_eq!((n["ntp_server_2"].as_str(), n["ntp_server_4"].as_str()), (Some("192.0.2.1"), Some("")), "the list replaces all four");
        assert!(edit(&mut s, json!({ "ntp": { "ntp_server_2": "bad host!" } })).is_err());
        // Anything but text is refused, not taken as a blank (which would remove the server).
        assert_eq!(edit(&mut s, json!({ "ntp": { "ntp_server_1": 5 } })).unwrap_err(), "ntp_server_1 must be text");
        assert!(edit(&mut s, json!({ "timezone": 1 })).is_err() && edit(&mut s, json!({ "mgmt": { "x_ssh_password": true } })).is_err());
        assert_eq!(setting(&s, "ntp")["ntp_server_1"].as_str(), Some("time.example.net"));
        for bad in ["-time.example.net", "time-.example.net", "time.-example.net", "2001:db8::123", "time.1example"] {
            assert!(edit(&mut s, json!({ "ntp": { "ntp_server_2": bad } })).is_err(), "{bad}");
        }
        assert!(is_ntp_server("time-1.example.net") && is_ntp_server("192.0.2.1"));
        // A manual patch merges the servers it names into those stored.
        edit(&mut s, json!({ "ntp": { "ntp_server_3": "ntp.example.org" } })).unwrap();
        let servers = |s: &Value| NTP_KEYS.map(|k| setting(s, "ntp")[k].as_str().unwrap_or("?").to_string());
        assert_eq!(servers(&s), ["time.example.net", "192.0.2.1", "ntp.example.org", ""]);
        edit(&mut s, json!({ "ntp": { "ntp_server_1": "" } })).unwrap();
        assert_eq!(servers(&s), ["192.0.2.1", "ntp.example.org", "", ""], "a blank one closes up");
        edit(&mut s, json!({ "ntp": { "setting_preference": "auto" } })).unwrap();
        assert_eq!(setting(&s, "ntp")["ntp_server_1"], "0.ubnt.pool.ntp.org");
        // On automatic, servers are still checked, and other than the pool's refused.
        assert_eq!(edit(&mut s, json!({ "ntp": { "ntp_server_1": 5 } })).unwrap_err(), "ntp_server_1 must be text");
        assert!(edit(&mut s, json!({ "ntp": { "ntp_server_1": "bad host!" } })).unwrap_err().contains("not a host name"));
        assert!(edit(&mut s, json!({ "ntp": { "setting_preference": "auto", "ntp_server_2": "time.example.net" } })).unwrap_err().contains("only with manual"));
        let pool = setting(&s, "ntp").clone();
        assert_eq!(edit(&mut s, json!({ "ntp": pool })).unwrap(), "site settings: nothing changed");
        // From automatic, the pool is not kept for the servers not named: manual alone has none.
        assert_eq!(edit(&mut s.clone(), json!({ "ntp": { "setting_preference": "manual" } })).unwrap_err(), "manual NTP needs at least one server");
        edit(&mut s, json!({ "ntp": { "setting_preference": "manual", "ntp_server_2": "time.example.net" } })).unwrap();
        assert_eq!(servers(&s), ["time.example.net", "", "", ""]);
        // Imported as automatic (or with no preference) but with other servers: shown as manual,
        // which the APs get; automatic then restores the pool.
        for pref in [json!("auto"), Value::Null] {
            let mut s = s.clone();
            setting_mut(&mut s, "ntp")["setting_preference"] = pref.clone();
            assert_eq!(site_view(&s, false)["ntp"]["setting_preference"], "manual", "{pref}");
            edit(&mut s, json!({ "ntp": { "setting_preference": "auto" } })).unwrap();
            assert_eq!(servers(&s), NTP_POOL);
            assert_eq!(site_view(&s, false)["ntp"]["setting_preference"], "auto");
        }
    }

    #[test]
    fn a_partial_patch_edits_an_imported_custom_list_as_the_view_shows_it() {
        let servers = |s: &Value| NTP_KEYS.map(|k| setting(s, "ntp")[k].as_str().unwrap_or("?").to_string());
        for pref in [Value::Null, json!("auto")] {
            let mut s = state();
            let n = setting_mut(&mut s, "ntp");
            for (k, v) in NTP_KEYS.iter().zip([json!("a.example.net"), json!("b.example.net"), json!("c.example.net"), json!("")]) {
                n[*k] = v;
            }
            n["setting_preference"] = pref.clone();
            assert_eq!(site_view(&s, false)["ntp"]["setting_preference"], "manual", "{pref}");
            // The servers not named are kept, and the list is saved as manual.
            edit(&mut s, json!({ "ntp": { "ntp_server_2": "x.example.net" } })).unwrap();
            assert_eq!(servers(&s), ["a.example.net", "x.example.net", "c.example.net", ""], "{pref}");
            assert_eq!(setting(&s, "ntp")["setting_preference"], "manual");
        }
        // The pool stored as automatic stays so, and still refuses other servers.
        let mut s = state();
        edit(&mut s, json!({ "ntp": { "setting_preference": "auto" } })).unwrap();
        assert!(edit(&mut s, json!({ "ntp": { "ntp_server_2": "x.example.net" } })).unwrap_err().contains("only with manual"));
    }

    #[test]
    fn every_time_zone_known_is_one_the_clock_reads() {
        // 2026-01-15 and 2026-07-15, 00:00 UTC.
        let (jan, jul) = (1_768_435_200, 1_784_073_600);
        // Those offered and the links a stored zone may name.
        for name in apcfg::tz::all_names() {
            let tz = apcfg::tz::posix(name).unwrap();
            let (a, b) = (crate::clock::utc_offset(tz, jan), crate::clock::utc_offset(tz, jul));
            assert!(a.is_some() && b.is_some(), "{name}: {tz}");
            // Summer time falls in one of the two months: a rule with it was read in full.
            assert_eq!(a != b, tz.contains(','), "{name}: {tz}");
        }
    }
}
