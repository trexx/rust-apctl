//! What an import of the official controller's settings reads and keeps, from its
//! MongoDB (`informdump import`) or from one of its backups (apctl's Settings page):
//! the collections rendering reads ([`crate::COLLECTIONS`]), of devices and clients only
//! the fields below, of clients only those [`keeps_client`] keeps, and of the settings
//! only [`crate::SETTING_KEYS`]. [`keep`] applies all of it to one document.

use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// What a snapshot's `source` says it was read from.
pub const SOURCE: &str = "unifi-network-application";

/// The official controller's collection each snapshot collection is read from.
pub fn source(collection: &str) -> &str {
    match collection {
        "sites" => "site",
        "devices" => "device",
        "clients" => "user",
        c => c,
    }
}

/// Device fields kept besides the ones rendering reads ([`crate::DEVICE_KEYS`], the
/// model among them). The controller reads: the address (which AP an SSH host key belongs
/// to), whether the AP pins AES-GCM, the fingerprint of its SSH host key
/// (`SHA256:<base64>`, a public key's), which adopting it over SSH checks, `cfgversion`
/// (the config version the other controller expected, which the dry run compares with
/// the AP's) and the WLAN groups it copies onto a new AP. `version`, `serial` and
/// `adopted` are read by nothing, but apctl writes them into the records of the APs it
/// adopts, so an imported record has the same fields. The rest (stats caches, SSH
/// credentials, `x_fingerprint`) is left out.
const DEVICE_FIELDS: &[&str] = &["version", "serial", "ip", "adopted", "x_aes_gcm", "x_ssh_hostkey_fingerprint", "cfgversion", "wlangroup_id_na", "wlangroup_id_ng"];

/// Client fields kept besides the ones rendering reads ([`crate::CLIENT_KEYS`]): the
/// names and notes people gave their devices (an import into apctl takes them as the
/// aliases of clients not yet named there), their speed limit (user group) and their
/// reserved address (`use_fixedip`, `fixed_ip`), which a static AP address may not take.
const USER_FIELDS: &[&str] = &["name", "note", "hostname", "usergroup_id", "use_fixedip", "fixed_ip"];

/// Whether an import keeps a client (`user`) document: one with a name, a note or a
/// speed limit, or that is blocked, locked to an AP or has a reserved address. The
/// official controller keeps one for every MAC it ever saw; the rest carry only
/// that and a hostname, which nothing reads (apctl makes a client's document when it
/// first edits one).
pub fn keeps_client(u: &Value) -> bool {
    let text = |k: &str| u.get(k).and_then(Value::as_str).is_some_and(|s| !s.trim().is_empty());
    ["name", "note", "usergroup_id"].into_iter().any(text) || ["blocked", "fixed_ap_enabled", "use_fixedip"].into_iter().any(|k| crate::flag(u, k, false))
}

/// The fields of a device document an import keeps.
pub fn device_fields() -> Vec<&'static str> {
    [crate::DEVICE_KEYS, DEVICE_FIELDS].concat()
}

/// The fields of a client (`user`) document an import keeps.
pub fn client_fields() -> Vec<&'static str> {
    [crate::CLIENT_KEYS, USER_FIELDS].concat()
}

/// Settings of which only these fields are kept, with `_id`, `key` and `site_id`: the
/// rest of `element_adopt` is its pairing secrets, which nothing reads.
const SETTING_FIELDS: &[(&str, &[&str])] = &[("element_adopt", &["enabled"])];

/// Drops the fields [`SETTING_FIELDS`] leaves out.
pub fn trim_settings(settings: &mut [Value]) {
    for s in settings {
        let Some(&(_, fields)) = SETTING_FIELDS.iter().find(|(k, _)| s["key"].as_str() == Some(k)) else { continue };
        if let Some(o) = s.as_object_mut() {
            o.retain(|k, _| matches!(k.as_str(), "_id" | "key" | "site_id") || fields.contains(&k.as_str()));
        }
    }
}

/// A document of the official controller's `source(collection)` as an import keeps
/// it, or `None` when it leaves it out: a setting only of [`crate::SETTING_KEYS`] and
/// trimmed ([`trim_settings`]); of a device or a client only `_id` and the fields
/// above, as a MongoDB projection of them keeps; a client only when [`keeps_client`].
pub fn keep(collection: &str, mut doc: Value) -> Option<Value> {
    let project = |doc: &mut Value, fields: &[&str]| {
        if let Some(o) = doc.as_object_mut() {
            project_object(o, &paths(fields.iter().copied().chain(["_id"])));
        }
    };
    match collection {
        "setting" => {
            if !doc["key"].as_str().is_some_and(|k| crate::SETTING_KEYS.contains(&k)) {
                return None;
            }
            trim_settings(std::slice::from_mut(&mut doc));
        }
        "devices" => project(&mut doc, &device_fields()),
        "clients" => {
            project(&mut doc, &client_fields());
            if !keeps_client(&doc) {
                return None;
            }
        }
        _ => {}
    }
    Some(doc)
}

/// Fields to keep, as a tree of their names: a field with nothing under it is kept whole,
/// one with fields under it (`network_table.mac`) only with those.
#[derive(Default)]
struct Paths<'a>(BTreeMap<&'a str, Paths<'a>>);

fn paths<'a>(fields: impl IntoIterator<Item = &'a str>) -> Paths<'a> {
    let mut root = Paths::default();
    for f in fields {
        f.split('.').fold(&mut root, |node, name| node.0.entry(name).or_default());
    }
    root
}

/// Keeps the fields of `o` that `keep` names, as a MongoDB projection does: a dotted
/// field keeps its parent with only the named fields, of an object or of each object in
/// an array (other values in that array go, and a parent that is neither goes too).
fn project_object(o: &mut Map<String, Value>, keep: &Paths) {
    o.retain(|k, v| keep.0.get(k.as_str()).is_some_and(|sub| project_value(v, sub)));
}

/// Projects one value by `keep`; false when nothing of it is kept.
fn project_value(v: &mut Value, keep: &Paths) -> bool {
    if keep.0.is_empty() {
        return true;
    }
    match v {
        Value::Object(o) => {
            project_object(o, keep);
            true
        }
        Value::Array(items) => {
            items.retain_mut(|item| item.as_object_mut().map(|o| project_object(o, keep)).is_some());
            true
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A gateway's MACs, read from fields of its tables, are kept with only those fields,
    /// as the MongoDB projection of `informdump import` keeps them.
    #[test]
    fn a_gateway_keeps_only_the_named_fields_of_its_tables() {
        let gateway = json!({
            "_id": "g", "mac": "02:00:00:00:00:09", "type": "ugw", "x_ssh_password": "secret", "stat": { "bytes": 1 },
            "network_table": [{ "mac": "02:00:00:00:00:0a", "networkgroup": "LAN", "ip": "192.168.1.1", "dhcpd_start": "x" }, "odd"],
            "vap_table": [{ "bssid": "02:00:00:00:00:0b", "essid": "Home", "sta_table": [] }],
            "vwire_vap_table": { "bssid": "02:00:00:00:00:0c", "radio": "na" },
            "ethernet_table": [{ "mac": "02:00:00:00:00:0d", "name": "eth0" }],
        });
        assert_eq!(keep("devices", gateway).unwrap(), json!({
            "_id": "g", "mac": "02:00:00:00:00:09", "type": "ugw",
            "network_table": [{ "mac": "02:00:00:00:00:0a", "networkgroup": "LAN" }],
            "vap_table": [{ "bssid": "02:00:00:00:00:0b" }],
            "vwire_vap_table": { "bssid": "02:00:00:00:00:0c" },
            "ethernet_table": [{ "mac": "02:00:00:00:00:0d", "name": "eth0" }],
        }));
        // A table that is not one, as a projection drops it.
        assert_eq!(keep("devices", json!({ "_id": "g", "network_table": "none" })).unwrap(), json!({ "_id": "g" }));
    }

    #[test]
    fn element_adoption_keeps_only_whether_it_is_on() {
        let mut settings = vec![
            json!({ "_id": "a", "key": "element_adopt", "site_id": "s", "enabled": true, "x_element_psk": "secret", "x_pregenerated_dh_key": "k" }),
            json!({ "_id": "b", "key": "mgmt", "site_id": "s", "x_ssh_password": "kept" }),
        ];
        trim_settings(&mut settings);
        assert_eq!(settings[0], json!({ "_id": "a", "key": "element_adopt", "site_id": "s", "enabled": true }));
        assert_eq!(settings[1]["x_ssh_password"], "kept");
    }

    /// The fields the controller reads are kept, and of the `x_` fields (mostly the
    /// official controller's secrets) only the AP's inform key, its AES-GCM flag and its
    /// SSH host key's fingerprint.
    #[test]
    fn imports_keep_what_the_controller_reads_and_no_other_secret() {
        let (devices, clients) = (device_fields(), client_fields());
        for f in ["mac", "site_id", "x_authkey", "x_ssh_hostkey_fingerprint", "syslog_key", "radio_table", "model", "ip", "cfgversion", "x_aes_gcm", "mgmt_network_id", "wlangroup_id_ng", "wlangroup_id_na"] {
            assert!(devices.contains(&f), "devices: {f}");
        }
        for f in ["mac", "site_id", "blocked", "fixed_ap_mac", "name", "note", "hostname", "usergroup_id", "use_fixedip", "fixed_ip"] {
            assert!(clients.contains(&f), "clients: {f}");
        }
        let secrets: Vec<&str> = devices.iter().chain(&clients).copied().filter(|f| f.starts_with("x_")).collect();
        assert_eq!(secrets, ["x_authkey", "x_aes_gcm", "x_ssh_hostkey_fingerprint"]);
        for fields in [&devices, &clients] {
            assert!(fields.iter().enumerate().all(|(i, f)| !fields[..i].contains(f)), "{fields:?}");
        }
    }

    #[test]
    fn only_clients_with_settings_or_names_are_kept() {
        let site = json!({ "mac": "02:00:00:00:00:01", "site_id": "s" });
        let with = |k: &str, v: Value| {
            let mut u = site.clone();
            u[k] = v;
            u
        };
        for kept in [with("name", json!("TV")), with("note", json!("tablet")), with("usergroup_id", json!("g")), with("blocked", json!(true)), with("fixed_ap_enabled", json!("true")), with("use_fixedip", json!(true))] {
            assert!(keeps_client(&kept), "{kept}");
        }
        for left in [site.clone(), with("hostname", json!("kitchen-tv")), with("name", json!(" ")), with("usergroup_id", json!("")), with("blocked", json!(false)), with("use_fixedip", json!("false")), with("fixed_ap_enabled", json!(1))] {
            assert!(!keeps_client(&left), "{left}");
        }
    }

    #[test]
    fn a_whole_document_is_kept_as_the_import_from_mongodb_keeps_it() {
        let mgmt = json!({ "_id": "a", "key": "mgmt", "site_id": "s", "x_ssh_password": "kept" });
        assert_eq!(keep("setting", mgmt.clone()), Some(mgmt));
        assert_eq!(keep("setting", json!({ "_id": "b", "key": "super_smtp", "x_password": "p" })), None);
        let adopt = keep("setting", json!({ "_id": "c", "key": "element_adopt", "site_id": "s", "enabled": true, "x_element_psk": "p" }));
        assert_eq!(adopt, Some(json!({ "_id": "c", "key": "element_adopt", "site_id": "s", "enabled": true })));

        let device = keep("devices", json!({ "_id": "d", "mac": "02:00:00:00:00:01", "x_authkey": "k", "x_ssh_password": "p", "stat": {} })).unwrap();
        assert_eq!(device, json!({ "_id": "d", "mac": "02:00:00:00:00:01", "x_authkey": "k" }));

        assert_eq!(keep("clients", json!({ "_id": "e", "mac": "02:00:00:00:00:02", "name": "TV", "first_seen": 1 })), Some(json!({ "_id": "e", "mac": "02:00:00:00:00:02", "name": "TV" })));
        assert_eq!(keep("clients", json!({ "_id": "f", "mac": "02:00:00:00:00:03", "hostname": "phone" })), None);
        let wlan = json!({ "_id": "g", "name": "Home", "x_passphrase": "p" });
        assert_eq!(keep("wlanconf", wlan.clone()), Some(wlan));
    }

    #[test]
    fn each_collection_is_read_once_from_the_officials_name() {
        let read = crate::COLLECTIONS;
        assert!(read.iter().enumerate().all(|(i, c)| !read[..i].contains(c)), "{read:?}");
        for c in ["sites", "setting", "devices", "clients"] {
            assert!(read.contains(&c), "import reads {c} by this name");
        }
        assert_eq!([source("sites"), source("devices"), source("clients"), source("wlanconf")], ["site", "device", "user", "wlanconf"]);
    }
}
