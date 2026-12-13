//! A new site's settings, for a start with no other controller to import from:
//! what the official controller (10.6) writes when it makes a site, with fresh
//! secrets, and the country and time zone chosen.
//!
//! Where apctl differs on purpose: Element adoption is off and its hidden SSID is
//! not made (apctl does not adopt Element devices, and the SSID would broadcast
//! on every AP); meshing is off, as apctl always sends it; automatic firmware
//! upgrades are off, as apctl has none; analytics are off (`super_mgmt`, which a
//! new install's first-run wizard asks about); and the APs' SSH password is
//! generated whatever the admin's name, and stored with the crypt(3) hash the AP
//! config carries. The gateway-only fields of the LAN network (DHCP, NAT, IPv6)
//! are left out: an AP reads none of them.

use axum::extract::State;
use serde_json::{Value, json};

use crate::api::{ApiError, AppState, Json};
use crate::clock;
use crate::settings::{new_id, setting_mut};

/// The settings of a new site in this country (ISO 3166 numeric code, one apctl has
/// channel rules for) and time zone.
pub fn state(country: &Value, timezone: &str) -> Result<Value, String> {
    let site = new_id();
    let mut s = json!({
        "source": "apctl",
        "sites": [{ "_id": site, "name": "default", "desc": "Default", "attr_hidden_id": "default", "attr_no_delete": true, "anonymous_id": uuid() }],
        // An AP-only site still has the LAN the official makes for every site (named
        // "Default" in 10.6): the network its SSIDs and APs are on, untagged.
        "networkconf": [{
            "_id": new_id(), "site_id": site, "name": "Default", "purpose": "corporate", "networkgroup": "LAN", "attr_hidden_id": "LAN",
            "attr_no_delete": true, "enabled": true, "ip_subnet": "192.168.1.1/24", "vlan_enabled": false,
        }],
        "apgroup": [{ "_id": new_id(), "site_id": site, "attr_hidden_id": "default", "attr_no_delete": true, "name": "All APs", "for_wlanconf": false }],
        "usergroup": [{ "_id": new_id(), "site_id": site, "attr_hidden_id": "Default", "attr_no_delete": true, "name": "Default", "qos_rate_max_up": -1, "qos_rate_max_down": -1 }],
        "radiusprofile": [{
            "_id": new_id(), "site_id": site, "attr_hidden_id": "Default", "attr_no_delete": true, "name": "Default", "use_usg_auth_server": true,
            "auth_servers": [{ "ip": "192.168.1.1", "port": 1812, "x_secret": random_alnum(16) }], "acct_servers": [],
        }],
        "setting": [
            { "_id": new_id(), "site_id": site, "key": "connectivity", "enabled": false, "uplink_type": "gateway", "mlo_mesh_enabled": false,
              "x_mesh_essid": format!("vwire-{}", crate::random_hex::<8>()), "x_mesh_psk": crate::random_hex::<16>() },
            { "_id": new_id(), "site_id": site, "key": "element_adopt", "enabled": false },
            { "_id": new_id(), "site_id": site, "key": "ntp", "setting_preference": "auto", "ntp_server_1": "0.ubnt.pool.ntp.org",
              "ntp_server_2": "1.ubnt.pool.ntp.org", "ntp_server_3": "2.ubnt.pool.ntp.org", "ntp_server_4": "3.ubnt.pool.ntp.org" },
            { "_id": new_id(), "site_id": site, "key": "mgmt", "advanced_feature_enabled": true, "debug_tools_enabled": false, "led_enabled": true,
              "x_ssh_enabled": true, "x_ssh_bind_wildcard": false, "x_ssh_auth_password_enabled": true, "unifi_idp_enabled": true,
              "wifiman_enabled": true, "auto_upgrade": false, "x_api_token": random_alnum(64), "x_mgmt_key": crate::random_hex::<16>(),
              "x_ssh_username": ssh_username(), "x_ssh_keys": [] },
            { "_id": new_id(), "site_id": site, "key": "rsyslogd", "enabled": true, "this_controller": true, "this_controller_encrypted_only": true,
              "log_all_contents": true, "debug": false, "ip": "", "port": "514", "netconsole_enabled": false, "netconsole_host": "", "netconsole_port": "514" },
            { "_id": new_id(), "site_id": site, "key": "country" },
            { "_id": new_id(), "site_id": site, "key": "locale", "timezone": "UTC" },
            // Global (no site), as the official keeps it under its hidden "super" site.
            { "_id": new_id(), "key": "super_mgmt", "enable_analytics": false },
        ],
        "wlanconf": [], "config_meta": [], "devices": [], "clients": [],
    });
    crate::site::set_ssh_password(setting_mut(&mut s, "mgmt"), &random_alnum(24), None)?;
    crate::site::apply_site(&mut s, &json!({ "country": country, "timezone": timezone }))?;
    if setting_mut(&mut s, "country")["code"].is_null() {
        return Err("choose the country the APs are in".into());
    }
    Ok(s)
}

/// The APs' SSH user: 8 lower-case letters and digits, starting with a letter.
fn ssh_username() -> String {
    let first = random_from(b"abcdefghijklmnopqrstuvwxyz", 1);
    first + &random_from(b"abcdefghijklmnopqrstuvwxyz0123456789", 7)
}

fn random_alnum(n: usize) -> String {
    random_from(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", n)
}

/// `n` characters from `alphabet` (at most 256), each as likely as any other.
fn random_from(alphabet: &[u8], n: usize) -> String {
    // Bytes past the last whole multiple of the alphabet's length are drawn again.
    let limit = 256 - 256 % alphabet.len();
    let mut out = String::with_capacity(n);
    while out.len() < n {
        for b in crate::random_bytes::<32>() {
            if usize::from(b) < limit && out.len() < n {
                out.push(alphabet[usize::from(b) % alphabet.len()] as char);
            }
        }
    }
    out
}

/// A random (version 4) UUID.
fn uuid() -> String {
    let mut b = crate::random_bytes::<16>();
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex::encode(b);
    format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
}

/// GET /api/settings/state/new: what a new site may be set to.
pub async fn choices() -> Json<Value> {
    let (countries, timezones) = crate::site::region_choices();
    Json(json!({ "countries": countries, "timezones": timezones }))
}

#[derive(serde::Deserialize)]
pub struct NewSite {
    country: Value,
    timezone: String,
    /// Replace stored settings that are unreadable (and only those).
    #[serde(default)]
    start_over: bool,
}

/// Why a new site may not be started now: when there are settings, or stored ones that
/// are unreadable (unless starting over, which is only for those).
pub fn refusal(settings: bool, unreadable: bool, start_over: bool) -> Option<&'static str> {
    if settings {
        Some("apctl has settings already: a new site is only for a start without any")
    } else if unreadable && !start_over {
        Some("the stored settings are unreadable: restore a backup, import the settings again, or start over")
    } else if !unreadable && start_over {
        Some("there are no unreadable settings to start over from")
    } else {
        None
    }
}

/// POST /api/settings/state/new: starts a new site, when there are no settings yet
/// (an import or a restore replaces them; this does only to start over from stored
/// settings that are unreadable, when asked to: see [`refusal`]).
pub async fn create(State(s): State<AppState>, Json(b): Json<NewSite>) -> Result<Json<Value>, ApiError> {
    let refused = {
        let live = s.live.read().unwrap();
        refusal(live.state.is_some(), live.without_settings(), b.start_over)
    };
    if let Some(why) = refused {
        return Err(ApiError::conflict(why));
    }
    let state = state(&b.country, &b.timezone).map_err(ApiError::bad)?;
    // Checked again where the settings are stored: an import, or another new site,
    // may have come in since.
    let (tx, rx) = tokio::sync::oneshot::channel();
    s.ask(crate::engine::Input::StartSite { ts: clock::now_ts(), state, start_over: b.start_over, done: tx }, rx).await?.map_err(ApiError::conflict)?;
    tracing::info!("started a new site");
    Ok(Json(json!({ "ok": true })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_site_starts_from_none_and_starts_over_only_from_unreadable_settings() {
        // (settings, unreadable, start over) → refused
        for (settings, unreadable, start_over, refused) in [
            (false, false, false, false),
            (false, true, true, false),
            (false, true, false, true),
            (false, false, true, true),
            (true, false, false, true),
            (true, false, true, true),
        ] {
            assert_eq!(refusal(settings, unreadable, start_over).is_some(), refused, "{settings} {unreadable} {start_over}");
        }
    }

    #[test]
    fn a_new_site_renders_for_a_new_ap_with_fresh_secrets() {
        let s = state(&json!(208), "Europe/Copenhagen").unwrap();
        crate::dryrun::validate_state(&s).unwrap();
        let other = state(&json!("840"), "UTC").unwrap();
        let mgmt = |s: &Value| s["setting"].as_array().unwrap().iter().find(|d| d["key"] == "mgmt").unwrap().clone();
        let (a, b) = (mgmt(&s), mgmt(&other));
        for k in ["x_ssh_username", "x_ssh_password", "x_ssh_sha512passwd", "x_api_token", "x_mgmt_key"] {
            assert!(a[k].as_str().is_some_and(|v| !v.is_empty()) && a[k] != b[k], "{k}: {} {}", a[k], b[k]);
        }
        assert_eq!(a["x_ssh_password"].as_str().unwrap().len(), 24);
        assert!(a["x_ssh_sha512passwd"].as_str().unwrap().starts_with("$6$"));
        let code = |s: &Value| s["setting"].as_array().unwrap().iter().find(|d| d["key"] == "country").unwrap()["code"].clone();
        assert_eq!((code(&s), code(&other)), (json!("208"), json!("840")));
        assert!(state(&json!(4), "UTC").is_err(), "a country without channel rules");
        assert!(state(&json!(208), "Mars/Olympus").is_err());
        assert!(state(&Value::Null, "UTC").is_err(), "no country");

        // An SSID and an AP (as adoption makes its record): the AP's config renders.
        let mut s = s;
        crate::settings::create_wlan(&mut s, &json!({ "name": "Home", "passphrase": "a long passphrase" })).unwrap();
        // The demo AP's report: its radios and its firmware's capabilities (SHA-512 crypt among them).
        let inform: Value = serde_json::from_str(include_str!("../../informdump/src/demo/inform.json")).unwrap();
        let mac: inform::Mac = inform["mac"].as_str().unwrap().parse().unwrap();
        let mut ap = crate::adopt::new_device(&s, &inform, &mac);
        ap["site_id"] = s["sites"][0]["_id"].clone();
        assert_eq!(ap["mgmt_network_id"], s["networkconf"][0]["_id"], "the first AP is on the LAN");
        s["devices"] = json!([ap]);
        let render = crate::dryrun::apcfg_renderer(crate::EMULATE_VERSION.into());
        let req = crate::dryrun::RenderRequest { state: &s, device_mac: &mac.to_string(), inform: Some(&inform), cfgversion: "0123456789abcdef", previous_system_cfg: None };
        let (mgmt_cfg, system_cfg) = render(&req).unwrap();
        assert!(mgmt_cfg.contains("mgmt_url=https://unifi:8443/manage/site/default"), "{mgmt_cfg}");
        assert!(system_cfg.contains("ssid=Home"), "{system_cfg}");
        assert!(system_cfg.contains("system.analytics.status=disabled"));
        assert!(system_cfg.contains(&format!("users.1.name={}", a["x_ssh_username"].as_str().unwrap())), "{system_cfg}");
    }

    #[test]
    fn random_strings_draw_from_their_alphabet() {
        let u = uuid();
        assert!(u.len() == 36 && &u[14..15] == "4" && "89ab".contains(&u[19..20]), "{u}");
        let name = ssh_username();
        assert!(name.len() == 8 && name.starts_with(|c: char| c.is_ascii_lowercase()) && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()));
        assert!(random_alnum(64).chars().all(|c| c.is_ascii_alphanumeric()));
    }
}
