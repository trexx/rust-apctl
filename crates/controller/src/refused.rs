//! Clients an AP refuses to let join because of its MAC filter.
//!
//! An AP is given one list per SSID that serves three settings: the SSID's own MAC
//! filter, blocked clients and clients locked to another AP. When it refuses a join by
//! that list, the AP's connection tracker sends a `deny` report whose `assoc_status`
//! has bit 0 set (firmware 8.8.16: the driver's auth handler calls
//! `ubnt_track_sta_auth_status` with 1; a signal below the minimum is 4). It doesn't
//! say which setting refused the client: that is read here from the settings.
//!
//! The SSID's `mac_filter_rejections` counter is another matter: the driver also adds to
//! it for every probe request of a client the list refuses, so it goes up as devices
//! that never try to join pass by.

use std::collections::HashMap;

use inform::Mac;
use serde_json::{Value, json};

use crate::connections::ConnDetail;
use crate::model::Ts;
use crate::settings::{doc_mac, docs};

/// Why an AP refused a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Why {
    Blocked,
    /// The SSID admits only the clients on its list, and it isn't on it.
    NotListed,
    /// It is on the SSID's list of clients that may not join.
    Listed,
    /// It is locked to this other AP.
    Locked(Mac),
    /// The settings let it join: the AP doesn't have them yet.
    Unknown,
}

impl Why {
    /// By the settings, why `ap` refused `client` on the SSID named `essid`. What holds
    /// on every AP comes first: a client also locked to another AP wouldn't get in there.
    pub fn of(state: Option<&Value>, ap: Mac, client: Mac, essid: Option<&str>) -> Why {
        let Some(state) = state else { return Why::Unknown };
        let controls = crate::actions::controls(Some(state), &client);
        if controls.blocked {
            return Why::Blocked;
        }
        // An unset policy denies the clients listed, as the render has it.
        let filters = docs(state, "wlanconf").filter(|w| essid.is_some() && w["name"].as_str() == essid && apcfg::flag(w, "mac_filter_enabled", false));
        for w in filters {
            let listed = w["mac_filter_list"].as_array().into_iter().flatten().any(|m| doc_mac(m) == Some(client));
            match (w["mac_filter_policy"].as_str().unwrap_or("deny"), listed) {
                ("allow", false) => return Why::NotListed,
                ("deny", true) => return Why::Listed,
                _ => {}
            }
        }
        match controls.locked_to.and_then(|m| m.parse().ok()) {
            Some(to) if to != ap => Why::Locked(to),
            _ => Why::Unknown,
        }
    }

    /// Its name in the event (none: not known).
    fn name(self) -> Option<&'static str> {
        match self {
            Why::Blocked => Some("blocked"),
            Why::NotListed => Some("not_listed"),
            Why::Listed => Some("listed"),
            Why::Locked(_) => Some("locked"),
            Why::Unknown => None,
        }
    }

    /// How long after an event the next one for the same refusal waits. A client blocked
    /// or locked to another AP is refused as asked, for as long as it is in range.
    fn quiet(self) -> Ts {
        match self {
            Why::Blocked | Why::Locked(_) => 86400,
            Why::NotListed | Why::Listed | Why::Unknown => 3600,
        }
    }
}

/// A refusal: the AP, the client, the SSID and the reason.
type Refusal = (Mac, Mac, Option<String>, Why);

/// The refusals made an event lately: a client retries for as long as it is refused.
#[derive(Default)]
pub struct Refusals {
    /// When each was last made an event, and the attempts refused since.
    last: HashMap<Refusal, (Ts, i64)>,
}

/// Past this many, the ones that no longer hold back an event are dropped.
const REMEMBERED: usize = 1000;

impl Refusals {
    /// The data of the event for a refusal reported at `ts`, or none while the last such
    /// event is recent; the attempts refused meanwhile are counted in the next one.
    pub fn event(&mut self, ts: Ts, ap: Mac, client: Mac, essid: Option<&str>, why: Why, n: &ConnDetail) -> Option<Value> {
        let recent = |why: Why, at: Ts| (at..at + why.quiet()).contains(&ts);
        if self.last.len() >= REMEMBERED {
            self.last.retain(|(_, _, _, why), (at, _)| recent(*why, *at));
        }
        let now = crate::connections::auth_failures(n).max(1);
        let key = (ap, client, essid.map(str::to_string), why);
        let held = self.last.get_mut(&key);
        let attempts = match held {
            Some((at, more)) if recent(why, *at) => {
                *more += now;
                return None;
            }
            Some((_, more)) => *more + now,
            None => now,
        };
        self.last.insert(key, (ts, 0));
        let mut data = json!({ "essid": essid, "reason": why.name(), "attempts": attempts, "rssi": crate::connections::rssi(n) });
        if let Why::Locked(to) = why {
            data["locked_to"] = json!(to);
        }
        Some(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AP1: &str = "02:00:00:00:00:01";
    const AP2: &str = "02:00:00:00:00:02";
    const TOY: &str = "02:00:00:00:00:c1";

    fn mac(m: &str) -> Mac {
        m.parse().unwrap()
    }

    fn state(policy: Value, list: Value, client: Value) -> Value {
        json!({
            "wlanconf": [
                { "name": "Home", "mac_filter_enabled": false, "mac_filter_policy": "allow", "mac_filter_list": [] },
                { "name": "IoT", "mac_filter_enabled": true, "mac_filter_policy": policy, "mac_filter_list": list },
            ],
            "clients": [client],
        })
    }

    fn why(s: &Value, ap: &str, essid: &str) -> Why {
        Why::of(Some(s), mac(ap), mac(TOY), Some(essid))
    }

    #[test]
    fn the_reason_comes_from_the_settings() {
        let locked = json!({ "mac": TOY, "fixed_ap_enabled": true, "fixed_ap_mac": AP2 });
        let s = state(json!("allow"), json!(["02:00:00:00:00:c2"]), locked.clone());
        assert_eq!(why(&s, AP1, "IoT"), Why::NotListed, "before the lock: it wouldn't get in on the other AP either");
        assert_eq!(why(&s, AP1, "Home"), Why::Locked(mac(AP2)), "a filter that is off refuses none");
        assert_eq!(why(&s, AP2, "Home"), Why::Unknown, "the AP it is locked to");
        // On the list, however it writes the address: only the lock keeps it out.
        let s = state(json!("allow"), json!(["02-00-00-00-00-C1"]), locked);
        assert_eq!(why(&s, AP1, "IoT"), Why::Locked(mac(AP2)));
        for policy in [json!("deny"), Value::Null] {
            assert_eq!(why(&state(policy, json!([TOY]), json!({})), AP1, "IoT"), Why::Listed);
        }
        let s = state(json!("deny"), json!([TOY]), json!({ "mac": TOY, "blocked": true }));
        assert_eq!(why(&s, AP1, "IoT"), Why::Blocked);
        assert_eq!(why(&state(json!("allow"), json!([TOY]), json!({})), AP1, "IoT"), Why::Unknown, "allowed since: the AP has yet to hear of it");
        assert_eq!(Why::of(None, mac(AP1), mac(TOY), Some("IoT")), Why::Unknown);
    }

    #[test]
    fn a_client_that_keeps_trying_makes_one_event_an_hour() {
        let n: ConnDetail = serde_json::from_value(json!({ "auth_failures": "2", "auth_rssi": "-61" })).unwrap();
        let mut r = Refusals::default();
        let mut at = |ts: Ts, ap: &str, why: Why| r.event(ts, mac(ap), mac(TOY), Some("IoT"), why, &n);
        assert_eq!(at(1000, AP1, Why::NotListed), Some(json!({ "essid": "IoT", "reason": "not_listed", "attempts": 2, "rssi": -61.0 })));
        assert_eq!(at(1015, AP1, Why::NotListed), None);
        assert_eq!(at(4599, AP1, Why::NotListed), None);
        assert!(at(1020, AP2, Why::NotListed).is_some(), "each AP for itself");
        assert_eq!(at(4600, AP1, Why::NotListed).unwrap()["attempts"], 6, "those held back are counted");
        assert_eq!(at(8200, AP1, Why::NotListed).unwrap()["attempts"], 2, "and only once");
        // Another reason is news; a lock refuses as asked, so once a day.
        let locked = Why::Locked(mac(AP2));
        assert_eq!(at(8201, AP1, locked), Some(json!({ "essid": "IoT", "reason": "locked", "locked_to": AP2, "attempts": 2, "rssi": -61.0 })));
        assert_eq!(at(8201 + 86399, AP1, locked), None);
        assert!(at(8201 + 86400, AP1, locked).is_some());
        assert!(at(500, AP1, locked).is_some(), "a clock moved back holds nothing");
        assert_eq!(at(501, AP1, Why::Unknown).unwrap()["reason"], Value::Null);
    }

    #[test]
    fn refusals_no_longer_held_back_are_forgotten() {
        let mut r = Refusals::default();
        for i in 0..REMEMBERED {
            let client = mac(&format!("02:00:00:00:{:02x}:{:02x}", i >> 8, i & 255));
            assert!(r.event(0, mac(AP1), client, None, Why::NotListed, &ConnDetail::default()).is_some());
        }
        assert!(r.event(3600, mac(AP1), mac(TOY), None, Why::NotListed, &ConnDetail::default()).is_some());
        assert_eq!(r.last.len(), 1);
    }
}
