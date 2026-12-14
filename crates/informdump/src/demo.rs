//! A made-up site for demos, screenshots and UI work: three access points and
//! their clients over a day, written as a pcap stream that apctl's shadow mode
//! reads like a capture of real traffic. The demo in docs/tutorials/demo.md runs it.
//!
//! Everything is generated: names, MACs (real manufacturer prefixes so clients
//! get vendor names, made-up device parts), keys, neighbours and the routine.
//! The templates in `demo/` hold the fields a U6-Mesh on firmware 8.8 sends
//! and a site's settings, with made-up values. The output is deterministic
//! apart from where "now" falls.

use std::io::Write;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use inform::{Flags, Mac};
use serde_json::{Value, json};
use wire::synth::{self, Endpoint, http};

const TEMPLATE_INFORM: &str = include_str!("demo/inform.json");
const TEMPLATE_STATE: &str = include_str!("demo/state.json");

const SSID: &str = "Homestead";
const IOT_SSID: &str = "Homestead IoT";
const CONTROLLER_IP: [u8; 4] = [192, 168, 1, 10];
const CONTROLLER_MAC: [u8; 6] = [0x0e, 0x5d, 0x7a, 0, 0, 0x10];
const VERSION: &str = "8.8.11.20161";

struct Ap {
    mac: &'static str,
    name: &'static str,
    ip: [u8; 4],
    ng: RadioPlan,
    na: RadioPlan,
    /// Seconds before the end of the history when the AP restarts, and how long it is away.
    reboot: Option<(i64, i64)>,
}

/// One band's radio of an AP: its channel, width (MHz) and transmit power (dBm).
#[derive(Clone, Copy)]
struct RadioPlan {
    channel: i64,
    width: i64,
    power: i64,
}

impl Ap {
    /// Its radio on a band: `na`, else 2.4 GHz.
    fn radio(&self, band: &str) -> RadioPlan {
        if band == "na" { self.na } else { self.ng }
    }
}

const APS: [Ap; 3] = [
    Ap { mac: "0e:5d:7a:10:00:01", name: "Living Room", ip: [192, 168, 1, 21], ng: RadioPlan { channel: 1, width: 20, power: 14 }, na: RadioPlan { channel: 36, width: 80, power: 20 }, reboot: None },
    Ap { mac: "0e:5d:7a:10:00:02", name: "Upstairs", ip: [192, 168, 1, 22], ng: RadioPlan { channel: 6, width: 20, power: 12 }, na: RadioPlan { channel: 100, width: 80, power: 20 }, reboot: None },
    Ap { mac: "0e:5d:7a:10:00:03", name: "Studio", ip: [192, 168, 1, 23], ng: RadioPlan { channel: 11, width: 20, power: 12 }, na: RadioPlan { channel: 44, width: 40, power: 17 }, reboot: Some((5 * 3600 + 1200, 420)) },
];

/// The router the APs are plugged into (a real manufacturer prefix, a made-up device part).
const ROUTER_MAC: &str = "48:a9:8a:5e:01:01";

/// The center frequency (MHz) of a 20 MHz channel on a band: `na`, else 2.4 GHz.
fn center_freq(band: &str, channel: i64) -> i64 {
    if band == "na" { 5000 + channel * 5 } else { 2407 + channel * 5 }
}

/// Signal (dBm) at each location (living room, upstairs, studio) from each AP.
const SIGNAL: [[i64; 3]; 3] = [[-46, -66, -77], [-69, -49, -79], [-78, -76, -51]];

/// Signal (dBm) at each AP from each other AP on 2.4 GHz; 5 GHz arrives 9 dB weaker.
const AP_SIGNAL: [[i64; 3]; 3] = [[0, -58, -71], [-58, 0, -74], [-71, -74, 0]];

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Phone,
    Laptop,
    Tablet,
    Tv,
    Speaker,
    Iot,
    Server,
}

/// What sets a client apart from the routine.
#[derive(Clone, Copy, PartialEq)]
enum Quirk {
    /// Fails its handshake half the time before connecting.
    FailsHandshake,
    /// A weak link: now and then poor experience, and a kick when the signal drops.
    WeakLink,
    /// A guest, here for a few hours at the start of the history (instead of a plan).
    Visitor,
}

struct Client {
    mac: &'static str,
    hostname: &'static str,
    alias: Option<&'static str>,
    kind: Kind,
    /// Only on the 2.4 GHz IoT network.
    iot: bool,
    /// Signal offset from the location's.
    offset: i64,
    quirk: Option<Quirk>,
    /// (from hour, to hour, location) in UTC; hours past the last entry and
    /// before the first are away.
    plan: &'static [(f64, f64, usize)],
}

const ALWAYS_LIVING: &[(f64, f64, usize)] = &[(0.0, 24.0, 0)];
const ALWAYS_UP: &[(f64, f64, usize)] = &[(0.0, 24.0, 1)];
const ALWAYS_STUDIO: &[(f64, f64, usize)] = &[(0.0, 24.0, 2)];

const CLIENTS: &[Client] = &[
    Client { mac: "a4:83:e7:3c:41:0a", hostname: "Sams-iPhone", alias: Some("Sam's iPhone"), kind: Kind::Phone, iot: false, offset: 0, quirk: None,
             plan: &[(0.0, 7.4, 1), (7.4, 8.2, 0), (17.6, 18.4, 0), (18.4, 19.1, 2), (19.1, 23.2, 0), (23.2, 24.0, 1)] },
    Client { mac: "7c:2e:bd:92:5e:11", hostname: "Pixel-8", alias: Some("Robin's Pixel"), kind: Kind::Phone, iot: false, offset: -3, quirk: None,
             plan: &[(0.0, 7.0, 1), (7.0, 8.6, 0), (8.6, 12.4, 2), (12.4, 13.1, 0), (13.1, 17.4, 2), (17.4, 22.6, 0), (22.6, 24.0, 1)] },
    Client { mac: "a0:a4:c5:5b:21:7f", hostname: "WORK-LT-0417", alias: Some("Work laptop"), kind: Kind::Laptop, iot: false, offset: 2, quirk: None,
             plan: &[(8.7, 12.5, 2), (13.0, 17.7, 2)] },
    Client { mac: "f0:18:98:6e:0c:d2", hostname: "MacBook-Air", alias: None, kind: Kind::Laptop, iot: false, offset: 0, quirk: None,
             plan: &[(6.9, 7.6, 0), (19.4, 23.1, 0)] },
    Client { mac: "3c:22:fb:a1:77:40", hostname: "iPad", alias: None, kind: Kind::Tablet, iot: false, offset: -2, quirk: None,
             plan: &[(7.0, 7.5, 0), (20.6, 23.0, 1)] },
    Client { mac: "6c:ac:c2:18:9d:33", hostname: "Galaxy-Tab-S9", alias: None, kind: Kind::Tablet, iot: false, offset: -4, quirk: None,
             plan: &[(15.8, 18.2, 0)] },
    Client { mac: "98:d6:f7:20:4b:6e", hostname: "LG-webOS-TV", alias: Some("Living room TV"), kind: Kind::Tv, iot: false, offset: -6, quirk: None, plan: ALWAYS_LIVING },
    Client { mac: "5c:aa:fd:0d:e1:5a", hostname: "Sonos-Kitchen", alias: Some("Kitchen speaker"), kind: Kind::Speaker, iot: false, offset: -8, quirk: None, plan: ALWAYS_LIVING },
    Client { mac: "48:a6:b8:7f:02:c9", hostname: "Sonos-Bedroom", alias: Some("Bedroom speaker"), kind: Kind::Speaker, iot: false, offset: -5, quirk: None, plan: ALWAYS_UP },
    Client { mac: "f4:f5:d8:44:9a:10", hostname: "Chromecast", alias: None, kind: Kind::Tv, iot: false, offset: -7, quirk: None, plan: ALWAYS_UP },
    Client { mac: "dc:a6:32:b7:58:0f", hostname: "raspberrypi", alias: Some("Home Assistant"), kind: Kind::Server, iot: false, offset: -4, quirk: None, plan: ALWAYS_UP },
    Client { mac: "fc:a1:83:5a:3e:62", hostname: "amazon-echo", alias: None, kind: Kind::Speaker, iot: true, offset: -3, quirk: None, plan: ALWAYS_LIVING },
    Client { mac: "18:b4:30:6d:12:a5", hostname: "Nest-Thermostat", alias: Some("Thermostat"), kind: Kind::Iot, iot: true, offset: -9, quirk: None, plan: ALWAYS_LIVING },
    Client { mac: "70:ee:50:3a:19:c4", hostname: "Netatmo-Weather", alias: None, kind: Kind::Iot, iot: true, offset: -6, quirk: None, plan: ALWAYS_STUDIO },
    Client { mac: "24:0a:c4:91:2f:08", hostname: "esp-greenhouse", alias: Some("Greenhouse sensor"), kind: Kind::Iot, iot: true, offset: -24, quirk: Some(Quirk::WeakLink), plan: ALWAYS_STUDIO },
    Client { mac: "9c:9c:1f:c2:60:4d", hostname: "esp-doorbell", alias: Some("Doorbell"), kind: Kind::Iot, iot: true, offset: -14, quirk: Some(Quirk::FailsHandshake), plan: ALWAYS_LIVING },
    Client { mac: "50:ec:50:4e:aa:17", hostname: "roborock-vacuum", alias: Some("Vacuum"), kind: Kind::Iot, iot: true, offset: -8, quirk: None,
             plan: &[(0.0, 10.2, 0), (10.2, 10.7, 1), (10.7, 11.0, 2), (11.0, 24.0, 0)] },
    Client { mac: "00:bb:3a:7e:05:b8", hostname: "Kindle", alias: None, kind: Kind::Tablet, iot: false, offset: -2, quirk: None, plan: &[(21.4, 23.6, 1)] },
    Client { mac: "ac:bc:32:0f:6a:93", hostname: "Guest-iPhone", alias: None, kind: Kind::Phone, iot: false, offset: 0, quirk: Some(Quirk::Visitor), plan: &[] },
];

/// A neighbouring network: (bssid, essid, band, channel, width, signal at each AP).
type Neighbour = (&'static str, &'static str, &'static str, i64, i64, [i64; 3]);

const NEIGHBOURS: &[Neighbour] = &[
    ("16:9e:2c:41:4f:21", "Fibre-4F21", "ng", 1, 20, [-71, -78, -84]),
    ("16:9e:2c:41:4f:25", "Fibre-4F21-5G", "na", 36, 80, [-81, -86, -90]),
    ("3a:07:b1:62:91:02", "HomeHub-91", "ng", 6, 20, [-83, -74, -86]),
    ("3a:07:b1:62:91:06", "HomeHub-91", "na", 52, 80, [-89, -79, -91]),
    ("a6:51:0e:7b:20:c3", "Castle Guest", "ng", 11, 20, [-88, -85, -73]),
    ("da:12:6f:ee:01:9b", "DIRECT-9B-Printer", "ng", 6, 20, [-79, -72, -87]),
    ("5e:c4:88:03:d0:70", "", "ng", 11, 20, [-90, -86, -77]),
    ("72:3d:91:5a:b8:44", "Riverside", "na", 100, 80, [-90, -84, -92]),
];

/// A stranger broadcasting our network name (shown as a suspicious network).
const LOOKALIKE: (&str, &str, i64, i64) = ("ae:41:73:09:c2:5e", SSID, 11, -82);

/// Deterministic noise.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
    fn range(&mut self, lo: i64, hi: i64) -> i64 {
        lo + (self.next() % (hi - lo + 1) as u64) as i64
    }
}

fn mac_bytes(mac: &str) -> [u8; 6] {
    let m: Mac = mac.parse().expect("valid demo MAC");
    m.0
}

/// A BSSID derived from the AP's MAC, as the firmware numbers its VAPs.
fn bssid(ap: Mac, radio: &str, vap: u8) -> String {
    let mut b = ap.0;
    b[0] |= 0x02;
    b[3] = b[3].wrapping_add(if radio == "na" { 0x20 } else { 0x10 });
    b[5] = b[5].wrapping_add(vap * 8);
    Mac(b).to_string()
}

/// Deterministic bytes for a seed (a key, an identifier).
fn seeded(seed: &str) -> impl Iterator<Item = u8> {
    let mut r = Rng(seed.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100_0000_01b3)));
    std::iter::from_fn(move || Some(r.next() as u8))
}

fn hex_key(seed: &str, bytes: usize) -> String {
    hex::encode(seeded(seed).take(bytes).collect::<Vec<u8>>())
}

/// [`seeded`] bytes as an array.
fn seeded_array<const N: usize>(seed: &str) -> [u8; N] {
    let mut bytes = seeded(seed);
    std::array::from_fn(|_| bytes.next().unwrap_or_default())
}

/// What an AP derives from its MAC, worked out once: its keys and the identifiers its
/// informs carry, which the settings (`demo-state`) hold too.
struct ApIds {
    mac: Mac,
    serial: String,
    authkey: [u8; 16],
    syslog_key: [u8; 32],
    hash_id: [u8; 8],
    hash_hex: String,
    fingerprint: String,
    qrid: String,
}

impl ApIds {
    fn new(ap: &Ap) -> Self {
        let hash_id = seeded_array(&format!("hash {}", ap.mac));
        ApIds {
            mac: Mac(mac_bytes(ap.mac)),
            serial: ap.mac.replace(':', "").to_uppercase(),
            authkey: seeded_array(ap.mac),
            syslog_key: seeded_array(&format!("syslog {}", ap.mac)),
            hash_id,
            hash_hex: hex::encode(hash_id),
            fingerprint: format!("SHA256:{}", hex_key(&format!("fp {}", ap.mac), 21)),
            qrid: hex_key(&format!("qr {}", ap.mac), 3),
        }
    }
}

/// A syslog datagram as the AP sends it, under a random nonce.
fn seal_syslog(ids: &ApIds, text: &str) -> Vec<u8> {
    let nonce: [u8; 12] = crate::random_iv()[..12].try_into().expect("12 bytes");
    wire::syslog_frame::seal(ids.hash_id, &ids.syslog_key, nonce, text)
}

fn ip(v: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", v[0], v[1], v[2], v[3])
}

/// Where the APs inform.
/// A time as an AP writes its local time ("2026-10-09T18:11:40"), for an AP on UTC.
fn local_time(ts: i64) -> String {
    let (days, secs) = (ts.div_euclid(86_400), ts.rem_euclid(86_400));
    // The civil date of a day count (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}", secs / 3600, secs / 60 % 60, secs % 60)
}

fn inform_url() -> String {
    format!("http://{}:8080/inform", ip(CONTROLLER_IP))
}

/// The controller settings to import (`apctl serve --keys`, then the
/// Settings page): the template site with our APs, networks and named clients.
pub fn state() -> Result<Value> {
    let mut s: Value = serde_json::from_str(TEMPLATE_STATE)?;
    let template = s["devices"].as_array().and_then(|d| d.first()).cloned().unwrap_or_default();
    s["devices"] = APS
        .iter()
        .enumerate()
        .map(|(i, ap)| {
            let ids = ApIds::new(ap);
            let mut d = template.clone();
            d["_id"] = json!({ "$oid": format!("{:024x}", 0xd0 + i) });
            d["mac"] = json!(ap.mac);
            d["name"] = json!(ap.name);
            d["ip"] = json!(ip(ap.ip));
            d["serial"] = json!(ids.serial);
            d["x_authkey"] = json!(hex::encode(ids.authkey));
            d["syslog_key"] = json!(hex::encode(ids.syslog_key));
            d["inform_url"] = json!(inform_url());
            for r in d["radio_table"].as_array_mut().into_iter().flatten() {
                let plan = ap.radio(r["radio"].as_str().unwrap_or_default());
                r["channel"] = json!(plan.channel);
                r["ht"] = json!(plan.width);
                r["tx_power_mode"] = json!("custom");
                r["tx_power"] = json!(plan.power);
            }
            d
        })
        .collect();
    s["clients"] = CLIENTS
        .iter()
        .enumerate()
        .filter_map(|(i, c)| Some(json!({ "_id": { "$oid": format!("{:024x}", 0x100 + i) }, "mac": c.mac, "hostname": c.hostname, "name": c.alias? })))
        .collect();
    Ok(s)
}

/// Where a client is at `ts` (seconds since the epoch), if at home.
fn location(c: &Client, ts: i64, start: i64) -> Option<usize> {
    if c.quirk == Some(Quirk::Visitor) {
        let since = ts - start;
        return (2 * 3600..5 * 3600 + 900).contains(&since).then_some(0);
    }
    let hour = (ts.rem_euclid(86_400)) as f64 / 3600.0;
    c.plan.iter().find(|(a, b, _)| hour >= *a && hour < *b).map(|p| p.2)
}

/// How busy a client is at this hour (0..1).
fn activity(kind: Kind, hour: f64) -> f64 {
    let evening = if (18.5..23.0).contains(&hour) { 1.0 } else { 0.15 };
    match kind {
        Kind::Tv => if (19.0..23.0).contains(&hour) { 1.0 } else { 0.01 },
        Kind::Speaker => if (7.0..8.0).contains(&hour) || (18.0..21.0).contains(&hour) { 0.8 } else { 0.02 },
        Kind::Laptop => 0.6,
        Kind::Phone | Kind::Tablet => 0.3 + 0.5 * evening,
        Kind::Iot => 1.0,
        Kind::Server => 0.7,
    }
}

/// Peak download rate in bytes per second.
fn peak_rate(kind: Kind) -> f64 {
    match kind {
        Kind::Tv => 2_400_000.0,
        Kind::Laptop => 900_000.0,
        Kind::Phone | Kind::Tablet => 250_000.0,
        Kind::Speaker => 40_000.0,
        Kind::Iot => 600.0,
        Kind::Server => 60_000.0,
    }
}

#[derive(Clone, Default)]
struct Session {
    ap: usize,
    /// Its index in [`VAPS`].
    vap: usize,
    since: i64,
    rx: f64,
    tx: f64,
    signal: i64,
    /// TX retries, attempts and drops: more retries and drops on a weaker signal.
    retries: f64,
    attempts: f64,
    dropped: f64,
}

/// What a VAP's stations add up to in one report: bytes down and up since the last, and
/// their signals and satisfactions summed.
#[derive(Default, Clone, Copy)]
struct VapLoad {
    down: f64,
    up: f64,
    signal: i64,
    satisfaction: i64,
}

/// An AP's VAP table (`vap_table`) and what its stations add up to.
struct VapTable {
    rows: Vec<Value>,
    /// Its stations, over every VAP.
    clients: i64,
    /// The AP's satisfaction: the lowest of its VAPs' with stations, 100 with none.
    satisfaction: i64,
}

#[derive(Default, Clone)]
struct ApCounters {
    tx: f64,
    rx: f64,
    pkts: f64,
    retries: f64,
}

/// One inform or notification to send: (time, AP index, payload).
type Out = (i64, usize, Value);

struct Sim {
    rng: Rng,
    template: Value,
    ids: Vec<ApIds>,
    start: i64,
    end_history: i64,
    sessions: Vec<Option<Session>>,
    counters: Vec<ApCounters>,
    vap_counters: Vec<[ApCounters; VAPS.len()]>,
    syslog: Vec<(i64, usize, String)>,
    cfgversion: Vec<String>,
}

impl Sim {
    fn ap_up(&self, i: usize, ts: i64) -> bool {
        match APS[i].reboot {
            Some((before_end, away)) => {
                let down = self.end_history - before_end;
                !(down..down + away).contains(&ts)
            }
            None => true,
        }
    }

    fn uptime(&self, i: usize, ts: i64) -> i64 {
        match APS[i].reboot {
            Some((before_end, away)) if ts >= self.end_history - before_end + away => ts - (self.end_history - before_end + away) + 60,
            _ => ts - self.start + 9 * 86_400 + 3_717 * (i as i64 + 1),
        }
    }

    fn notif(&self, ap: usize, payload: Value) -> Value {
        json!({ "mac": APS[ap].mac, "inform_as_notif": true, "notif_reason": "event", "notif_payload": payload,
                "cfgversion": self.cfgversion[ap], "hostname": APS[ap].name, "version": VERSION, "model": "U6M" })
    }

    fn log(&mut self, ts: i64, ap: usize, prog: &str, msg: String) {
        self.syslog.push((ts, ap, format!("{prog}: {msg}")));
    }

    /// Moves clients to where they are at `ts`, returning connection notifications.
    fn step_clients(&mut self, ts: i64, out: &mut Vec<Out>) {
        for (ci, c) in CLIENTS.iter().enumerate() {
            let want = location(c, ts, self.start).and_then(|loc| {
                // The strongest AP that is up, if the signal is usable.
                (0..APS.len())
                    .filter(|a| self.ap_up(*a, ts))
                    .map(|a| (a, SIGNAL[loc][a] + c.offset))
                    .max_by_key(|(_, s)| *s)
                    .filter(|(_, s)| *s > -84)
            });
            let at = ts - self.rng.range(1, 40);
            // An AP that lost power says nothing more: its clients' sessions end with it,
            // and they associate afresh wherever they go.
            if self.sessions[ci].as_ref().is_some_and(|s| !self.ap_up(s.ap, ts)) {
                self.sessions[ci] = None;
            }
            let cur = self.sessions[ci].as_ref().map(|s| s.ap);
            match (cur, want) {
                (None, Some((ap, signal))) => {
                    let vi = vap_of(c, signal);
                    let vap = VAPS[vi].name;
                    // The doorbell sometimes fails its handshake first.
                    if c.quirk == Some(Quirk::FailsHandshake) && self.rng.unit() < 0.5 {
                        out.push((at - 6, ap, self.notif(ap, json!({ "message_type": "STA_ASSOC_TRACKER", "event_type": "failure", "mac": c.mac, "vap": vap,
                            "assoc_delta": "21000", "wpa_auth_failures": "1", "auth_rssi": signal.to_string(), "sta_dc_reason": "4-way handshake timeout" }))));
                        self.log(at - 6, ap, "hostapd", format!("{vap}: AP-STA-POSSIBLE-PSK-MISMATCH {}", c.mac));
                    }
                    let assoc = self.rng.range(8_000, 40_000);
                    let auth = assoc + self.rng.range(20_000, 90_000);
                    let ipd = auth + self.rng.range(40_000, 900_000);
                    let traffic = ipd + self.rng.range(30_000, 300_000);
                    out.push((at, ap, self.notif(ap, json!({ "message_type": "STA_ASSOC_TRACKER", "event_type": "success", "mac": c.mac, "vap": vap,
                        "assoc_delta": assoc.to_string(), "wpa_auth_delta": auth.to_string(), "ip_delta": ipd.to_string(), "traffic_delta": traffic.to_string(),
                        "dns_responses": "2", "dns_timeouts": "0", "auth_rssi": signal.to_string(), "avg_rssi": signal.to_string(),
                        "auth_algo": "wpa2", "ip_assign_type": "dhcp" }))));
                    self.log(at, ap, "hostapd", format!("{vap}: STA {} IEEE 802.11: associated", c.mac));
                    self.log(at, ap, "hostapd", format!("{vap}: STA {} WPA: pairwise key handshake completed (RSN)", c.mac));
                    self.sessions[ci] = Some(Session { ap, vap: vi, since: at, signal, ..Default::default() });
                }
                (Some(old), None) => {
                    let s = self.sessions[ci].take().unwrap();
                    out.push((at, old, self.notif(old, json!({ "message_type": "STA_ASSOC_TRACKER", "event_type": "sta_leave", "mac": c.mac,
                        "vap": VAPS[s.vap].name, "avg_rssi": s.signal.to_string() }))));
                    self.log(at, old, "hostapd", format!("{}: STA {} IEEE 802.11: disassociated", VAPS[s.vap].name, c.mac));
                }
                (Some(old), Some((ap, signal))) if old != ap => {
                    let s = self.sessions[ci].take().unwrap();
                    let vi = vap_of(c, signal);
                    let to = &VAPS[vi];
                    let old_vap = VAPS[s.vap].name;
                    // Phones get a steering request first; most accept.
                    if c.kind == Kind::Phone {
                        let p = format!("wlan: [0:I:ANY] [UNSPECIFIED] vap-0({old_vap}):");
                        self.log(at - 2, old, "kernel", format!("{p}BTM: STA {} RSSI: {}, candidates: 1, error: 0, flags: ALLOW (0x1)", c.mac, s.signal));
                        self.log(at - 2, old, "kernel", format!("{p}BTM: [0]{{{} ch{}/op128/phy14}}", bssid(self.ids[ap].mac, to.radio, to.idx), APS[ap].radio(to.radio).channel));
                        let status = if self.rng.unit() < 0.8 { 0 } else { 7 };
                        self.log(at - 1, old, "kernel", format!("{p}BTM: Received response from [{}](len = 5): dialog_token 1, status {status}, delay 0, bssid {}, cancel 0", c.mac,
                            if status == 0 { bssid(self.ids[ap].mac, to.radio, to.idx) } else { "n/a".into() }));
                    }
                    let fast = !c.iot && c.kind != Kind::Iot;
                    let left_at = s.signal - self.rng.range(4, 10);
                    let assoc = self.rng.range(4_000, 15_000);
                    out.push((at, old, self.notif(old, json!({ "message_type": "STA_ASSOC_TRACKER", "event_type": "sta_roam", "mac": c.mac, "vap": old_vap,
                        "avg_rssi": left_at.to_string(), "assoc_status": "0" }))));
                    out.push((at + 1, ap, self.notif(ap, json!({ "message_type": "STA_ASSOC_TRACKER", "event_type": "soft failure", "mac": c.mac, "vap": to.name,
                        "ip_assign_type": "roam", "auth_rssi": signal.to_string(), "auth_algo": if fast { "ft" } else { "wpa2" },
                        "assoc_delta": assoc.to_string() }))));
                    // A new association, whose uptime and counters start again (as an AP lists it), as a fresh join's do.
                    self.sessions[ci] = Some(Session { ap, vap: vi, since: at, signal, ..Default::default() });
                }
                _ => {}
            }
        }
    }

    /// A full status report from AP `i`, after `dt` seconds of traffic.
    fn inform(&mut self, i: usize, ts: i64, dt: f64) -> Value {
        let hour = ts.rem_euclid(86_400) as f64 / 3600.0;
        let (stas, loads) = self.stations(i, ts, dt, hour);
        let busy = 0.5 + 0.5 * (((hour - 20.0) / 24.0 * std::f64::consts::TAU).cos());
        let totals = self.count_traffic(i, dt, &loads);
        let vaps = self.vaps(i, dt, stas, &loads);
        let mut p = self.template.clone();
        for r in p["radio_table"].as_array_mut().into_iter().flatten() {
            self.radio(r, i, ts, busy, &totals);
        }
        self.system(&mut p, i, ts, busy, &totals, vaps);
        p
    }

    /// The station tables of AP `i`'s VAPs (2.4 GHz, 5 GHz, IoT) and what each one's
    /// stations add up to over the last `dt` seconds; moves its clients' counters on.
    fn stations(&mut self, i: usize, ts: i64, dt: f64, hour: f64) -> ([Vec<Value>; VAPS.len()], [VapLoad; VAPS.len()]) {
        let mut stas: [Vec<Value>; VAPS.len()] = Default::default();
        let mut loads = [VapLoad::default(); VAPS.len()];
        for (ci, c) in CLIENTS.iter().enumerate() {
            let Some(s) = self.sessions[ci].as_mut().filter(|s| s.ap == i) else { continue };
            let loc = location(c, ts, self.start).unwrap_or(0);
            let signal = SIGNAL[loc][i] + c.offset + self.rng.range(-3, 3);
            s.signal = signal;
            let load = activity(c.kind, hour) * (0.4 + 0.6 * self.rng.unit());
            let down = peak_rate(c.kind) * load * dt;
            let up = down * if c.kind == Kind::Server { 0.9 } else { 0.12 };
            s.rx += up;
            s.tx += down;
            let vi = s.vap;
            let vap = &VAPS[vi];
            loads[vi].down += down;
            loads[vi].up += up;
            let na = vap.radio == "na";
            let rate = match (na, signal) {
                (true, s) if s > -55 => 1_200_900,
                (true, s) if s > -65 => 864_800,
                (true, _) => 432_300,
                (false, s) if s > -60 => 286_800,
                (false, s) if s > -72 => 144_400,
                (false, _) => 57_800,
            };
            let ax = !matches!(c.kind, Kind::Iot | Kind::Speaker);
            let sat = (100 + (signal + 60).min(0) * 2).clamp(20, 100);
            loads[vi].signal += signal;
            loads[vi].satisfaction += sat;
            let sent = down / 1100.0;
            let (retry, drop) = match signal {
                s if s < -80 => (0.35, 0.02),
                s if s < -70 => (0.2, 0.005),
                s if s < -60 => (0.08, 0.0),
                _ => (0.03, 0.0),
            };
            (s.attempts, s.retries, s.dropped) = (s.attempts + sent, s.retries + sent * retry, s.dropped + sent * drop);
            stas[vi].push(json!({
                "mac": c.mac, "hostname": c.hostname, "ip": format!("192.168.1.{}", 100 + ci), "authorized": true, "state": 11,
                "rssi": signal + 95, "signal": signal, "noise": -95, "tx_rate": rate, "rx_rate": rate * 9 / 10,
                "tx_bytes": s.tx as i64, "rx_bytes": s.rx as i64, "tx_packets": (s.tx / 1200.0) as i64, "rx_packets": (s.rx / 600.0) as i64,
                "tx_retries": s.retries as i64, "wifi_tx_attempts": s.attempts as i64, "wifi_tx_dropped": s.dropped as i64, "idletime": self.rng.range(0, 8), "uptime": ts - s.since,
                "satisfaction": sat, "satisfaction_reason": 0, "anomalies": if sat < 70 { 1 } else { 0 },
                "nss": if c.kind == Kind::Iot { 1 } else { 2 },
                "is_11ax": ax, "is_11ac": na, "is_11n": true, "is_11r": !c.iot, "vlan_id": 1,
                // `avg` in ms and `max` in µs, as the AP reports them.
                "wifi_tx_latency_mov": { "avg": if signal < -70 { 12 } else { 2 }, "max": 40_000, "min": 0 },
                // TCP round trips in ms (-1 without samples), longer on a weak link.
                "tx_tcp_stats": { "lat_avg": if signal < -72 { self.rng.range(40, 90) } else { self.rng.range(6, 20) }, "lat_samples": 12 },
                "rx_tcp_stats": if c.kind == Kind::Iot { json!({ "lat_avg": -1, "lat_samples": 0 }) } else { json!({ "lat_avg": self.rng.range(8, 30), "lat_samples": 5 }) },
                "state_pwrmgt": matches!(c.kind, Kind::Iot | Kind::Speaker) || load < 0.2,
            }));
            // Now and then (about hourly and every two hours): poor experience, and a kick.
            let weak = c.quirk == Some(Quirk::WeakLink);
            if weak && self.rng.unit() < dt / 3600.0 {
                let (bssid, radio) = (bssid(self.ids[i].mac, vap.radio, vap.idx), vap.radio_name());
                self.log(ts, i, "mcad", format!("wireless_agg_stats.log_sta_anomalies(): bssid={bssid} radio={radio} vap={} sta={} signal={signal} satisfaction_now={sat} anomalies=low_rssi,high_tcp_latency", vap.name, c.mac));
            }
            if weak && signal < -76 && self.rng.unit() < dt / 7200.0 {
                self.log(ts, i, "stamgr", format!("kick-sta-on {} {} (reason:Low RSSI rssi:{})", c.mac, vap.name, signal + 95));
            }
        }
        (stas, loads)
    }

    /// Adds the VAPs' traffic to AP `i`'s own counters, and returns them.
    fn count_traffic(&mut self, i: usize, dt: f64, loads: &[VapLoad; VAPS.len()]) -> ApCounters {
        let c = &mut self.counters[i];
        let (down, up): (f64, f64) = loads.iter().fold((0.0, 0.0), |a, v| (a.0 + v.down, a.1 + v.up));
        c.tx += up + 400.0 * dt;
        c.rx += down + 900.0 * dt;
        c.pkts += (down + up) / 1000.0;
        c.retries += (down + up) / 1000.0 * 0.05;
        c.clone()
    }

    /// AP `i`'s VAP table, each VAP with its stations.
    fn vaps(&mut self, i: usize, dt: f64, mut stas: [Vec<Value>; VAPS.len()], loads: &[VapLoad; VAPS.len()]) -> VapTable {
        let ap = &APS[i];
        let (mut clients, mut satisfaction) = (0, None::<i64>);
        let rows = VAPS
            .iter()
            .enumerate()
            .map(|(vi, vap @ &Vap { radio, idx, essid, name })| {
                let vc = &mut self.vap_counters[i][vi];
                let load = loads[vi];
                vc.tx += load.down + 2_000.0 * dt;
                vc.rx += load.up + 500.0 * dt;
                vc.pkts += (load.down + load.up) / 1000.0 + dt;
                let sta = std::mem::take(&mut stas[vi]);
                let n = sta.len() as i64;
                let (avg, sat) = if n > 0 { (load.signal / n, load.satisfaction / n) } else { (0, 100) };
                if n > 0 {
                    clients += n;
                    satisfaction = Some(satisfaction.map_or(sat, |s| s.min(sat)));
                }
                let na = radio == "na";
                let plan = ap.radio(radio);
                json!({
                    "bssid": bssid(self.ids[i].mac, radio, idx), "essid": essid, "radio": radio, "radio_name": vap.radio_name(),
                    "name": name, "id": format!("{vi}"), "channel": plan.channel, "bw": plan.width,
                    "tx_power": plan.power, "usage": "user", "up": true, "state": "RUN", "num_sta": n,
                    "tx_bytes": vc.tx as i64, "rx_bytes": vc.rx as i64, "tx_packets": (vc.tx / 1100.0) as i64, "rx_packets": (vc.rx / 500.0) as i64,
                    "tx_retries": (vc.tx / 1100.0 * if na { 0.04 } else { 0.11 }) as i64, "tx_dropped": 0, "rx_dropped": 0, "tx_errors": 0, "ccq": 0,
                    "satisfaction": sat, "avg_client_signal": avg, "wifi_tx_latency_mov": { "avg": if na { 2 } else { 6 }, "max": 40, "min": 0 },
                    "tx_mcast": (vc.pkts * 0.02) as i64, "rx_mcast": (vc.pkts * 0.01) as i64, "tx_bcast": (vc.pkts * 0.01) as i64, "rx_bcast": (vc.pkts * 0.005) as i64,
                    "wifi_tx_attempts": (vc.tx / 1000.0) as i64, "wifi_tx_dropped": 0, "sta_table": sta,
                })
            })
            .collect();
        VapTable { rows, clients, satisfaction: satisfaction.unwrap_or(100) }
    }

    /// Fills in one of AP `i`'s radios: channel use, counters, neighbours and spectrum.
    fn radio(&mut self, r: &mut Value, i: usize, ts: i64, busy: f64, totals: &ApCounters) {
        let ap = &APS[i];
        let na = r["radio"] == "na";
        let band = if na { "na" } else { "ng" };
        let base = if na { 6.0 } else { 22.0 };
        let interf = if na { 2 } else { self.rng.range(9, 18) };
        let self_tx = ((if na { 14.0 } else { 6.0 }) * busy + self.rng.unit() * 3.0) as i64;
        let total = (base * (0.6 + 0.4 * busy)) as i64 + interf + self_tx;
        let ath = &mut r["athstats"];
        ath["cu_total"] = json!(total.min(95));
        ath["cu_self_tx"] = json!(self_tx);
        ath["cu_self_rx"] = json!(self_tx / 3);
        ath["cu_interf"] = json!(interf);
        ath["noise_floor"] = json!(if na { -96 } else { -93 + self.rng.range(-1, 1) });
        ath["n_tx_pkts"] = json!(totals.pkts as i64);
        ath["n_tx_retries"] = json!((totals.retries * if na { 0.7 } else { 1.6 }) as i64);
        ath["n_rx_pkts"] = json!((totals.pkts * 0.6) as i64);
        // Driver counters since the AP started: the 2.4 GHz radios wait for a quiet channel now and then.
        let up = self.uptime(i, ts);
        ath["ast_cst"] = json!(if na { 0 } else { up / 90 });
        ath["ast_txto"] = json!(if na { 0 } else { up / 3600 });
        ath["ast_ath_reset"] = json!(i64::from(!na && i == 2));
        let mut scan: Vec<Value> = NEIGHBOURS
            .iter()
            .filter(|n| n.2 == band)
            .map(|n| neighbour(n.0, n.1, band, n.3, n.4, n.5[i] + self.rng.range(-2, 2), false, ""))
            .collect();
        for (j, other) in APS.iter().enumerate().filter(|(j, _)| *j != i) {
            let signal = AP_SIGNAL[i][j] + if na { -9 } else { 0 } + self.rng.range(-2, 2);
            let theirs = other.radio(band);
            scan.push(neighbour(&bssid(self.ids[j].mac, band, 0), SSID, band, theirs.channel, theirs.width, signal, true, other.name));
        }
        if !na && i == 2 && ts > self.end_history - 3 * 3600 {
            scan.push(neighbour(LOOKALIKE.0, LOOKALIKE.1, "ng", LOOKALIKE.2, 20, LOOKALIKE.3 + self.rng.range(-2, 2), false, ""));
        }
        r["scan_table"] = json!(scan);
        let channels: Vec<i64> = if na { vec![36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140] } else { (1..=13).collect() };
        // The nightly scan's, at 03:00 UTC: the same figures until the next, as an AP reports them.
        let scanned = ts - (ts - 3 * 3600).rem_euclid(86400);
        let jitter = |ch: i64| (scanned / 86400 * 31 + i as i64 * 7 + ch * 3).rem_euclid(5) + 1;
        r["spectrum_table"] = json!(channels
            .iter()
            .map(|ch| {
                let others = NEIGHBOURS.iter().filter(|n| n.2 == band && (n.3 - ch).abs() <= if na { 12 } else { 2 }).count() as i64;
                let util = (others * if na { 4 } else { 9 }) + jitter(*ch) + if *ch == ap.radio(band).channel { if na { 8 } else { 4 } } else { 0 };
                json!({ "channel": ch, "center_freq": center_freq(band, *ch), "width": 20,
                        "utilization": util.min(90), "interference": -96 + others * 3, "interference_type": [], "other_bss_count": others, "total_samples": 120 })
            })
            .collect::<Vec<_>>());
        r["spectrum_table_time"] = json!(ts - scanned);
    }

    /// The rest of AP `i`'s report: who it is, its load and uptime, its uplink's counters
    /// and the VAP table.
    fn system(&mut self, p: &mut Value, i: usize, ts: i64, busy: f64, totals: &ApCounters, vaps: VapTable) {
        let ap = &APS[i];
        let n_clients = vaps.clients;
        let cpu = 3.0 + n_clients as f64 * 0.6 + busy * 4.0 + self.rng.unit() * 3.0;
        let mem = 24.0 + n_clients as f64 * 0.3 + self.rng.unit();
        let uptime = self.uptime(i, ts);
        let mac = ap.mac;
        p["mac"] = json!(mac);
        let ids = &self.ids[i];
        p["serial"] = json!(ids.serial);
        p["hash_id"] = json!(ids.hash_hex);
        p["anon_id"] = json!(format!("00000000-0000-4000-8000-0000000000{:02x}", 0x10 + i));
        p["hostname"] = json!(ap.name);
        p["ip"] = json!(ip(ap.ip));
        p["inform_ip"] = json!(ip(CONTROLLER_IP));
        p["inform_url"] = json!(inform_url());
        p["cfgversion"] = json!(self.cfgversion[i]);
        p["uptime"] = json!(uptime);
        p["time"] = json!(ts);
        // The APs keep UTC, so their local time is the same.
        p["timestamp"] = json!(local_time(ts));
        // The third AP lost its controller for a while before the capture began.
        p["last_error_conns"] = if i == 2 {
            json!([
                { "error_reason": 4, "last_error_str": format!("Timeout ({})", inform_url()), "timestamp": local_time(self.start - 5400), "last_managed_s_time": 60, "last_managed_e_time": 0 },
                { "error_reason": 3, "last_error_str": format!("Unreachable ({})", inform_url()), "timestamp": local_time(self.start - 5340), "last_managed_s_time": 60, "last_managed_e_time": 0 },
            ])
        } else {
            json!([])
        };
        p["emmc_wear_level"] = json!(1 + i as i64 / 2);
        // Its pings of the gateway, in µs and lost per 100 000.
        let latency = 450 + self.rng.range(0, 120) + (busy * 300.0) as i64;
        p["pathmon"] = json!({ "ema_samples": 60, "interval": 5, "targets": [
            { "family": "ipv4", "type": "gateway", "resolved": "192.168.1.1", "state": "reachable", "latency_us": latency, "latency_us_ema": latency,
              "jitter_us": 60, "jitter_us_ema": 60 + self.rng.range(0, 40), "loss_pcm_ema": if i == 2 { 120 } else { 30 }, "samples": uptime / 5, "last_update_ts": ts },
            { "family": "ipv6", "type": "gateway", "state": "pending", "latency_us_ema": 0, "jitter_us_ema": 0, "loss_pcm_ema": 0 },
        ] });
        p["fingerprint"] = json!(ids.fingerprint);
        p["qrid"] = json!(ids.qrid);
        p["satisfaction"] = json!(vaps.satisfaction);
        let mem_total = p["sys_stats"]["mem_total"].as_f64().unwrap_or_default();
        p["sys_stats"]["mem_used"] = json!((mem / 100.0 * mem_total) as i64);
        p["sys_stats"]["loadavg_1"] = json!(format!("{:.2}", 0.6 + cpu / 25.0));
        p["sys_stats"]["loadavg_5"] = json!(format!("{:.2}", 0.6 + cpu / 30.0));
        p["sys_stats"]["loadavg_15"] = json!(format!("{:.2}", 0.6 + cpu / 35.0));
        p["system-stats"] = json!({ "cpu": format!("{cpu:.1}"), "mem": format!("{mem:.1}"), "uptime": uptime.to_string() });
        if let Some(eth) = p["if_table"].as_array_mut().and_then(|t| t.first_mut()) {
            eth["mac"] = json!(mac);
            eth["rx_bytes"] = json!(totals.rx as i64);
            eth["tx_bytes"] = json!(totals.tx as i64);
            eth["rx_packets"] = json!((totals.rx / 900.0) as i64);
            eth["tx_packets"] = json!((totals.tx / 600.0) as i64);
        }
        // The router it is plugged into, heard over LLDP, as a U6-Mesh reports a router
        // that powers it: the port ID is the router's MAC again, not the port's name.
        p["lldp_table"] = json!([{ "chassis_id": ROUTER_MAC, "chassis_id_subtype": "mac", "is_wired": true, "local_port_idx": 1, "local_port_name": "eth0",
                                   "mgmt_ips": ["192.168.1.1"], "port_id": ROUTER_MAC, "power_allocated": 15400, "power_requested": 0 }]);
        p["vap_table"] = Value::Array(vaps.rows);
    }
}

/// One of every AP's VAPs: its band, its index on that radio, its SSID and its interface.
struct Vap {
    radio: &'static str,
    idx: u8,
    essid: &'static str,
    name: &'static str,
}

impl Vap {
    /// Its radio's interface (`wifi0`), which its own name starts with.
    fn radio_name(&self) -> &'static str {
        let name: &'static str = self.name;
        &name[..name.find("ap").expect("VAP names are <radio>ap<n>")]
    }
}

const VAPS: [Vap; 3] = [
    Vap { radio: "ng", idx: 0, essid: SSID, name: "wifi0ap0" },
    Vap { radio: "na", idx: 0, essid: SSID, name: "wifi1ap0" },
    Vap { radio: "ng", idx: 1, essid: IOT_SSID, name: "wifi0ap1" },
];

/// The VAP (index in [`VAPS`]) a client joins at a signal: an IoT device the IoT SSID,
/// anything else 5 GHz unless the signal is weak.
fn vap_of(c: &Client, signal: i64) -> usize {
    let (radio, essid) = if c.iot {
        ("ng", IOT_SSID)
    } else if signal < -72 {
        ("ng", SSID)
    } else {
        ("na", SSID)
    };
    VAPS.iter().position(|v| v.radio == radio && v.essid == essid).expect("VAPS has every band and SSID a client joins")
}

#[allow(clippy::too_many_arguments)]
fn neighbour(bssid: &str, essid: &str, band: &str, channel: i64, bw: i64, signal: i64, ours: bool, ap_name: &str) -> Value {
    let freq = center_freq(band, channel);
    json!({ "bssid": bssid, "essid": essid, "band": band, "channel": channel, "bw": bw, "freq": freq, "center_freq": freq,
            "signal": signal, "rssi": signal + 95, "noise": -95, "security": if essid.is_empty() { "WPA2-Personal (AES/CCMP)" } else { "WPA2+WPA3-Personal (AES/CCMP)" },
            "is_unifi": ours, "is_ubnt": ours, "is_isolated": false, "ap_name": ap_name, "model": if ours { "U6M" } else { "" }, "age": 30 })
}

/// Writes pcap records: one HTTP keep-alive connection per AP and syslog datagrams.
struct PcapWriter<W: Write> {
    out: W,
    seq: Vec<(u32, u32)>,
    /// The time of the last record written, in microseconds.
    last: i64,
}

impl<W: Write> PcapWriter<W> {
    fn new(mut out: W) -> Result<Self> {
        synth::write_pcap_header(&mut out, 262_144)?;
        Ok(PcapWriter { out, seq: vec![(1, 1); APS.len()], last: i64::MIN })
    }

    /// Records never go back in time: one due before the last one written (a message
    /// due in the same second as the reply before it) is written at that one's time.
    fn record(&mut self, ts_ms: i64, frame: &[u8]) -> Result<()> {
        self.last = self.last.max(ts_ms * 1000);
        Ok(synth::write_pcap_record(&mut self.out, self.last, frame)?)
    }

    fn tcp(&mut self, ts_ms: i64, ap: usize, ids: &ApIds, to_server: bool, data: &[u8]) -> Result<()> {
        let a = &APS[ap];
        let (ap_end, controller) = (Endpoint { mac: ids.mac.0, ip: a.ip, port: 41_000 + ap as u16 }, Endpoint { mac: CONTROLLER_MAC, ip: CONTROLLER_IP, port: 8080 });
        for chunk in data.chunks(32_000) {
            let seq = if to_server { &mut self.seq[ap].0 } else { &mut self.seq[ap].1 };
            let frame = if to_server { synth::tcp_frame(ap_end, controller, *seq, chunk)? } else { synth::tcp_frame(controller, ap_end, *seq, chunk)? };
            *seq = seq.wrapping_add(chunk.len() as u32);
            self.record(ts_ms, &frame)?;
        }
        Ok(())
    }

    fn syslog(&mut self, ts_ms: i64, ap: usize, ids: &ApIds, text: &str) -> Result<()> {
        let a = &APS[ap];
        let (from, to) = (Endpoint { mac: ids.mac.0, ip: a.ip, port: 38_000 }, Endpoint { mac: CONTROLLER_MAC, ip: CONTROLLER_IP, port: 5514 });
        let frame = synth::udp_frame(from, to, &seal_syslog(ids, text))?;
        self.record(ts_ms, &frame)
    }
}

/// Streams the demo capture: `hours` of history ending now, then (with
/// `live`) a new report from every AP every 10 seconds, in real time.
pub fn run(hours: f64, live: bool, out: impl Write) -> Result<()> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
    stream(now, hours, live, out)
}

/// [`run`] with `now` given: the history ends there, and the live part follows it in
/// real time.
fn stream(now: i64, hours: f64, live: bool, out: impl Write) -> Result<()> {
    let started = Instant::now();
    let start = now - (hours * 3600.0) as i64;
    let mut sim = Sim {
        rng: Rng(42),
        template: serde_json::from_str(TEMPLATE_INFORM)?,
        ids: APS.iter().map(ApIds::new).collect(),
        start,
        end_history: now,
        sessions: vec![None; CLIENTS.len()],
        counters: vec![ApCounters::default(); APS.len()],
        vap_counters: vec![Default::default(); APS.len()],
        syslog: Vec::new(),
        cfgversion: APS.iter().map(|a| hex_key(&format!("cfg {}", a.mac), 8)).collect(),
    };
    let mut pcap = PcapWriter::new(out)?;
    let mut t = start;
    let mut last = vec![start; APS.len()];
    // No message is due before the previous batch's last: client events happen up to
    // 40 seconds before their batch, and near real time batches are 10 seconds apart.
    let mut floor = start;
    loop {
        let wall = now + started.elapsed().as_secs() as i64;
        if t > wall {
            if !live {
                break;
            }
            pcap.out.flush()?;
            std::thread::sleep(Duration::from_secs((t - wall) as u64));
        }
        // Once a minute while catching up, every 10 seconds near real time.
        let step = if wall - t > 300 { 60 } else { 10 };
        let mut batch: Vec<Out> = Vec::new();
        sim.step_clients(t, &mut batch);
        for (i, last) in last.iter_mut().enumerate() {
            if !sim.ap_up(i, t) {
                continue;
            }
            let at = t + i as i64 * 3;
            if APS[i].reboot.is_some() && !sim.ap_up(i, t - step) {
                sim.log(at - 30, i, "syswrapper", "Restarting system after power loss".into());
                // A restarted AP counts its traffic from zero again.
                sim.counters[i] = ApCounters::default();
                sim.vap_counters[i] = Default::default();
                *last = at - step;
            }
            let dt = (at - *last).max(1) as f64;
            *last = at;
            let p = sim.inform(i, at, dt);
            batch.push((at, i, p));
        }
        for b in &mut batch {
            b.0 = b.0.max(floor);
        }
        batch.sort_by_key(|b| b.0);
        let mut logs = std::mem::take(&mut sim.syslog);
        for l in &mut logs {
            l.0 = l.0.max(floor);
        }
        logs.sort_by_key(|l| l.0);
        floor = floor.max(batch.last().map_or(floor, |b| b.0 + 1)).max(logs.last().map_or(floor, |l| l.0 + 1));
        let mut logs = logs.into_iter().peekable();
        for (at, i, payload) in batch {
            while let Some((lt, li, line)) = logs.next_if(|l| l.0 <= at) {
                write_syslog(&mut pcap, &sim.ids[li], lt, li, &line)?;
            }
            let (mac, key) = (sim.ids[i].mac, &sim.ids[i].authkey);
            let body = inform::seal(mac, Flags::ENCRYPTED | Flags::GCM | Flags::ZLIB, crate::random_iv(), key, payload.to_string().as_bytes());
            pcap.tcp(at * 1000, i, &sim.ids[i], true, &http("POST /inform HTTP/1.1\r\nHost: controller.home.arpa:8080\r\nContent-Type: application/x-binary\r\n", &body))?;
            let reply = json!({ "_type": "noop", "interval": step, "server_time_in_utc": (at * 1000).to_string() });
            // Replies are never compressed, as the official controller's and apctl's.
            let sealed = inform::seal_with(mac, Flags::ENCRYPTED | Flags::GCM, crate::random_iv(), key, |out| serde_json::to_writer(out, &reply).expect("a JSON value serialises"));
            pcap.tcp(at * 1000 + 40, i, &sim.ids[i], false, &http("HTTP/1.1 200 OK\r\nContent-Type: application/x-binary\r\n", &sealed))?;
        }
        for (lt, li, line) in logs {
            write_syslog(&mut pcap, &sim.ids[li], lt, li, &line)?;
        }
        t += step;
    }
    pcap.out.flush()?;
    Ok(())
}

fn write_syslog<W: Write>(pcap: &mut PcapWriter<W>, ids: &ApIds, ts: i64, ap: usize, line: &str) -> Result<()> {
    let a = &APS[ap];
    let stamp = chrono_like(ts);
    let tag = format!("{},U6M-{VERSION}", a.mac.replace(':', ""));
    pcap.syslog(ts * 1000, ap, ids, &format!("<14>{stamp} {} {tag}: {line}", a.name.replace(' ', "-")))
}

/// `Mon dd hh:mm:ss` in UTC, as BSD syslog writes it.
fn chrono_like(ts: i64) -> String {
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let (_, m, d, h, mi, s) = wire::civil_from_secs(ts);
    format!("{} {d:>2} {h:02}:{mi:02}:{s:02}", MONTHS[(m - 1) as usize])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The demo settings have the shape of an import: its collections, only the settings
    /// apctl reads, SSIDs whose user group exists, and that let in the demo's own clients
    /// (no MAC allow-list) on every AP.
    #[test]
    fn the_demo_settings_are_ones_an_import_would_give() {
        let s = state().unwrap();
        let mut keys: Vec<&str> = s.as_object().unwrap().keys().map(String::as_str).collect();
        let mut import: Vec<&str> = apcfg::COLLECTIONS.iter().copied().chain(["source"]).collect();
        keys.sort_unstable();
        import.sort_unstable();
        assert_eq!(keys, import);
        for w in s["wlanconf"].as_array().unwrap() {
            let group = w["usergroup_id"].as_str().unwrap();
            assert!(s["usergroup"].as_array().unwrap().iter().any(|g| apcfg::oid(g) == Some(group)), "{}: user group {group}", w["name"]);
        }
        for setting in s["setting"].as_array().unwrap() {
            let key = setting["key"].as_str().unwrap();
            assert!(apcfg::SETTING_KEYS.contains(&key), "setting {key} is not one apctl reads");
        }
        let (devices, clients) = (apcfg::snapshot::device_fields(), apcfg::snapshot::client_fields());
        for (collection, fields) in [("devices", devices), ("clients", clients)] {
            for doc in s[collection].as_array().unwrap() {
                let kept = |k: &&String| k.as_str() == "_id" || fields.contains(&k.as_str());
                assert!(doc.as_object().unwrap().keys().all(|k| kept(&k)), "{collection}: {:?}", doc.as_object().unwrap().keys().filter(|k| !kept(k)).collect::<Vec<_>>());
            }
        }
        assert!(s["clients"].as_array().unwrap().iter().all(apcfg::snapshot::keeps_client), "a client an import would leave out");
        let controller = apcfg::Controller::default();
        // The APs' capabilities.
        let inform: Value = serde_json::from_str(TEMPLATE_INFORM).unwrap();
        for ap in APS {
            let input = apcfg::Input { state: &s, device_mac: ap.mac, inform: Some(&inform), cfgversion: "1", controller: &controller };
            let cfg = apcfg::render(&input).unwrap().system_cfg;
            assert!(!cfg.contains("acl.policy=allow"), "{}: a MAC allow-list", ap.name);
            assert_eq!(cfg.lines().filter(|l| l.starts_with("wireless.") && l.contains(".ssid=")).count(), 3, "{}: Homestead on both radios, IoT on 2.4 GHz", ap.name);
        }
    }

    /// Clients join the VAP of their SSID and band, each VAP on its band's radio.
    #[test]
    fn clients_join_the_vap_of_their_ssid_and_band() {
        for v in &VAPS {
            assert_eq!(v.radio_name(), if v.radio == "na" { "wifi1" } else { "wifi0" }, "{}", v.name);
        }
        for c in CLIENTS {
            let joined = |signal| (VAPS[vap_of(c, signal)].radio, VAPS[vap_of(c, signal)].essid);
            if c.iot {
                assert_eq!([joined(-50), joined(-80)], [("ng", IOT_SSID); 2], "{}", c.hostname);
            } else {
                assert_eq!([joined(-50), joined(-80)], [("na", SSID), ("ng", SSID)], "{}", c.hostname);
            }
        }
    }

    #[test]
    fn the_template_reports_our_firmware_version() {
        assert_eq!(serde_json::from_str::<Value>(TEMPLATE_INFORM).unwrap()["version"], VERSION);
    }

    #[test]
    fn syslog_dates() {
        assert_eq!(chrono_like(1_791_830_666), "Oct 12 18:44:26");
        assert_eq!(chrono_like(0), "Jan  1 00:00:00");
    }

    #[test]
    fn the_capture_never_goes_back_in_time() {
        // Sam's phone moves at 18:24 UTC: in the last five minutes of this history, where
        // the APs report every 10 seconds.
        for now in [1_791_830_666 - 18 * 60, 1_791_830_666] {
            let mut buf = Vec::new();
            stream(now, 0.5, false, &mut buf).unwrap();
            let (mut at, mut last, mut records) = (24, 0, 0);
            while at + 16 <= buf.len() {
                let word = |i: usize| u64::from(u32::from_le_bytes(buf[at + i..at + i + 4].try_into().unwrap()));
                let ts = word(0) * 1_000_000 + word(4);
                assert!(ts >= last, "record {records} at {ts} µs, after one at {last} µs");
                (last, at, records) = (ts, at + 16 + word(8) as usize, records + 1);
            }
            assert_eq!(at, buf.len());
        }
    }

    /// While an AP is without power it sends nothing (no informs, notifications or
    /// syslog), nor does it see its clients off as it goes, and once it is back its
    /// traffic counters start again from zero.
    #[test]
    fn a_powered_off_ap_is_silent_and_counts_afresh() {
        let now = 1_791_830_666;
        let (studio, (before_end, away)) = APS.iter().enumerate().find_map(|(i, a)| Some((i, a.reboot?))).unwrap();
        let (down, boot) = (now - before_end, now - before_end + away - 60);
        let mut buf = Vec::new();
        // From shortly before the outage.
        stream(now, (before_end + 600) as f64 / 3600.0, false, &mut buf).unwrap();
        let keys = wire::keys::KeyStore::from_value(&state().unwrap());
        let studio_ip: std::net::IpAddr = ip(APS[studio].ip).parse().unwrap();
        let mut pairer = wire::exchange::Pairer::default();
        let (mut heard, mut tx_bytes, mut leaving) = (Vec::new(), Vec::new(), Vec::new());
        let end = wire::capture::run_with_udp(&buf[..], &[8080], &[5514], |ev| {
            if let wire::capture::HttpEvent::Datagram { ts, src, .. } = &ev {
                if src.ip() == studio_ip {
                    heard.push(*ts / 1_000_000);
                }
            } else if let Some(wire::exchange::InformEvent::Inform { ts, peer, decoded, .. }) = pairer.handle(&keys, ev)
                && peer == studio_ip
            {
                let payload = decoded.unwrap().payload;
                heard.push(ts / 1_000_000);
                if let Some(event @ ("sta_leave" | "sta_roam")) = payload["notif_payload"]["event_type"].as_str() {
                    leaving.push((ts / 1_000_000, event.to_string()));
                }
                if let Some(tx) = payload["if_table"][0]["tx_bytes"].as_i64() {
                    tx_bytes.push((ts / 1_000_000, tx));
                }
            }
            std::ops::ControlFlow::Continue(())
        })
        .unwrap();
        assert_eq!(end, wire::capture::End::Complete);
        assert!(heard.iter().any(|t| *t < down) && heard.iter().any(|t| *t > boot));
        assert!(!leaving.iter().any(|(t, _)| (down - 60..boot).contains(t)), "Studio saw clients off as it lost power: {leaving:?}");
        assert!(heard.iter().all(|t| !(down..boot).contains(t)), "Studio heard while without power: {:?}", heard.iter().filter(|t| (down..boot).contains(*t)).collect::<Vec<_>>());
        let before = tx_bytes.iter().rfind(|(t, _)| *t < down).unwrap().1;
        let after = tx_bytes.iter().find(|(t, _)| *t > boot).unwrap().1;
        assert!(after < before, "counters after the restart: {after}, before: {before}");
    }

    /// A roam is a new association: on its new AP the client's uptime and counters start
    /// again, as a fresh join's do.
    #[test]
    fn a_roam_starts_the_clients_uptime_and_counters_again() {
        let now = 1_791_830_666;
        let mut buf = Vec::new();
        // The last half hour, in which Sam's phone moves (see `the_capture_never_goes_back_in_time`).
        stream(now, 0.5, false, &mut buf).unwrap();
        let keys = wire::keys::KeyStore::from_value(&state().unwrap());
        let mut pairer = wire::exchange::Pairer::default();
        // The roams (time, client) and every listing of a client (time, AP, client, uptime, tx_bytes).
        let (mut roams, mut listed) = (Vec::new(), Vec::new());
        let end = wire::capture::run_with_udp(&buf[..], &[8080], &[5514], |ev| {
            if let Some(wire::exchange::InformEvent::Inform { ts, decoded, .. }) = pairer.handle(&keys, ev) {
                let p = decoded.unwrap().payload;
                let (ts, ap) = (ts / 1_000_000, p["mac"].as_str().unwrap().to_string());
                if p["notif_payload"]["event_type"] == "sta_roam" {
                    roams.push((ts, p["notif_payload"]["mac"].as_str().unwrap().to_string()));
                }
                for sta in p["vap_table"].as_array().into_iter().flatten().flat_map(|v| v["sta_table"].as_array().into_iter().flatten()) {
                    listed.push((ts, ap.clone(), sta["mac"].as_str().unwrap().to_string(), sta["uptime"].as_i64().unwrap(), sta["tx_bytes"].as_i64().unwrap()));
                }
            }
            std::ops::ControlFlow::Continue(())
        })
        .unwrap();
        assert_eq!(end, wire::capture::End::Complete);
        assert!(!roams.is_empty());
        for (t, mac) in roams {
            let before = listed.iter().rfind(|l| l.0 <= t && l.2 == mac).unwrap();
            let after = listed.iter().find(|l| l.0 > t && l.2 == mac && l.1 != before.1).unwrap();
            assert!(after.3 < before.3 && after.4 < before.4, "{mac} roamed at {t}: listed {before:?}, then {after:?}");
        }
    }

    #[test]
    fn capture_decodes_with_the_state_keys() {
        use aes_gcm::aead::KeyInit;
        let keys = wire::keys::KeyStore::from_value(&state().unwrap());
        let syslog_keys: std::collections::HashMap<Mac, [u8; 32]> = keys.syslog_keys().map(|(m, k)| (*m, *k)).collect();
        let mut buf = Vec::new();
        // Near real time (the last five minutes) client events are clamped to after the
        // batch before theirs: a syslog line still says when it was sent.
        stream(1_791_830_666 - 18 * 60, 0.5, false, &mut buf).unwrap();
        let mut pairer = wire::exchange::Pairer::default();
        let (mut informs, mut replies, mut syslog) = (0, 0, 0);
        let end = wire::capture::run_with_udp(&buf[..], &[8080], &[5514], |ev| {
            if let wire::capture::HttpEvent::Datagram { ts, src, payload, .. } = &ev {
                // Opened with the key the settings hold for the AP that sent it.
                let ap = APS.iter().find(|a| src.ip().to_string() == ip(a.ip)).expect("from an AP");
                let key = syslog_keys[&Mac(mac_bytes(ap.mac))];
                let plain = wire::syslog_frame::open(&aes_gcm::Aes256Gcm::new(&key.into()), payload).expect("decrypts");
                let text = String::from_utf8(plain).unwrap();
                assert!(text.starts_with(&format!("<14>{} {} ", chrono_like(ts / 1_000_000), ap.name.replace(' ', "-"))), "{text}");
                syslog += 1;
            } else {
                match pairer.handle(&keys, ev) {
                    Some(wire::exchange::InformEvent::Inform { decoded, .. }) => {
                        let p = decoded.unwrap().payload;
                        // The AP's satisfaction is its lowest VAP's with stations.
                        if let Some(vaps) = p["vap_table"].as_array() {
                            let lowest = vaps.iter().filter(|v| v["num_sta"].as_i64() > Some(0)).filter_map(|v| v["satisfaction"].as_i64()).min();
                            assert_eq!(p["satisfaction"].as_i64(), Some(lowest.unwrap_or(100)), "{}", p["hostname"]);
                        }
                        informs += 1;
                    }
                    Some(wire::exchange::InformEvent::Reply { decoded: Some(decoded), .. }) => {
                        assert_eq!(decoded.unwrap().header.flags, Flags::ENCRYPTED | Flags::GCM, "replies are not compressed");
                        replies += 1;
                    }
                    _ => {}
                }
            }
            std::ops::ControlFlow::Continue(())
        })
        .unwrap();
        assert_eq!(end, wire::capture::End::Complete);
        assert!(informs > 3 * 30 && replies == informs, "{informs} informs, {replies} replies");
        assert!(syslog > 0);
    }
}
