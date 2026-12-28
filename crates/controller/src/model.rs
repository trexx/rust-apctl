//! Normalised view of an AP's inform: typed samples for storage and the API.
//!
//! Firmware sends some numbers as strings (`"cpu": "3.9"`), so every field goes
//! through lenient helpers. A missing field becomes `None` rather than an error:
//! models and firmware versions differ in what they report.

use std::borrow::Cow;
use std::sync::Arc;

use inform::Mac;
use serde::Serialize;
use serde_json::Value;

/// Seconds since the Unix epoch.
pub type Ts = i64;

/// A MAC as a number with the locally administered bit cleared, so the
/// addresses a device derives from its own (an AP's BSSIDs, a phone's
/// hotspot) sit next to it.
pub fn hardware_num(mac: &Mac) -> u64 {
    let mut b = mac.0;
    b[0] &= !0x02;
    b.iter().fold(0u64, |a, x| (a << 8) | u64::from(*x))
}

/// Whether two [`hardware_num`]s are likely one device's: within 16 of each
/// other (an AP's BSSIDs are its MAC plus a little).
pub fn same_hardware(a: u64, b: u64) -> bool {
    a.abs_diff(b) <= 16
}

/// Declares a fieldless enum whose variants are stored and sent by name, with
/// `as_str`, `parse`, `Display` and serialisation as that name (and, in tests,
/// `ALL` variants in order).
macro_rules! named_enum {
    ($(#[$attr:meta])* $vis:vis enum $name:ident { $($variant:ident = $str:literal),* $(,)? }) => {
        $(#[$attr])*
        $vis enum $name {
            $($variant,)*
        }

        impl $name {
            #[cfg(test)]
            #[allow(dead_code)]
            pub const ALL: &[$name] = &[$($name::$variant,)*];

            /// As stored and as the API names it.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $($name::$variant => $str,)*
                }
            }

            #[allow(dead_code)]
            pub fn parse(s: &str) -> Option<$name> {
                match s {
                    $($str => Some($name::$variant),)*
                    _ => None,
                }
            }
        }

        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(self.as_str())
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}
pub(crate) use named_enum;

/// An AP's own figures from one inform. Its page is sent them without the fields
/// only apctl reads (`skip_serializing`), as are its uplink's, radios' and VAPs'.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ApSample {
    #[serde(skip_serializing)]
    pub mac: Mac,
    #[serde(skip_serializing)]
    pub ts: Ts,
    pub hostname: Option<String>,
    pub model: Option<String>,
    pub model_display: Option<String>,
    pub version: Option<String>,
    pub ip: Option<String>,
    #[serde(skip_serializing)]
    pub serial: Option<String>,
    #[serde(skip_serializing)]
    pub hash_id: Option<String>,
    #[serde(skip_serializing)]
    pub cfgversion: Option<String>,
    pub uptime: Option<i64>,
    pub cpu: Option<f64>,
    pub mem: Option<f64>,
    pub load1: Option<f64>,
    pub load5: Option<f64>,
    pub load15: Option<f64>,
    pub mem_total: Option<i64>,
    pub mem_used: Option<i64>,
    pub satisfaction: Option<i64>,
    /// How worn the AP's flash storage is, as its eMMC estimates it: 1 is 0–10% of its
    /// life used, … 10 is 90–100%, 11 past it (`emmc_wear_level`, the larger of the
    /// chip's two estimates). None on APs without eMMC.
    pub flash_wear: Option<i64>,
    /// The AP's path to its gateway as it measures it (`pathmon`), when it does.
    pub gateway: Option<GatewayPath>,
    /// The AP's own record of its last failures to reach a controller, newest first.
    pub inform_errors: Vec<InformError>,
}

impl ApSample {
    /// Takes, from the AP's figures before, those this inform does not carry: one
    /// without a VAP table (a notification) has no CPU, memory, load, satisfaction or
    /// flash wear, which should not blank until the next full inform. Not its gateway:
    /// a short inform carries the AP's `pathmon`, and no figures there mean none yet.
    pub fn keep_missing(&mut self, before: ApSample) {
        let ApSample {
            mac: _, ts: _, hostname, model, model_display, version, ip, serial, hash_id, cfgversion, uptime, cpu, mem, load1, load5, load15, mem_total, mem_used,
            satisfaction, flash_wear,
            // The inform's own, empty or not: every inform carries them.
            gateway: _,
            inform_errors: _,
        } = before;
        macro_rules! keep {
            ($($f:ident),*) => { $( if self.$f.is_none() { self.$f = $f; } )* };
        }
        keep!(hostname, model, model_display, version, ip, serial, hash_id, cfgversion, uptime, cpu, mem, load1, load5, load15, mem_total, mem_used, satisfaction, flash_wear);
    }
}

/// The AP's own pings of its gateway (`pathmon`'s IPv4 gateway target, else its IPv6
/// one): moving averages, as the official controller reads them.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct GatewayPath {
    /// The gateway's address.
    pub address: Option<String>,
    /// Round trip and its jitter, in milliseconds.
    pub latency_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    /// Pings lost, in per cent (the AP counts them per 100 000: `loss_pcm`).
    pub loss_pct: Option<f64>,
}

fn gateway_path(p: &Value) -> Option<GatewayPath> {
    let targets = p["pathmon"]["targets"].as_array()?;
    // One measured ("pending" has no figures yet), IPv4 first.
    let measured = |family: &str| {
        targets.iter().find(|t| t["type"].as_str() == Some("gateway") && t["family"].as_str() == Some(family) && t["state"].as_str().is_some_and(|s| s != "pending"))
    };
    let t = measured("ipv4").or_else(|| measured("ipv6"))?;
    let ms = |k: &str| float(&t[k]).filter(|v| *v >= 0.0).map(|us| us / 1000.0);
    Some(GatewayPath {
        address: string(&t["resolved"]),
        latency_ms: ms("latency_us_ema"),
        jitter_ms: ms("jitter_us_ema"),
        loss_pct: float(&t["loss_pcm_ema"]).filter(|v| *v >= 0.0).map(|pcm| pcm / 1000.0),
    })
}

/// One of the AP's failed attempts to reach its controller (`last_error_conns`).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct InformError {
    /// When, from the AP's local time (see [`inform_errors`]); None when its clock was not set.
    pub at: Option<Ts>,
    /// Why, named from the AP's reason code (None for a code apctl doesn't know).
    pub reason: Option<&'static str>,
    /// The AP's own words, with the address it tried: "Timeout (http://unifi:8080/inform)".
    pub detail: Option<String>,
}

/// The reasons an AP gives for failing to reach its controller, by code (as its own
/// status output names them).
const INFORM_ERRORS: [&str; 10] =
    ["unable to resolve", "waiting for IP", "unreachable", "timeout", "server reject", "not adopted", "server busy", "decrypt error", "error response", "action failed"];

/// An AP's `last_error_conns`, newest first. Their times are the AP's local time
/// without a zone: they are taken back to UTC by the AP's offset now (its
/// `timestamp`, local, less its `time`), so one from before a daylight-saving change
/// may be an hour off.
fn inform_errors(p: &Value) -> Vec<InformError> {
    let offset = local_secs(&p["timestamp"]).zip(int(&p["time"])).map(|(local, utc)| local - utc);
    let mut out: Vec<InformError> = p["last_error_conns"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|e| InformError {
            at: local_secs(&e["timestamp"]).zip(offset).map(|(t, o)| t - o),
            reason: int(&e["error_reason"]).and_then(|c| usize::try_from(c - 1).ok()).and_then(|i| INFORM_ERRORS.get(i).copied()),
            detail: string(&e["last_error_str"]),
        })
        .collect();
    out.sort_by_key(|e| std::cmp::Reverse(e.at));
    out
}

/// A local time as the AP writes it ("2026-10-09T18:11:40"), as seconds since the
/// epoch were it UTC. None for anything else, and for a clock not yet set (before 2000).
fn local_secs(v: &Value) -> Option<Ts> {
    let s = v.as_str()?.trim();
    let num = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    if s.len() != 19 || s.as_bytes()[4] != b'-' || s.as_bytes()[7] != b'-' || s.as_bytes()[10] != b'T' || s.as_bytes()[13] != b':' || s.as_bytes()[16] != b':' {
        return None;
    }
    let (y, m, d, hh, mm, ss) = (num(0..4)?, num(5..7)?, num(8..10)?, num(11..13)?, num(14..16)?, num(17..19)?);
    if y < 2000 || !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    // Days from the civil date (Howard Hinnant's algorithm).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hh * 3600 + mm * 60 + ss)
}

#[derive(Debug, Clone, Serialize)]
pub struct UplinkSample {
    pub ifname: String,
    pub up: Option<bool>,
    pub speed: Option<i64>,
    pub full_duplex: Option<bool>,
    pub rx_bytes: Option<i64>,
    pub tx_bytes: Option<i64>,
    pub rx_packets: Option<i64>,
    pub tx_packets: Option<i64>,
    #[serde(skip_serializing)]
    pub rx_errors: Option<i64>,
    #[serde(skip_serializing)]
    pub tx_errors: Option<i64>,
    #[serde(skip_serializing)]
    pub rx_dropped: Option<i64>,
    #[serde(skip_serializing)]
    pub tx_dropped: Option<i64>,
    /// The switch or router the uplink is plugged into, when the AP hears it over LLDP.
    pub neighbor: Option<LldpNeighbor>,
}

/// What an AP hears over LLDP on its uplink: its `lldp_table` row for that interface.
/// The firmware passes on the neighbour's chassis ID (a MAC), its management
/// addresses and the PoE power it allocated, but not its name or description; from
/// a MikroTik router (U6-Mesh 8.8.16) the port ID it sends is the chassis MAC again,
/// not the port's name, which `lldpcli` on the AP does show.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct LldpNeighbor {
    pub chassis_id: String,
    /// Its port, when the AP reports one other than the chassis ID.
    pub port_id: Option<String>,
    pub mgmt_ips: Vec<String>,
    /// The PoE power it allocated to the AP and the power the AP asked for over LLDP,
    /// in milliwatts, when not 0.
    pub power_allocated_mw: Option<i64>,
    pub power_requested_mw: Option<i64>,
}

/// The first wired LLDP neighbour on `ifname` with a chassis ID, as the official
/// controller keeps the rows of the AP's uplink.
fn lldp_neighbor(p: &Value, ifname: &str) -> Option<LldpNeighbor> {
    p["lldp_table"].as_array()?.iter().filter(|r| r["local_port_name"].as_str() == Some(ifname) && r["is_wired"].as_bool() != Some(false)).find_map(|r| {
        let chassis_id = string(&r["chassis_id"])?;
        let power = |k: &str| int(&r[k]).filter(|w| *w > 0);
        Some(LldpNeighbor {
            port_id: string(&r["port_id"]).filter(|p| *p != chassis_id),
            mgmt_ips: r["mgmt_ips"].as_array().into_iter().flatten().filter_map(string).collect(),
            power_allocated_mw: power("power_allocated"),
            power_requested_mw: power("power_requested"),
            chassis_id,
        })
    })
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct RadioSample {
    /// Band code as the AP reports it: `ng` (2.4 GHz), `na` (5 GHz), `6e` (6 GHz).
    pub radio: String,
    #[serde(skip_serializing)]
    pub name: Option<String>,
    /// Channel, width and power come from the radio's VAPs (the radio table lacks them).
    pub channel: Option<i64>,
    pub bw: Option<i64>,
    pub tx_power: Option<i64>,
    pub cu_total: Option<i64>,
    pub cu_self_rx: Option<i64>,
    pub cu_self_tx: Option<i64>,
    pub cu_interf: Option<i64>,
    pub noise_floor: Option<i64>,
    #[serde(skip_serializing)]
    pub tx_packets: Option<i64>,
    #[serde(skip_serializing)]
    pub tx_retries: Option<i64>,
    #[serde(skip_serializing)]
    pub num_sta: i64,
    /// Built-in antenna gain in dBi (EIRP = transmit power + gain).
    pub antenna_gain: Option<i64>,
    pub min_txpower: Option<i64>,
    pub max_txpower: Option<i64>,
    /// The radio's last spectrum scan went wrong, as the AP says (`spectrum_scanning_abnormal`).
    pub scan_failed: bool,
    /// Driver counters since the AP started: transmit timeouts (`ast_txto`), carrier-sense
    /// timeouts (`ast_cst`: the channel never fell quiet enough to send) and radio resets
    /// (`ast_ath_reset`). The official controller takes many timeouts a second as a sign of
    /// interference.
    pub tx_timeouts: Option<i64>,
    pub cs_timeouts: Option<i64>,
    pub resets: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VapSample {
    pub bssid: String,
    pub essid: Option<String>,
    pub radio: Option<String>,
    #[serde(skip_serializing)]
    pub name: Option<String>,
    pub channel: Option<i64>,
    /// Channel width (MHz) and transmit power (dBm) of its radio, as this VAP reports them.
    #[serde(skip_serializing)]
    pub bw: Option<i64>,
    #[serde(skip_serializing)]
    pub tx_power: Option<i64>,
    pub num_sta: Option<i64>,
    pub rx_bytes: Option<i64>,
    pub tx_bytes: Option<i64>,
    pub rx_packets: Option<i64>,
    pub tx_packets: Option<i64>,
    pub tx_retries: Option<i64>,
    pub tx_dropped: Option<i64>,
    pub satisfaction: Option<i64>,
    pub avg_client_signal: Option<i64>,
    pub tx_mcast: Option<i64>,
    pub rx_mcast: Option<i64>,
    pub tx_bcast: Option<i64>,
    pub rx_bcast: Option<i64>,
    /// Transmit attempts and frames given up on (retries = attempts - successes).
    pub wifi_tx_attempts: Option<i64>,
    pub wifi_tx_dropped: Option<i64>,
    /// Probe requests and joins refused by the SSID's list of MACs (see `refused`).
    #[serde(skip_serializing)]
    pub mac_filter_rejections: Option<i64>,
}

/// A network heard by one of the AP's radios in a background scan.
#[derive(Debug, Clone, PartialEq)]
pub struct NeighborSample {
    pub radio: Option<String>,
    pub bssid: String,
    pub essid: Option<String>,
    pub channel: Option<i64>,
    pub bw: Option<i64>,
    pub center_freq: Option<i64>,
    pub security: Option<String>,
    pub signal: Option<i64>,
    pub noise: Option<i64>,
    /// A Ubiquiti AP (possibly one of ours: see `ap_name`).
    pub is_unifi: bool,
    /// A Ubiquiti AP's beacon saying it has lost its uplink (isolated).
    pub is_isolated: bool,
    pub ap_name: Option<String>,
    pub model: Option<String>,
    /// A Ubiquiti AP's own MAC, which its beacon carries as the serial number
    /// (others send none, or zeros).
    pub serial: Option<Mac>,
    /// How long ago, in seconds, the scan heard it: the AP reports what its
    /// scans found, an entry as it was when last heard (for half an hour or more).
    pub age: Option<i64>,
}

impl NeighborSample {
    /// When the scan heard it, at `ts`: the AP reports an entry as last heard,
    /// [`age`](Self::age) seconds before (never before the epoch or after `ts`).
    pub fn heard(&self, ts: Ts) -> Ts {
        ts - self.age.unwrap_or(0).clamp(0, ts.max(0))
    }
}

/// One channel from a spectrum (channel survey) scan of one radio.
#[derive(Debug, Clone, PartialEq)]
pub struct SpectrumSample {
    pub channel: i64,
    pub width: Option<i64>,
    pub utilization: Option<i64>,
    pub interference: Option<i64>,
    pub other_bss_count: Option<i64>,
}

/// A client's figures from its AP's last full inform. Its page is sent them
/// without the fields only apctl reads (`skip_serializing`); the lists send
/// fewer still (`api::ListedSample`).
#[derive(Debug, Clone, Default, Serialize)]
pub struct ClientSample {
    pub mac: Mac,
    pub ap_mac: Mac,
    #[serde(skip_serializing)]
    pub bssid: String,
    pub essid: Option<String>,
    pub radio: Option<String>,
    pub channel: Option<i64>,
    pub hostname: Option<String>,
    pub ip: Option<String>,
    pub signal: Option<i64>,
    pub noise: Option<i64>,
    /// PHY rates in kbps.
    pub tx_rate: Option<i64>,
    pub rx_rate: Option<i64>,
    pub tx_bytes: Option<i64>,
    pub rx_bytes: Option<i64>,
    #[serde(skip_serializing)]
    pub tx_packets: Option<i64>,
    #[serde(skip_serializing)]
    pub rx_packets: Option<i64>,
    /// TX retries, attempts and drops: what a TX retry rate is worked out from
    /// (`insights::Retries`).
    #[serde(skip_serializing)]
    pub tx_retries: Option<i64>,
    #[serde(skip_serializing)]
    pub wifi_tx_attempts: Option<i64>,
    #[serde(skip_serializing)]
    pub wifi_tx_dropped: Option<i64>,
    /// Seconds connected to this AP.
    pub uptime: Option<i64>,
    /// The AP's uptime in the inform that listed the client: less `uptime`, when the
    /// association started on the AP's own clock.
    #[serde(skip_serializing)]
    pub ap_uptime: Option<i64>,
    pub satisfaction: Option<i64>,
    pub nss: Option<i64>,
    pub wifi_gen: Option<&'static str>,
    #[serde(skip_serializing)]
    pub latency_avg: Option<i64>,
    /// In power-save mode at the AP's last look (`state_pwrmgt`): asleep between beacons.
    pub power_save: Option<bool>,
    /// TCP round trips the AP measured on the client's connections, in ms: those it sent
    /// to the client (`tx_tcp_stats`) and those it received (`rx_tcp_stats`); None without samples.
    pub tcp_tx_latency: Option<i64>,
    pub tcp_rx_latency: Option<i64>,
    /// Multicast and broadcast traffic by type, when the AP reports it.
    pub multicast: Option<Multicast>,
}

/// Packet counters. `tx` is what the AP delivered to the client, `rx` what the
/// client sent.
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq)]
pub struct McastCounts {
    pub tx_pkts: i64,
    pub rx_pkts: i64,
}

impl McastCounts {
    fn parse(v: &Value) -> McastCounts {
        let n = |k: &str| int(&v[k]).unwrap_or(0);
        McastCounts { tx_pkts: n("tx_pkts"), rx_pkts: n("rx_pkts") }
    }

    pub fn add(&mut self, o: &McastCounts) {
        self.tx_pkts += o.tx_pkts;
        self.rx_pkts += o.rx_pkts;
    }
}

/// Serialised with its [`delivery`](Multicast::delivery), as the client's page shows it.
#[derive(Debug, Clone, Default)]
pub struct Multicast {
    /// Counters per traffic type (arp, dhcp, dhcpv6, igmp, ipv6_nd, mdns, mld, ssdp, stream, other).
    pub types: std::collections::BTreeMap<Cow<'static, str>, McastCounts>,
    /// Whether the AP listed destination groups for the client's traffic: it
    /// tracks the groups (see [`delivery`](Multicast::delivery)).
    pub has_groups: bool,
    /// Groups the client has joined.
    pub memberships: Vec<String>,
    /// mDNS service types the client's traffic concerned (e.g. `_googlecast._tcp.local`).
    pub services: Vec<McastService>,
    /// The AP's storm suppression of the client's multicast, per class of traffic, when it runs.
    pub suppressor: Vec<Suppressed>,
}

/// One class of a client's multicast under the AP's storm suppression: the rate it has
/// learnt as the client's usual, the most it lets through, and what it dropped above that.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Suppressed {
    pub class: String,
    pub baseline_pps: Option<f64>,
    pub ceiling_pps: Option<f64>,
    pub drops: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct McastService {
    pub name: String,
    pub pkts: i64,
}

/// The traffic types APs report, so that a client's types name them without
/// a copy each.
const MCAST_TYPES: [&str; 10] = ["arp", "dhcp", "dhcpv6", "igmp", "ipv6_nd", "mdns", "mld", "other", "ssdp", "stream"];

fn mcast_type(name: &str) -> Cow<'static, str> {
    MCAST_TYPES.iter().find(|t| **t == name).map_or_else(|| Cow::Owned(name.to_string()), |t| Cow::Borrowed(*t))
}

impl Serialize for Multicast {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct View<'a> {
            types: &'a std::collections::BTreeMap<Cow<'static, str>, McastCounts>,
            memberships: &'a [String],
            services: &'a [McastService],
            suppressor: &'a [Suppressed],
            delivery: Option<&'static str>,
        }
        let Multicast { types, has_groups: _, memberships, services, suppressor } = self;
        View { types, memberships, services, suppressor, delivery: self.delivery() }.serialize(s)
    }
}

impl Multicast {
    fn parse(v: &Value) -> Option<Multicast> {
        let types = v["types"].as_object()?.iter().map(|(k, x)| (mcast_type(k), McastCounts::parse(x))).collect();
        let has_groups = v["groups"].as_array().is_some_and(|g| g.iter().any(|g| g["group_ip"].is_string()));
        let memberships = v["memberships"].as_array().into_iter().flatten().filter_map(|m| m["group_ip"].as_str().map(str::to_string)).collect();
        let services = v["services"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|x| Some(McastService { name: x["name"].as_str()?.to_string(), pkts: int(&x["pkts"]).unwrap_or(0) }))
            .collect();
        let suppressor = v["suppressor"]["classes"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(class, c)| Suppressed { class: class.clone(), baseline_pps: float(&c["baseline_pps"]), ceiling_pps: float(&c["ceiling_pps"]), drops: int(&c["drops"]).unwrap_or(0) })
            .collect();
        Some(Multicast { types, has_groups, memberships, services, suppressor })
    }

    /// "optimized" when the client joined groups and the AP tracks them,
    /// "flooding" when it joined groups the AP floods to everyone.
    pub fn delivery(&self) -> Option<&'static str> {
        if self.memberships.is_empty() {
            None
        } else if !self.has_groups {
            Some("flooding")
        } else {
            Some("optimized")
        }
    }

    pub fn total(&self) -> McastCounts {
        let mut t = McastCounts::default();
        for c in self.types.values() {
            t.add(c);
        }
        t
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Snapshot {
    pub ap: ApSample,
    pub uplink: Option<UplinkSample>,
    pub radios: Vec<RadioSample>,
    pub vaps: Vec<VapSample>,
    /// Shared with the live client list, which holds the same samples.
    /// Not sent with the AP: its page gets the clients beside it.
    #[serde(skip_serializing)]
    pub clients: Vec<Arc<ClientSample>>,
    /// False for an inform without a VAP table: the absence of clients then
    /// says nothing about whether they are still connected. Only notifications
    /// (which are not parsed) have been seen without one. An empty table is a
    /// report like any other: an AP with every network off has no clients.
    /// The engine's alone: not sent with the AP.
    #[serde(skip_serializing)]
    pub has_vap_table: bool,
}

fn int(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        // Exactly when it is an integer (a counter can pass 2^53), else as a decimal.
        Value::String(s) => s.trim().parse::<i64>().ok().or_else(|| s.trim().parse::<f64>().ok().map(|f| f as i64)),
        _ => None,
    }
}

fn float(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn string(v: &Value) -> Option<String> {
    v.as_str().filter(|s| !s.is_empty()).map(str::to_string)
}

/// A client's TCP round trip from its `{tx,rx}_tcp_stats`: their average, -1 without
/// samples. (The VAP's own totals are not used: on 8.8 they are not sums of its clients'.)
fn tcp_latency(v: &Value) -> Option<i64> {
    int(&v["lat_avg"]).filter(|l| *l >= 0 && int(&v["lat_samples"]).is_none_or(|n| n > 0))
}

fn wifi_gen(sta: &Value) -> Option<&'static str> {
    // Highest standard the client is using.
    [("is_11be", "be"), ("is_11ax", "ax"), ("is_11ac", "ac"), ("is_11n", "n"), ("is_11a", "a"), ("is_11b", "b")]
        .into_iter()
        .find(|(k, _)| sta[*k].as_bool() == Some(true))
        .map(|(_, g)| g)
}

/// An inform's scan results: stored, not kept in the live view (the RF pages
/// read them from the database).
#[derive(Debug, Default)]
pub struct Scans {
    pub neighbors: Vec<NeighborSample>,
    /// Per radio, its latest spectrum scan (none until one runs).
    pub spectrum: Vec<Survey>,
}

/// A radio's latest spectrum (channel survey) scan, as the AP reports it in
/// every inform until the next.
#[derive(Debug)]
pub struct Survey {
    pub radio: String,
    /// When it ran, as the AP says (`spectrum_table_time` is its age), if it does.
    pub at: Option<Ts>,
    /// The channels it measured.
    pub channels: Vec<SpectrumSample>,
}

/// Parses an inform payload, without its scans (for tests that want the
/// snapshot alone).
#[cfg(test)]
pub fn parse(ts: Ts, p: &Value) -> anyhow::Result<Snapshot> {
    parse_with_scans(ts, p).map(|(s, _)| s)
}

/// Parses an inform payload and its scan results. `ts` is when it was received
/// (capture time in shadow mode).
pub fn parse_with_scans(ts: Ts, p: &Value) -> anyhow::Result<(Snapshot, Scans)> {
    let mac: Mac = p["mac"].as_str().ok_or_else(|| anyhow::anyhow!("inform without mac"))?.parse()?;
    let sys = &p["sys_stats"];
    let stats = &p["system-stats"];
    let vap_table = p["vap_table"].as_array();
    let has_vap_table = vap_table.is_some();

    let mut vaps = Vec::new();
    let mut clients = Vec::new();
    let ap_uptime = int(&p["uptime"]);
    for v in vap_table.into_iter().flatten() {
        // Lower case, as the neighbours' BSSIDs are kept: the two are compared.
        let Some(bssid) = v["bssid"].as_str().filter(|b| !b.is_empty()).map(str::to_ascii_lowercase) else { continue };
        // Clients come from user and guest VAPs; mesh uplink/downlink VAPs are skipped.
        let usage = v["usage"].as_str().unwrap_or("user");
        let essid = string(&v["essid"]);
        let radio = string(&v["radio"]);
        let channel = int(&v["channel"]);
        vaps.push(VapSample {
            bssid: bssid.clone(),
            essid: essid.clone(),
            radio: radio.clone(),
            name: string(&v["name"]),
            channel,
            bw: int(&v["bw"]),
            tx_power: int(&v["tx_power"]),
            num_sta: int(&v["num_sta"]),
            rx_bytes: int(&v["rx_bytes"]),
            tx_bytes: int(&v["tx_bytes"]),
            rx_packets: int(&v["rx_packets"]),
            tx_packets: int(&v["tx_packets"]),
            tx_retries: int(&v["tx_retries"]),
            tx_dropped: int(&v["tx_dropped"]),
            satisfaction: int(&v["satisfaction"]),
            avg_client_signal: int(&v["avg_client_signal"]),
            tx_mcast: int(&v["tx_mcast"]),
            rx_mcast: int(&v["rx_mcast"]),
            tx_bcast: int(&v["tx_bcast"]),
            rx_bcast: int(&v["rx_bcast"]),
            wifi_tx_attempts: int(&v["wifi_tx_attempts"]),
            wifi_tx_dropped: int(&v["wifi_tx_dropped"]),
            mac_filter_rejections: int(&v["mac_filter_rejections"]),
        });
        if !matches!(usage, "user" | "guest") {
            continue;
        }
        for s in v["sta_table"].as_array().into_iter().flatten() {
            let Some(cmac) = s["mac"].as_str().and_then(|m| m.parse::<Mac>().ok()) else { continue };
            clients.push(Arc::new(ClientSample {
                mac: cmac,
                ap_mac: mac,
                bssid: bssid.clone(),
                essid: essid.clone(),
                radio: radio.clone(),
                channel,
                hostname: string(&s["hostname"]),
                ip: string(&s["ip"]),
                signal: int(&s["signal"]),
                noise: int(&s["noise"]),
                tx_rate: int(&s["tx_rate"]),
                rx_rate: int(&s["rx_rate"]),
                tx_bytes: int(&s["tx_bytes"]),
                rx_bytes: int(&s["rx_bytes"]),
                tx_packets: int(&s["tx_packets"]),
                rx_packets: int(&s["rx_packets"]),
                tx_retries: int(&s["tx_retries"]),
                wifi_tx_attempts: int(&s["wifi_tx_attempts"]),
                wifi_tx_dropped: int(&s["wifi_tx_dropped"]),
                uptime: int(&s["uptime"]),
                ap_uptime,
                satisfaction: int(&s["satisfaction"]),
                nss: int(&s["nss"]),
                wifi_gen: wifi_gen(s),
                latency_avg: int(&s["wifi_tx_latency_mov"]["avg"]),
                power_save: s["state_pwrmgt"].as_bool(),
                tcp_tx_latency: tcp_latency(&s["tx_tcp_stats"]),
                tcp_rx_latency: tcp_latency(&s["rx_tcp_stats"]),
                multicast: Multicast::parse(&s["multicast"]),
            }));
        }
    }

    let mut radios = Vec::new();
    let mut neighbors = Vec::new();
    let mut spectrum = Vec::new();
    for r in p["radio_table"].as_array().into_iter().flatten() {
        let radio = string(&r["radio"]);
        for n in r["scan_table"].as_array().into_iter().flatten() {
            let Some(bssid) = n["bssid"].as_str().filter(|b| !b.is_empty()).map(str::to_ascii_lowercase) else { continue };
            neighbors.push(NeighborSample {
                radio: string(&n["band"]).or_else(|| radio.clone()),
                bssid,
                essid: string(&n["essid"]),
                channel: int(&n["channel"]),
                bw: int(&n["bw"]),
                center_freq: int(&n["center_freq"]),
                security: string(&n["security"]),
                signal: int(&n["signal"]),
                noise: int(&n["noise"]),
                is_unifi: n["is_unifi"].as_bool() == Some(true) || n["is_ubnt"].as_bool() == Some(true),
                is_isolated: n["is_isolated"].as_bool() == Some(true),
                ap_name: string(&n["ap_name"]),
                model: string(&n["model"]),
                serial: n["serialno"].as_str().and_then(|s| s.parse::<Mac>().ok()).filter(|m| m.0 != [0; 6]),
                age: int(&n["age"]),
            });
        }
        let Some(radio) = radio else { continue };
        // A radio that has scanned says how long ago (`spectrum_table_time`); before that its
        // table only lists the channels it has. `total_samples` alone is no sign: a U6-Mesh
        // on 8.8 reports 0 for every channel of a scan that measured them (the official
        // controller reads no such field), but more than 0 is one. A table that counts
        // samples on some channels did not survey the others.
        let table = r["spectrum_table"].as_array().map_or(&[][..], Vec::as_slice);
        let age = int(&r["spectrum_table_time"]);
        let samples = |c: &Value| int(&c["total_samples"]).unwrap_or(0);
        let counted = table.iter().any(|c| samples(c) > 0);
        let mut surveyed = Vec::new();
        for c in table.iter().filter(|c| if counted { samples(c) > 0 } else { age.is_some() }) {
            let Some(channel) = int(&c["channel"]) else { continue };
            // An interference level of 0 dBm or more is no reading (a placeholder): none is that
            // loud. With it, a utilization of 0 is a placeholder's too.
            let interference_raw = int(&c["interference"]);
            let placeholder = interference_raw.is_some_and(|i| i >= 0);
            let (utilization, interference) = (int(&c["utilization"]).filter(|u| !(placeholder && *u == 0)), interference_raw.filter(|_| !placeholder));
            if utilization.is_none() && interference.is_none() {
                continue; // nothing measured on this channel
            }
            surveyed.push(SpectrumSample { channel, width: int(&c["width"]), utilization, interference, other_bss_count: int(&c["other_bss_count"]) });
        }
        if !surveyed.is_empty() {
            spectrum.push(Survey { radio: radio.clone(), at: age.map(|a| ts - a.clamp(0, ts.max(0))), channels: surveyed });
        }
        let ath = &r["athstats"];
        // Channel, width and power all from the same VAP.
        let first_vap = vaps.iter().find(|v| v.radio.as_deref() == Some(radio.as_str()));
        radios.push(RadioSample {
            name: string(&r["name"]),
            channel: first_vap.and_then(|v| v.channel),
            bw: first_vap.and_then(|v| v.bw),
            tx_power: first_vap.and_then(|v| v.tx_power),
            cu_total: int(&ath["cu_total"]),
            cu_self_rx: int(&ath["cu_self_rx"]),
            cu_self_tx: int(&ath["cu_self_tx"]),
            cu_interf: int(&ath["cu_interf"]),
            noise_floor: int(&ath["noise_floor"]),
            tx_packets: int(&ath["n_tx_pkts"]),
            tx_retries: int(&ath["n_tx_retries"]),
            antenna_gain: int(&r["builtin_ant_gain"]),
            min_txpower: int(&r["min_txpower"]),
            max_txpower: int(&r["max_txpower"]),
            scan_failed: r["spectrum_scanning_abnormal"].as_bool() == Some(true),
            tx_timeouts: int(&ath["ast_txto"]),
            cs_timeouts: int(&ath["ast_cst"]),
            resets: int(&ath["ast_ath_reset"]),
            num_sta: clients.iter().filter(|c| c.radio.as_deref() == Some(radio.as_str())).count() as i64,
            radio,
        });
    }

    // The uplink is the interface named by `uplink` (eth0 for wired APs).
    let uplink_name = p["uplink"].as_str().unwrap_or("eth0");
    let uplink = p["if_table"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|i| i["name"].as_str() == Some(uplink_name))
        .map(|i| UplinkSample {
            ifname: uplink_name.to_string(),
            up: i["up"].as_bool(),
            speed: int(&i["speed"]),
            full_duplex: i["full_duplex"].as_bool(),
            rx_bytes: int(&i["rx_bytes"]),
            tx_bytes: int(&i["tx_bytes"]),
            rx_packets: int(&i["rx_packets"]),
            tx_packets: int(&i["tx_packets"]),
            rx_errors: int(&i["rx_errors"]),
            tx_errors: int(&i["tx_errors"]),
            rx_dropped: int(&i["rx_dropped"]),
            tx_dropped: int(&i["tx_dropped"]),
            neighbor: lldp_neighbor(p, uplink_name),
        });

    let mem_total = int(&sys["mem_total"]);
    let mem_used = int(&sys["mem_used"]);
    let ap = ApSample {
        mac,
        ts,
        hostname: string(&p["hostname"]),
        model: string(&p["model"]),
        model_display: string(&p["model_display"]),
        version: string(&p["version"]),
        ip: string(&p["ip"]),
        serial: string(&p["serial"]),
        hash_id: string(&p["hash_id"]),
        cfgversion: string(&p["cfgversion"]),
        uptime: int(&p["uptime"]),
        cpu: float(&stats["cpu"]),
        mem: float(&stats["mem"]),
        load1: float(&sys["loadavg_1"]),
        load5: float(&sys["loadavg_5"]),
        load15: float(&sys["loadavg_15"]),
        mem_total,
        mem_used,
        satisfaction: int(&p["satisfaction"]),
        flash_wear: int(&p["emmc_wear_level"]).filter(|w| *w > 0),
        gateway: gateway_path(p),
        inform_errors: inform_errors(p),
    };

    Ok((Snapshot { ap, uplink, radios, vaps, clients, has_vap_table }, Scans { neighbors, spectrum }))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The sanitised captures, kept outside the repository.
    pub use wire::capture::sample::fixtures;

    pub fn fixture(name_part: &str) -> Value {
        let dir = fixtures().expect("capture fixtures");
        let file = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.to_string_lossy().contains(name_part))
            .unwrap();
        serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap()
    }

    /// A test's own empty directory under the temp dir, removed with all in it
    /// when dropped (declare it first, so that it outlives the store using it).
    pub struct TestDir(std::path::PathBuf);

    impl TestDir {
        pub fn new(name: &str) -> TestDir {
            static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("apctl-{name}-{}-{seq}", std::process::id()));
            // One left by a run that was killed, with a process id used again.
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            TestDir(dir)
        }
    }

    impl std::ops::Deref for TestDir {
        type Target = std::path::Path;

        fn deref(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl AsRef<std::path::Path> for TestDir {
        fn as_ref(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            // A store's writer thread can still be closing its files: once it
            // has, nothing more appears in the directory.
            for _ in 0..20 {
                if std::fs::remove_dir_all(&self.0).is_ok() || !self.0.exists() {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
        }
    }

    /// A test's own store, in a [`TestDir`] removed when it is dropped.
    pub struct TestStore {
        pub store: std::sync::Arc<crate::store::Store>,
        pub writer: crate::store::Writer,
        /// Last, so that the directory goes after the store has closed.
        pub dir: TestDir,
    }

    impl TestStore {
        pub fn new(name: &str) -> TestStore {
            let dir = TestDir::new(name);
            let (store, writer) = crate::store::Store::open(&dir).unwrap();
            TestStore { store, writer, dir }
        }

        /// A connection of the test's own to one of the databases, to put rows in
        /// or read them back without the writer.
        pub fn db(&self, db: crate::store::Db) -> rusqlite::Connection {
            rusqlite::Connection::open(self.dir.join(db.file())).unwrap()
        }
    }

    /// Waits until the writes queued so far are committed, failing the test if
    /// that takes over five seconds.
    #[track_caller]
    pub fn flushed(writer: &crate::store::Writer) {
        assert!(writer.flush(std::time::Duration::from_secs(5)), "the writes were not committed within 5 s");
    }

    #[test]
    fn a_test_dir_goes_when_dropped() {
        let dir = TestDir::new("testdir");
        std::fs::write(dir.join("f"), "x").unwrap();
        let path = dir.to_path_buf();
        assert!(path.is_dir());
        drop(dir);
        assert!(!path.exists());
    }

    #[test]
    fn a_device_s_derived_addresses_are_the_same_hardware() {
        let num = |s: &str| hardware_num(&s.parse().unwrap());
        // The locally administered copy of a MAC is the same number.
        assert_eq!(num("7a:45:58:3c:52:be"), num("78:45:58:3c:52:be"));
        assert!(same_hardware(num("78:45:58:3c:52:be"), num("7a:45:58:3c:52:ce")), "16 apart");
        assert!(!same_hardware(num("78:45:58:3c:52:be"), num("78:45:58:3c:52:cf")), "17 apart");
        assert!(same_hardware(num("78:45:58:3c:52:ff"), num("78:45:58:3c:53:01")), "across a byte");
    }

    #[test]
    fn the_ap_s_failures_to_reach_its_controller_are_taken_to_utc_by_its_offset_now() {
        // An AP two hours ahead of UTC (its local `timestamp` against `time`).
        let p = serde_json::json!({
            "mac": "02:00:00:00:00:01", "time": 1_791_830_666, "timestamp": "2026-10-12T20:44:26", "emmc_wear_level": 1,
            "last_error_conns": [
                { "error_reason": 4, "last_error_str": "Timeout (http://unifi:8080/inform)", "timestamp": "2026-10-09T18:11:40" },
                { "error_reason": 7, "last_error_str": "Server Busy (http://unifi:8080/inform)", "timestamp": "2026-10-10T02:15:00" },
                { "error_reason": 99, "timestamp": "1900-01-01T00:00:00" },
            ],
        });
        let s = parse(1000, &p).unwrap();
        assert_eq!(s.ap.flash_wear, Some(1));
        let e = &s.ap.inform_errors;
        assert_eq!(e.len(), 3);
        // Newest first; 2026-10-10T02:15:00 local is 00:15:00 UTC.
        assert_eq!((e[0].at, e[0].reason, e[0].detail.as_deref()), (Some(1_791_591_300), Some("server busy"), Some("Server Busy (http://unifi:8080/inform)")));
        assert_eq!((e[1].at, e[1].reason), (Some(1_791_591_300 - 8 * 3600 - 3 * 60 - 20), Some("timeout")));
        // A clock not yet set, and a code apctl doesn't know.
        assert_eq!((e[2].at, e[2].reason, e[2].detail.as_deref()), (None, None, None));
        // Without the AP's own clock, no time at all.
        let p = serde_json::json!({ "mac": "02:00:00:00:00:01", "last_error_conns": [{ "error_reason": 1, "timestamp": "2026-10-09T18:11:40" }], "emmc_wear_level": 0 });
        let s = parse(1000, &p).unwrap();
        assert_eq!((s.ap.inform_errors[0].at, s.ap.inform_errors[0].reason, s.ap.flash_wear), (None, Some("unable to resolve"), None));
        assert_eq!(local_secs(&serde_json::json!("1970-01-01T00:00:00")), None, "before 2000: a clock not set");
        assert_eq!(local_secs(&serde_json::json!("2000-03-01T00:00:01")), Some(951_868_801));
        assert_eq!(local_secs(&serde_json::json!("2026-10-12 20:44:26")), None);
    }

    #[test]
    fn the_uplink_s_lldp_neighbour_is_its_row_for_that_interface() {
        // As a U6-Mesh reports a router (8.8.16): the port ID is the chassis MAC again.
        let row = |port: &str, local: &str, wired: bool| {
            serde_json::json!({ "chassis_id": "02:00:00:00:00:fe", "chassis_id_subtype": "mac", "is_wired": wired, "local_port_idx": 1, "local_port_name": local,
                                "mgmt_ips": ["192.0.2.1"], "port_id": port, "power_allocated": 15400, "power_requested": 0 })
        };
        let inform = |lldp: Value| serde_json::json!({ "mac": "02:00:00:00:00:01", "if_table": [{ "name": "eth0", "up": true }], "lldp_table": lldp });
        let neighbor = |lldp: Value| parse(1000, &inform(lldp)).unwrap().uplink.unwrap().neighbor;
        let n = neighbor(serde_json::json!([row("02:00:00:00:00:fe", "eth0", true)])).unwrap();
        assert_eq!(n, LldpNeighbor { chassis_id: "02:00:00:00:00:fe".into(), port_id: None, mgmt_ips: vec!["192.0.2.1".into()], power_allocated_mw: Some(15400), power_requested_mw: None });
        // A port named apart from the chassis; rows of other interfaces, or wireless ones, are not the uplink's.
        let n = neighbor(serde_json::json!([row("x", "eth1", true), row("y", "eth0", false), row("Port 5", "eth0", true)])).unwrap();
        assert_eq!(n.port_id.as_deref(), Some("Port 5"));
        assert_eq!(neighbor(serde_json::json!([])), None);
        assert_eq!(neighbor(serde_json::json!([{ "chassis_id": "", "local_port_name": "eth0" }])), None, "no chassis ID");
        assert_eq!(parse(1000, &serde_json::json!({ "mac": "02:00:00:00:00:01", "if_table": [{ "name": "eth0" }] })).unwrap().uplink.unwrap().neighbor, None);
    }

    #[test]
    fn the_gateway_path_tcp_round_trips_storm_suppression_and_driver_counters() {
        let p = serde_json::json!({
            "mac": "02:00:00:00:00:01",
            "pathmon": { "targets": [
                { "family": "ipv6", "type": "gateway", "state": "reachable", "latency_us_ema": 900, "jitter_us_ema": 10, "loss_pcm_ema": 0 },
                { "family": "ipv4", "type": "uplink", "state": "pending", "latency_us_ema": 0 },
                { "family": "ipv4", "type": "gateway", "state": "reachable", "resolved": "192.168.1.1", "latency_us": 502, "latency_us_ema": 488, "jitter_us_ema": 71, "loss_pcm_ema": 30 },
            ] },
            "radio_table": [{ "radio": "na", "athstats": { "ast_txto": 3, "ast_cst": 40, "ast_ath_reset": 1 }, "spectrum_scanning_abnormal": true }],
            "vap_table": [{ "bssid": "02:00:00:00:10:01", "radio": "na", "usage": "user", "sta_table": [
                { "mac": "02:00:00:00:20:01", "state_pwrmgt": true,
                  "tx_tcp_stats": { "lat_avg": 41, "lat_samples": 15, "lat_sum": 610 }, "rx_tcp_stats": { "lat_avg": -1, "lat_samples": 0 },
                  "multicast": { "types": {}, "suppressor": { "learning": false, "classes": {
                      "discovery": { "baseline_pps": 0.21, "ceiling_pps": 50, "drops": 7 }, "other": { "baseline_pps": 0.0, "ceiling_pps": 20, "drops": 0 } } } } },
            ] }],
        });
        let s = parse(1000, &p).unwrap();
        // The IPv4 gateway's moving averages, in ms and per cent (30 per 100 000).
        assert_eq!(s.ap.gateway, Some(GatewayPath { address: Some("192.168.1.1".into()), latency_ms: Some(0.488), jitter_ms: Some(0.071), loss_pct: Some(0.03) }));
        let r = &s.radios[0];
        assert_eq!((r.tx_timeouts, r.cs_timeouts, r.resets, r.scan_failed), (Some(3), Some(40), Some(1), true));
        let c = &s.clients[0];
        assert_eq!((c.tcp_tx_latency, c.tcp_rx_latency, c.power_save), (Some(41), None, Some(true)), "-1: no samples");
        let sup = &c.multicast.as_ref().unwrap().suppressor;
        assert_eq!(sup[0], Suppressed { class: "discovery".into(), baseline_pps: Some(0.21), ceiling_pps: Some(50.0), drops: 7 });
        // Without pathmon, or with only pending targets, no gateway.
        assert_eq!(parse(1000, &serde_json::json!({ "mac": "02:00:00:00:00:01" })).unwrap().ap.gateway, None);
    }

    #[test]
    fn parses_a_full_inform_from_a_u6_mesh() {
        let Some(_) = fixtures() else { return };
        let s = parse(1000, &fixture("000001_020000000001_inform")).unwrap();
        assert!(s.has_vap_table);
        assert_eq!(s.ap.mac.to_string(), "02:00:00:00:00:01");
        assert_eq!(s.ap.model.as_deref(), Some("U6M"));
        assert!(s.ap.cpu.is_some() && s.ap.mem.is_some() && s.ap.load1.is_some());
        assert!(s.ap.mem_total.unwrap() > s.ap.mem_used.unwrap());
        assert_eq!(s.radios.len(), 2);
        let na = s.radios.iter().find(|r| r.radio == "na").unwrap();
        assert!(na.channel.is_some() && na.bw.is_some() && na.noise_floor.unwrap() < -50);
        assert!(!s.clients.is_empty());
        let c = &s.clients[0];
        assert!(c.signal.unwrap() < 0 && c.tx_rate.unwrap() > 0);
        assert_eq!(c.ap_mac, s.ap.mac);
        let up = s.uplink.as_ref().unwrap();
        assert_eq!(up.ifname, "eth0");
        assert!(up.rx_bytes.unwrap() > 0);
        assert!(s.vaps.iter().all(|v| v.tx_mcast.is_some()));
        assert!(na.antenna_gain.is_some());
    }

    #[test]
    fn an_inform_without_a_vap_table_has_no_client_information() {
        let Some(_) = fixtures() else { return };
        // A notification (`inform_as_notif`, here a client's association; the
        // engine does not parse those): the only kind of inform captured
        // without a VAP table.
        let s = parse(1000, &fixture("000593_020000000002_inform")).unwrap();
        assert!(!s.has_vap_table);
        assert!(s.clients.is_empty(), "no clients parsed");
    }

    #[test]
    fn an_empty_vap_table_means_no_clients() {
        // Every network off (a schedule, or no SSID for this AP).
        let s = parse(1000, &serde_json::json!({ "mac": "02:00:00:00:00:01", "vap_table": [] })).unwrap();
        assert!(s.has_vap_table && s.clients.is_empty());
    }

    #[test]
    fn bssids_are_kept_in_lower_case() {
        let p = serde_json::json!({
            "mac": "02:00:00:00:00:01",
            "vap_table": [{ "bssid": "02:AB:00:00:00:01", "essid": "Home", "radio": "na" }],
            "radio_table": [{ "radio": "na", "scan_table": [{ "bssid": "02:CD:00:00:00:01", "essid": "Next door" }] }],
        });
        let (s, scans) = parse_with_scans(1000, &p).unwrap();
        assert_eq!((s.vaps[0].bssid.as_str(), scans.neighbors[0].bssid.as_str()), ("02:ab:00:00:00:01", "02:cd:00:00:00:01"));
    }

    #[test]
    fn a_scanned_spectrum_table_is_kept_though_it_counts_no_samples() {
        use serde_json::json;
        // As a U6-Mesh on 8.8 reports a scan: measured, yet `total_samples` 0 throughout.
        let row = |ch: i64, util: i64, interf: i64| json!({ "channel": ch, "width": 20, "utilization": util, "interference": interf, "other_bss_count": 0, "total_samples": 0 });
        let p = |time: Option<i64>| {
            let mut r = json!({ "radio": "ng", "spectrum_table": [row(1, 8, -86), row(6, 4, -83), { "channel": 11, "width": 20, "interference": 0 }, row(13, 0, 0)] });
            if let Some(t) = time {
                r["spectrum_table_time"] = json!(t);
            }
            json!({ "mac": "02:00:00:00:00:01", "radio_table": [r] })
        };
        let (_, scans) = parse_with_scans(100_000, &p(Some(56667))).unwrap();
        let [Survey { radio, at, channels }] = &scans.spectrum[..] else { panic!("{:?}", scans.spectrum) };
        let got: Vec<_> = channels.iter().map(|c| (c.channel, c.utilization, c.interference)).collect();
        assert_eq!((radio.as_str(), *at, got), ("ng", Some(100_000 - 56667), vec![(1, Some(8), Some(-86)), (6, Some(4), Some(-83))]), "dated by its age; a channel with no figures (0 dBm is none, and 0% beside it) is left out");
        // A radio that has not scanned lists its channels only.
        assert!(parse_with_scans(100_000, &p(None)).unwrap().1.spectrum.is_empty());
        // Without the age, a channel that counted samples shows a scan ran (undated). Then the
        // channels it counted none on were not surveyed, with or without the age.
        for time in [None, Some(56667)] {
            let mut q = p(time);
            q["radio_table"][0]["spectrum_table"][0]["total_samples"] = json!(120);
            let (_, scans) = parse_with_scans(100_000, &q).unwrap();
            let got: Vec<_> = scans.spectrum.iter().map(|s| (s.at, s.channels.iter().map(|c| c.channel).collect::<Vec<_>>())).collect();
            assert_eq!(got, [(time.map(|t| 100_000 - t), vec![1])], "{time:?}");
        }
    }

    #[test]
    fn numbers_from_the_ap_are_read_leniently_and_exactly() {
        use serde_json::json;
        assert_eq!((int(&json!("9007199254740993")), int(&json!(" 3.9 ")), int(&json!(2.5))), (Some(9_007_199_254_740_993), Some(3), Some(2)));
        let m = Multicast::parse(&json!({
            "types": { "mdns": { "tx_pkts": "5", "rx_pkts": 7.0 } },
            "groups": [{ "group_ip": "224.0.0.251", "dst_port": "5353" }],
            "services": [{ "name": "_googlecast._tcp.local", "pkts": "2" }],
        }))
        .unwrap();
        assert_eq!((m.types["mdns"].tx_pkts, m.types["mdns"].rx_pkts, m.has_groups, m.services[0].pkts), (5, 7, true, 2));
        assert!(!Multicast::parse(&json!({ "types": {}, "groups": [{ "dst_port": 5353 }] })).unwrap().has_groups, "a group without its address is none");
    }

    #[test]
    fn a_radio_takes_its_settings_from_one_vap() {
        // A VAP without a BSSID (e.g. a mesh link coming up) lists first.
        let p = serde_json::json!({
            "mac": "02:00:00:00:00:01",
            "vap_table": [
                { "radio": "na", "channel": 100, "bw": 20, "tx_power": 23 },
                { "bssid": "02:ab:00:00:00:01", "radio": "na", "channel": 36, "bw": 80, "tx_power": 17 },
            ],
            "radio_table": [{ "radio": "na" }],
        });
        let r = &parse(1000, &p).unwrap().radios[0];
        assert_eq!((r.channel, r.bw, r.tx_power), (Some(36), Some(80), Some(17)));
    }
}
