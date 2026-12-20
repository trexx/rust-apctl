//! A client's link detail, read from its AP over SSH (`apstats -s -m <client>`, a
//! read of the driver's figures for it): the MCS used each way, retries, the signal on
//! each of the AP's antennas, the width. The inform has none of these: its `tx_mcs` is
//! always -1 on the U6-Mesh.
//!
//! The counts are running totals, so the page shows what changed while it is open. Its
//! reads of one client are shared: one within [`FRESH`] of the last gets that one, so
//! several pages open on a client cost the AP one read.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use inform::Mac;
use serde::Serialize;
use serde_json::{Value, json};
use tokio::time::Instant;

use crate::api::{ApiError, AppState, Json, MacPath};

/// How long one read answers for: the driver's figures move about once a second.
const FRESH: Duration = Duration::from_millis(1500);
/// How long a client's last read is kept with no page asking for it.
const KEPT: Duration = Duration::from_secs(60);

/// A client's link as `apstats` reads it. Totals count from when the driver began
/// counting the client (its association); the rest are current values.
#[derive(Debug, Default, PartialEq, Serialize)]
pub struct Link {
    /// The AP's interface the client is on (`wifi0ap0`).
    pub vap: String,
    pub tx_packets: Option<u64>,
    pub tx_bytes: Option<u64>,
    pub rx_packets: Option<u64>,
    pub rx_bytes: Option<u64>,
    /// MPDUs the AP sent, tried (each counted once) and acknowledged.
    pub tx_mpdu_tried: Option<u64>,
    pub tx_mpdu_ok: Option<u64>,
    /// Every resend of an MPDU (`total_mpdu_retries`): one sent three times counts two.
    pub tx_mpdu_retries: Option<u64>,
    /// Frames the AP gave up on.
    pub tx_failed: Option<u64>,
    pub rx_mpdu: Option<u64>,
    /// MPDUs the client sent again (their retry bit set).
    pub rx_retries: Option<u64>,
    /// The rates used each way, in the AP's order (legacy, then HT, VHT, HE, EHT): those
    /// used at all.
    pub tx_rates: Vec<Rate>,
    pub rx_rates: Vec<Rate>,
    /// Average and last PHY rates, kbps.
    pub avg_tx_kbps: Option<u64>,
    pub avg_rx_kbps: Option<u64>,
    pub last_tx_kbps: Option<u64>,
    pub last_rx_kbps: Option<u64>,
    /// The packet error rate of the last period, percent.
    pub per: Option<u64>,
    /// The client's signal on each of the AP's antennas, from its last acknowledgement.
    pub chains: Vec<Chain>,
    /// The channel width the client uses, MHz.
    pub width: Option<u64>,
}

/// A rate and how many frames used it (a running total).
#[derive(Debug, PartialEq, Serialize)]
pub struct Rate {
    /// `HE MCS 9`, `CCK 1 Mbps Long`, `OFDM 6 Mbps`.
    pub rate: String,
    /// `256-QAM 5/6`, for an MCS.
    pub modulation: Option<String>,
    pub count: u64,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct Chain {
    pub chain: u32,
    pub rssi: i64,
    pub snr: i64,
}

/// What `apstats` printed, read; an error saying why it could not be.
pub fn parse(out: &str) -> Result<Link, String> {
    let mut lines = out.lines().map(str::trim_end).filter(|l| !l.is_empty());
    let first = lines.next().unwrap_or_default();
    if out.contains("Could not find specified STA") {
        return Err("the AP doesn't list the client now (it may have just left or moved)".into());
    }
    let vap = first
        .strip_prefix("Node Level Stats: ")
        .and_then(|r| r.split_once("(under VAP ")?.1.strip_suffix(')'))
        .ok_or_else(|| format!("the AP's apstats printed something apctl doesn't know: {}", first.chars().take(120).collect::<String>()))?;
    let mut link = Link { vap: vap.split_whitespace().next().unwrap_or_default().to_string(), ..Default::default() };
    enum In {
        Values,
        Tx,
        Rx,
        Other,
    }
    let mut section = In::Values;
    for line in lines {
        match line.trim() {
            "TX MCS Stats" => section = In::Tx,
            "RX MCS Stats" => section = In::Rx,
            // Another histogram (OFDMA units, and any a firmware adds): not rates.
            other if other.ends_with("Stats") || other.ends_with(':') => section = In::Other,
            _ => {}
        }
        if let Some((key, value)) = line.split_once(" = ") {
            section = In::Values;
            // A per-access-category line (indented) is not the total of the same name.
            if line.starts_with(' ') {
                continue;
            }
            let n = value.trim().parse::<u64>().ok();
            match key.trim() {
                "Tx Data Packets" => link.tx_packets = n,
                "Tx Data Bytes" => link.tx_bytes = n,
                "Rx Data Packets" => link.rx_packets = n,
                "Rx Data Bytes" => link.rx_bytes = n,
                "Tx mpdu tried count" => link.tx_mpdu_tried = n,
                "Tx mpdu success count" => link.tx_mpdu_ok = n,
                "MPDU: Tx total_mpdu_retries" => link.tx_mpdu_retries = n,
                "Tx failed" => link.tx_failed = n,
                "Rx mpdu count" => link.rx_mpdu = n,
                "Rx retry count" => link.rx_retries = n,
                "Average Tx Rate (kbps)" => link.avg_tx_kbps = n,
                "Average Rx Rate (kbps)" => link.avg_rx_kbps = n,
                "Last tx rate" => link.last_tx_kbps = n,
                "Last rx rate" => link.last_rx_kbps = n,
                "Last Packet Error Rate (PER)" => link.per = n,
                "Band Width" => link.width = n,
                _ => {}
            }
            continue;
        }
        if let Some(chain) = ack_chain(line) {
            // An antenna the AP doesn't have reads 0 dBm (and an SNR of 97).
            if chain.rssi != 0 {
                link.chains.push(chain);
            }
            continue;
        }
        let rates = match section {
            In::Tx => &mut link.tx_rates,
            In::Rx => &mut link.rx_rates,
            _ => continue,
        };
        if let Some((name, count)) = line.rsplit_once(':')
            && RATE_FAMILIES.iter().any(|f| name.starts_with(f))
            && let Ok(count) = count.trim().parse::<u64>()
            && count > 0
        {
            let name = name.trim();
            let (rate, modulation) = match name.split_once(" (") {
                Some((rate, m)) => (rate, m.strip_suffix(')').map(str::to_string)),
                None => (name, None),
            };
            rates.push(Rate { rate: rate.to_string(), modulation, count });
        }
    }
    Ok(link)
}

/// How the names of rates begin, legacy to Wi-Fi 7.
const RATE_FAMILIES: [&str; 6] = ["CCK ", "OFDM ", "HT ", "VHT ", "HE ", "EHT "];

/// `Ack RSSI chain 1: RSSI -65 \t SNR 32`.
fn ack_chain(line: &str) -> Option<Chain> {
    let (chain, rest) = line.strip_prefix("Ack RSSI chain ")?.split_once(':')?;
    let mut words = rest.split_whitespace();
    let mut after = |label: &str| words.by_ref().skip_while(|w| *w != label).nth(1)?.parse().ok();
    let rssi = after("RSSI")?;
    let snr = after("SNR")?;
    Some(Chain { chain: chain.trim().parse().ok()?, rssi, snr })
}

/// The last read of each client, shared by the pages asking for it.
#[derive(Default)]
pub struct Reads {
    clients: Mutex<HashMap<Mac, Arc<tokio::sync::Mutex<Option<Read>>>>>,
}

#[derive(Clone)]
struct Read {
    at: Instant,
    answer: Result<Value, String>,
}

/// GET /api/clients/{mac}/link: the client's link detail from its AP, as `{ ap_mac, at, link }`
/// (`at` in seconds since the epoch); 409 with why when it can't be read (SSH off on
/// the site, the client not connected, the AP not answering).
pub async fn get(State(s): State<AppState>, MacPath(mac): MacPath) -> Result<Json<Value>, ApiError> {
    let ap = {
        let live = s.live.read().unwrap();
        let view = live.clients.get(&mac).ok_or_else(|| ApiError::not_found("unknown client"))?;
        if !view.connected {
            return Err(ApiError::conflict("the client isn't connected"));
        }
        view.sample.ap_mac
    };
    let slot = {
        let mut clients = s.link_reads.clients.lock().unwrap();
        // Those no page asked for in a while go (one being read is held elsewhere too).
        clients.retain(|m, r| *m == mac || Arc::strong_count(r) > 1 || r.try_lock().is_ok_and(|r| r.as_ref().is_some_and(|r| r.at.elapsed() < KEPT)));
        clients.entry(mac).or_default().clone()
    };
    let mut last = slot.lock().await;
    let fresh = last.as_ref().filter(|r| r.at.elapsed() < FRESH && r.answer.as_ref().is_ok_and(|v| v["ap_mac"] == json!(ap)));
    let answer = match fresh {
        Some(r) => r.answer.clone(),
        None => {
            // Its errors with its output: one (a client the AP doesn't list) exits 0.
            let answer = s.ssh_runner.run(&s, ap, "link detail needs", &format!("apstats -s -m {mac} 2>&1")).await.and_then(|out| {
                let link = parse(&out)?;
                Ok(json!({ "ap_mac": ap, "at": crate::clock::now_ts(), "link": link }))
            });
            *last = Some(Read { at: Instant::now(), answer: answer.clone() });
            answer
        }
    };
    answer.map(Json).map_err(ApiError::conflict)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `apstats -s -m` as a U6-Mesh (8.9.6) prints it, cut short; the client, counts and
    /// figures made up.
    pub(crate) const SAMPLE: &str = "Node Level Stats: 02:00:00:00:00:21 (under VAP wifi0ap0)
Tx Data Packets                 = 1634
Tx Data Bytes                   = 175276
Tx Data Packets per AC:
 Best effort                    = 1637
 Voice                          = 901
Tx Success Unicast Data Packets = 1634
TX MCS Stats
OFDM 6 Mbps : 0
CCK 1 Mbps Long   : 904
CCK 5.5 Mbps Short: 3
HT MCS 7 (64-QAM 5/6): 0
HE MCS 8 (256-QAM 3/4)  : 859
HE MCS 9 (256-QAM 5/6)  : 726
EHT MCS 14 (BPSK-DCM 1/2): 0
RX MCS Stats
CCK 1 Mbps Long   : 9506
HE MCS 7 (64-QAM 5/6)   : 2756
TX OFDMA Stats
RU_26: 5
RU_996_484_242: 0
Tx Success Unicast Data Bytes   = 175276
Last Packet Error Rate (PER)    = 0
Rx Data Packets                 = 2745
Rx Data Bytes                   = 238575
Average Tx Rate (kbps)          = 154454
Average Rx Rate (kbps)          = 165679
Last tx rate                    = 229400
Last rx rate                    = 162500
Tx failed                       = 0
Rx mpdu count                   = 12371
Rx retry count                  = 1
Tx mpdu success count           = 2536
Tx mpdu tried count             = 2536
MPDU: Tx mpdu_retries           = 338
MPDU: Tx total_mpdu_retries     = 374
Tx Dropped(valid for offload driver)     = 0
Rx Average RSSI                 = 0
Excessive retries per AC:
 Best effort                    = 0
Ack RSSI chain 1: RSSI -65 \t SNR 32
Ack RSSI chain 2: RSSI -67 \t SNR 30
Ack RSSI chain 3: RSSI 0 \t SNR 97
Band Width                      = 20
stbc                            tx(0) rx(0)
chainmask (NSS)                 tx(2) rx(2)
Percentage of RX pkt in TWT session = 0
";

    #[test]
    fn apstats_is_read_into_the_links_figures() {
        let link = parse(SAMPLE).unwrap();
        let rate = |rate: &str, modulation: Option<&str>, count| Rate { rate: rate.into(), modulation: modulation.map(Into::into), count };
        assert_eq!(link, Link {
            vap: "wifi0ap0".into(),
            tx_packets: Some(1634),
            tx_bytes: Some(175276),
            rx_packets: Some(2745),
            rx_bytes: Some(238575),
            tx_mpdu_tried: Some(2536),
            tx_mpdu_ok: Some(2536),
            tx_mpdu_retries: Some(374),
            tx_failed: Some(0),
            rx_mpdu: Some(12371),
            rx_retries: Some(1),
            // Those used, the OFDMA units not among them.
            tx_rates: vec![rate("CCK 1 Mbps Long", None, 904), rate("CCK 5.5 Mbps Short", None, 3), rate("HE MCS 8", Some("256-QAM 3/4"), 859), rate("HE MCS 9", Some("256-QAM 5/6"), 726)],
            rx_rates: vec![rate("CCK 1 Mbps Long", None, 9506), rate("HE MCS 7", Some("64-QAM 5/6"), 2756)],
            avg_tx_kbps: Some(154454),
            avg_rx_kbps: Some(165679),
            last_tx_kbps: Some(229400),
            last_rx_kbps: Some(162500),
            per: Some(0),
            // Not the antennas the AP lacks.
            chains: vec![Chain { chain: 1, rssi: -65, snr: 32 }, Chain { chain: 2, rssi: -67, snr: 30 }],
            width: Some(20),
        });
    }

    #[test]
    fn only_rates_are_read_as_rates() {
        // A histogram of other things right after the rates (as another firmware may print),
        // and a line in the rates that isn't one.
        let out = SAMPLE.replace("Tx Success Unicast Data Bytes", "RX OFDMA Stats\nRU_26: 40\nNSS 1: 7\nTx Success Unicast Data Bytes").replace("HE MCS 7 (64-QAM 5/6)   : 2756", "HE MCS 7 (64-QAM 5/6)   : 2756\nMU-MIMO: 3");
        let link = parse(&out).unwrap();
        assert_eq!(link.rx_rates.iter().map(|r| r.rate.as_str()).collect::<Vec<_>>(), ["CCK 1 Mbps Long", "HE MCS 7"]);
        assert_eq!(link.tx_rates.len(), 4);
    }

    #[test]
    fn a_client_the_ap_doesnt_list_or_output_apctl_doesnt_know_is_an_error() {
        // apstats exits 0 for this.
        let gone = parse("apstats: Error - Could not find specified STA.\n").unwrap_err();
        assert!(gone.contains("doesn't list the client"), "{gone}");
        assert!(parse("").is_err());
        assert!(parse("sh: apstats: not found\n").unwrap_err().contains("sh: apstats: not found"));
    }

    #[tokio::test]
    async fn only_a_connected_client_is_read_and_only_with_ssh_let_in() {
        let (s, _rx, _dir) = crate::api::tests::state();
        let mac = |m: &str| -> Mac { m.parse().unwrap() };
        for (n, connected) in [(1, true), (2, false)] {
            let sample = crate::model::ClientSample { mac: mac(&format!("00:11:22:33:44:0{n}")), ap_mac: mac("02:00:00:00:00:01"), ..Default::default() };
            s.live.write().unwrap().put_client(crate::engine::ClientView { sample: Arc::new(sample), connected, first_seen: 0, last_seen: 0, assoc_start: None, tx_retry_pct: None });
        }
        let why = |m: &str| {
            let s = s.clone();
            let m = mac(m);
            async move { get(State(s), MacPath(m)).await.err().map(|ApiError(status, why)| (status.as_u16(), why)) }
        };
        assert_eq!(why("00:11:22:33:44:09").await, Some((404, "unknown client".into())));
        assert_eq!(why("00:11:22:33:44:02").await, Some((409, "the client isn't connected".into())));
        // The terminal's rules: here, not in active mode.
        let (status, refused) = why("00:11:22:33:44:01").await.unwrap();
        assert!(status == 409 && refused.starts_with("link detail needs active mode"), "{refused}");
    }

    /// The captures kept outside the repository (APCTL_TESTDATA), when there.
    #[test]
    fn real_apstats_output_is_read() {
        let Some(dir) = crate::model::tests::fixtures().map(|d| d.parent().unwrap().join("apstats-2026-12-20-u6m-8.9.6")).filter(|d| d.exists()) else { return };
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            if !name.starts_with("00") {
                continue;
            }
            // Each file starts with the AP's uptime, then apstats' output and its exit status.
            let text = std::fs::read_to_string(&path).unwrap();
            let out = text.split_once('\n').unwrap().1;
            let link = parse(out).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(link.vap, "wifi0ap0", "{name}");
            assert!(!link.tx_rates.is_empty() && !link.rx_rates.is_empty() && link.chains.len() == 2, "{name}: {link:?}");
            assert!(link.tx_mpdu_tried.is_some() && link.tx_mpdu_retries.is_some() && link.width == Some(20), "{name}");
        }
    }
}
