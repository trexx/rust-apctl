//! Diffs `system_cfg` / `mgmt_cfg` blobs, which are newline-separated `key=value` lines.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::fmt::Write;

use serde_json::{Value, json};

/// The `(key, value)` lines of `cfg`, borrowed from it, sorted by key. A key can repeat;
/// its values stay in order (the sort is stable). A value keeps its trailing blanks,
/// as the AP reads them (an SSID `Home ` is not `Home`).
fn parse(cfg: &str) -> Vec<(&str, &str)> {
    let mut lines: Vec<(&str, &str)> = cfg
        .lines()
        .filter(|line| !line.trim_end().is_empty() && !line.starts_with('#'))
        .map(|line| line.split_once('=').unwrap_or((line, "")))
        .collect();
    lines.sort_by_key(|&(k, _)| k);
    lines
}

/// Each key of sorted lines, with its lines.
fn by_key<'a, 'l>(lines: &'l [(&'a str, &'a str)]) -> impl Iterator<Item = (&'a str, &'l [(&'a str, &'a str)])> {
    lines.chunk_by(|a, b| a.0 == b.0).map(|run| (run[0].0, run))
}

/// What changed between two configs, borrowed from them. A key's value is its line's
/// value, or the values of a repeated key joined with ` | `. Each list is in key order.
#[derive(Debug, Default, PartialEq)]
pub struct Diff<'a> {
    pub added: Vec<(&'a str, Cow<'a, str>)>,
    pub removed: Vec<(&'a str, Cow<'a, str>)>,
    pub changed: Vec<(&'a str, Cow<'a, str>, Cow<'a, str>)>,
}

impl Diff<'_> {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }

    /// How many keys were added, removed and changed.
    pub(crate) fn counts(&self) -> [usize; 3] {
        [self.added.len(), self.removed.len(), self.changed.len()]
    }

    /// The counts and the lines as data, as config history and previews show a change:
    /// `{"added", "removed", "changed", "changes"}`, where `changes` is
    /// `[{"op": "+"|"-"|"~", "key", "old"?, "new"?}]` in key order (`old` on `-` and `~`,
    /// `new` on `+` and `~`), with secret-looking keys' values redacted as [`Diff::render`] does.
    pub fn summary(&self) -> Value {
        let [added, removed, changed] = self.counts();
        let show = |k: &str, v: &str| -> Value { if is_secret(k) { json!("<redacted>") } else { json!(v) } };
        let changes: Vec<Value> = self
            .lines()
            .map(|line| match line {
                Line::Added(k, v) => json!({ "op": "+", "key": k, "new": show(k, v) }),
                Line::Removed(k, v) => json!({ "op": "-", "key": k, "old": show(k, v) }),
                Line::Changed(k, old, new) => json!({ "op": "~", "key": k, "old": show(k, old), "new": show(k, new) }),
            })
            .collect();
        json!({ "added": added, "removed": removed, "changed": changed, "changes": changes })
    }

    /// Every added, removed and changed key, sorted by key.
    fn lines(&self) -> impl Iterator<Item = Line<'_>> {
        // Each list is in key order (`diff` builds them from sorted maps) and a key is
        // in only one of them, so merging them sorts the lines.
        let (mut added, mut removed, mut changed) = (self.added.iter().peekable(), self.removed.iter().peekable(), self.changed.iter().peekable());
        std::iter::from_fn(move || {
            let next = [added.peek().map(|a| a.0), removed.peek().map(|r| r.0), changed.peek().map(|c| c.0)];
            let first = next.into_iter().flatten().min()?;
            Some(if next[0] == Some(first) {
                let (k, v) = added.next()?;
                Line::Added(k, v)
            } else if next[1] == Some(first) {
                let (k, v) = removed.next()?;
                Line::Removed(k, v)
            } else {
                let (k, old, new) = changed.next()?;
                Line::Changed(k, old, new)
            })
        })
    }

    /// Renders the diff with `+`, `-` and `~` markers, one key per line, sorted by key.
    /// With `redact`, values of secret-looking keys are masked.
    pub fn render(&self, indent: &str, redact: bool) -> String {
        fn show<'v>(redact: bool, k: &str, v: &'v str) -> &'v str {
            if redact && is_secret(k) { "<redacted>" } else { v }
        }
        let mut out = String::new();
        for line in self.lines() {
            let _ = match line {
                Line::Added(k, v) => writeln!(out, "{indent}+ {k}={}", show(redact, k, v)),
                Line::Removed(k, v) => writeln!(out, "{indent}- {k}={}", show(redact, k, v)),
                Line::Changed(k, old, new) => writeln!(out, "{indent}~ {k}: {} -> {}", show(redact, k, old), show(redact, k, new)),
            };
        }
        out
    }
}

/// One key of a [`Diff`], with its values.
enum Line<'d> {
    Added(&'d str, &'d str),
    Removed(&'d str, &'d str),
    Changed(&'d str, &'d str, &'d str),
}

/// Where in a key one of [`SECRET_PARTS`] makes it a secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum At {
    /// At the start of any of its dot-separated segments.
    SegmentStart,
    /// As its whole last segment.
    Last,
    /// At the end of its last segment.
    LastEnd,
    /// Anywhere.
    Anywhere,
}

/// What makes a key a secret, case aside. Every one holds its part
/// somewhere, so text with none of the parts in it holds no secret's key.
/// `x_` marks secret fields in the controller's database, but only as a
/// prefix (`max_txpower` must stay visible).
pub const SECRET_PARTS: [(At, &str); 12] = [
    (At::SegmentStart, "x_"),
    (At::Last, "key"),
    (At::LastEnd, "_key"),
    (At::Last, "community"),
    (At::Anywhere, "psk"),
    (At::Anywhere, "passphrase"),
    (At::Anywhere, "secret"),
    (At::Anywhere, "authkey"),
    (At::Anywhere, "password"),
    (At::Anywhere, "passwd"),
    (At::Anywhere, "syslog_key"),
    (At::Anywhere, "sae_"),
];

/// Keys whose values are credentials (PSKs, RADIUS secrets, authkeys, passwords,
/// the SNMP community).
pub fn is_secret(key: &str) -> bool {
    // Case-insensitive, without lowercasing a copy of every key.
    let starts = |s: &str, p: &str| s.len() >= p.len() && s.as_bytes()[..p.len()].eq_ignore_ascii_case(p.as_bytes());
    let ends = |s: &str, p: &str| s.len() >= p.len() && s.as_bytes()[s.len() - p.len()..].eq_ignore_ascii_case(p.as_bytes());
    let contains = |s: &str, p: &str| s.as_bytes().windows(p.len()).any(|w| w.eq_ignore_ascii_case(p.as_bytes()));
    let last = key.rsplit('.').next().unwrap_or("");
    SECRET_PARTS.iter().any(|&(at, p)| match at {
        At::SegmentStart => key.split('.').any(|seg| starts(seg, p)),
        At::Last => last.eq_ignore_ascii_case(p),
        At::LastEnd => ends(last, p),
        At::Anywhere => contains(key, p),
    })
}

/// Masks secret values in a whole `key=value` blob.
pub fn redact(cfg: &str) -> String {
    let mut out = String::with_capacity(cfg.len());
    for (i, l) in cfg.lines().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        match l.split_once('=') {
            Some((k, _)) if is_secret(k) => {
                out.push_str(k);
                out.push_str("=<redacted>");
            }
            _ => out.push_str(l),
        }
    }
    out
}

pub fn diff<'a>(old: &'a str, new: &'a str) -> Diff<'a> {
    let (old, new) = (parse(old), parse(new));
    let mut d = Diff::default();
    let join = |v: &[(&'a str, &'a str)]| -> Cow<'a, str> {
        match v {
            [(_, one)] => Cow::Borrowed(*one),
            _ => Cow::Owned(v.iter().map(|(_, v)| *v).collect::<Vec<_>>().join(" | ")),
        }
    };
    // Both are sorted by key: walk them side by side.
    let (mut old, mut new) = (by_key(&old).peekable(), by_key(&new).peekable());
    loop {
        let order = match (old.peek(), new.peek()) {
            (None, None) => break,
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (Some((o, _)), Some((n, _))) => o.cmp(n),
        };
        match order {
            Ordering::Less => {
                let (k, ov) = old.next().unwrap();
                d.removed.push((k, join(ov)));
            }
            Ordering::Greater => {
                let (k, nv) = new.next().unwrap();
                d.added.push((k, join(nv)));
            }
            Ordering::Equal => {
                let ((k, ov), (_, nv)) = (old.next().unwrap(), new.next().unwrap());
                if !ov.iter().map(|(_, v)| v).eq(nv.iter().map(|(_, v)| v)) {
                    d.changed.push((k, join(ov), join(nv)));
                }
            }
        }
    }
    d
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diffs_by_key() {
        let old = "aaa.1.ssid=Home\nwireless.1.security=wpa2\nradio.1.channel=36\n";
        let new = "aaa.1.ssid=Home\nwireless.1.security=wpa3\nwireless.2.ssid=Test\n";
        let d = diff(old, new);
        assert_eq!(d.added, vec![("wireless.2.ssid", "Test".into())]);
        assert_eq!(d.removed, vec![("radio.1.channel", "36".into())]);
        assert_eq!(d.changed, vec![("wireless.1.security", "wpa2".into(), "wpa3".into())]);
        assert!(diff(old, old).is_empty());
        assert!(matches!(d.added[0].1, Cow::Borrowed(_)), "single values are borrowed");
        let repeated = diff("a=1\n", "a=1\na=2\n");
        assert_eq!(repeated.changed, vec![("a", "1".into(), Cow::Owned::<str>("1 | 2".into()))]);
        assert!(diff("a=1\nb=x\n# note\na=2\n", "b=x\na=1\n\na=2\n").is_empty(), "a repeated key's values in order, wherever they are");
        assert_eq!(diff("a=2\na=1\nc\n", "a=1\na=2\nc=\n").changed, vec![("a", "2 | 1".into(), "1 | 2".into())]);
        assert_eq!(diff("aaa.1.ssid=Home \nb=1\t\n", "aaa.1.ssid=Home\r\n  \nb=1\n").changed, vec![("aaa.1.ssid", "Home ".into(), "Home".into()), ("b", "1\t".into(), "1".into())], "trailing blanks are part of a value");
        assert_eq!(d.counts(), [1, 1, 1]);
        assert_eq!(
            diff("x.psk=a", "x.psk=b").summary(),
            json!({ "added": 0, "removed": 0, "changed": 1, "changes": [{ "op": "~", "key": "x.psk", "old": "<redacted>", "new": "<redacted>" }] })
        );
        // The values as data: one side holding " -> " stays on its side.
        let renamed = diff("aaa.1.ssid=Home -> Up\nb=1\nc.key=k\n", "aaa.1.ssid=Attic\nc.key=j\nd=\n");
        assert_eq!(renamed.summary()["changes"], json!([
            { "op": "~", "key": "aaa.1.ssid", "old": "Home -> Up", "new": "Attic" },
            { "op": "-", "key": "b", "old": "1" },
            { "op": "~", "key": "c.key", "old": "<redacted>", "new": "<redacted>" },
            { "op": "+", "key": "d", "new": "" },
        ]));
        assert_eq!(renamed.render("", true), "~ aaa.1.ssid: Home -> Up -> Attic\n- b=1\n~ c.key: <redacted> -> <redacted>\n+ d=\n");
        assert_eq!(d.render("  ", false), "  - radio.1.channel=36\n  ~ wireless.1.security: wpa2 -> wpa3\n  + wireless.2.ssid=Test\n");
        let secret = diff("aaa.1.wpa.psk=old", "aaa.1.wpa.psk=new").render("", true);
        assert_eq!(secret, "~ aaa.1.wpa.psk: <redacted> -> <redacted>\n");
        assert_eq!(redact("a=1\nmgmt.authkey=abc"), "a=1\nmgmt.authkey=<redacted>");
        assert!(!is_secret("radio.1.max_txpower"));
        assert!(is_secret("x_passphrase"));
        assert!(is_secret("aaa.3.iapp_key") && is_secret("unifi.key"));
        assert!(!is_secret("aaa.3.wpa.key.1.mgmt"));
        assert!(is_secret("snmp.community") && is_secret("community"));
        assert!(is_secret("X_Passphrase") && is_secret("aaa.1.WPA.PSK") && is_secret("Unifi.KEY") && is_secret("a.b_KEY") && is_secret("SNMP.Community"));
        assert!(!is_secret("") && !is_secret("radio.1.ht") && !is_secret("aaa.1.x") && !is_secret("max_x_power"));
        assert_eq!(redact("a=1\n\nb\nc.psk=x=y\n"), "a=1\n\nb\nc.psk=<redacted>");
        assert_eq!(redact("snmp.status=enabled\nsnmp.community=public"), "snmp.status=enabled\nsnmp.community=<redacted>");
    }
}

/// Replays the labelled config pushes captured from real APs (sanitised) and
/// checks that each step's diff is exactly what was observed.
#[cfg(test)]
mod capture_fixtures {
    use super::*;
    use crate::capture::sample::{EXPECTED_PUSHES, check_expectation, fixtures, load, manifest};
    use std::collections::HashMap;

    fn system_cfg(file: &str) -> String {
        let v = load(file);
        assert_eq!(v["_type"], "setparam", "{file}");
        v["system_cfg"].as_str().unwrap().to_string()
    }

    /// `render` as it was before it merged the lists: every line formatted, then sorted.
    fn render_by_sorting(d: &Diff, indent: &str) -> String {
        let show = |k: &str, v: &str| (if is_secret(k) { "<redacted>" } else { v }).to_string();
        let mut lines: Vec<(&str, String)> = Vec::new();
        lines.extend(d.added.iter().map(|(k, v)| (*k, format!("{indent}+ {k}={}", show(k, v)))));
        lines.extend(d.removed.iter().map(|(k, v)| (*k, format!("{indent}- {k}={}", show(k, v)))));
        lines.extend(d.changed.iter().map(|(k, old, new)| (*k, format!("{indent}~ {k}: {} -> {}", show(k, old), show(k, new)))));
        lines.sort_by(|a, b| a.0.cmp(b.0));
        lines.into_iter().map(|(_, l)| l + "\n").collect()
    }

    #[test]
    fn each_labelled_change_produces_the_observed_diff() {
        let Some(_) = fixtures() else { return };
        let mut previous: HashMap<String, String> = HashMap::new();
        let mut checked = 0;
        for step in manifest()["steps"].as_array().unwrap() {
            let label = step["label"].as_str().unwrap();
            for push in step["pushes"].as_array().unwrap() {
                let ap = push["ap"].as_str().unwrap().to_string();
                let cfg = system_cfg(push["file"].as_str().unwrap());
                if let Some(expect) = push.get("expect") {
                    let d = diff(previous.get(&ap).expect("baseline first"), &cfg);
                    check_expectation(&format!("step {} ({label}) on AP {ap}", step["step"]), expect, &d);
                    assert_eq!(d.render("  ", true), render_by_sorting(&d, "  "), "step {} on AP {ap}: the merged lists are in key order", step["step"]);
                    checked += 1;
                }
                previous.insert(ap, cfg);
            }
        }
        assert_eq!(checked, EXPECTED_PUSHES, "every push after the two baselines is checked");
    }

    #[test]
    fn wpa3_transition_duplicates_the_psk_line() {
        let Some(_) = fixtures() else { return };
        // Step 2 on AP B: section 3 is the 2.4 GHz copy of the test SSID.
        let before = system_cfg("2026-10-12T184539.445Z_000026_020000000001_reply-setparam.json");
        let after = system_cfg("2026-10-12T184900.729Z_000094_020000000001_reply-setparam.json");
        let count = |cfg: &str| cfg.lines().filter(|l| l.starts_with("aaa.3.wpa.psk=")).count();
        assert_eq!((count(&before), count(&after)), (1, 2));
        assert!(after.lines().any(|l| l == "aaa.3.wpa.key.1.mgmt=SAE"));
    }
}
