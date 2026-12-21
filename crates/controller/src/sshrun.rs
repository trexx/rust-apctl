//! Commands apctl runs on the APs for features of its own (a client's link detail), over
//! SSH: one session per AP, opened when a command needs it and closed after [`IDLE`]
//! without one, running one command at a time.
//!
//! The way in is the terminal's ([`ssh::target`]): active mode, the site's SSH on, a
//! login apctl has (its own key first) and the AP's host key known from its reports.
//! Each command checks that again, so a session is never used once the site turns SSH
//! off. A session the AP ended (a config that changes its SSH restarts the server) is
//! opened again for the next command.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use inform::Mac;
use serde_json::Value;
use tokio::time::Instant;

use crate::api::AppState;
use crate::ssh::{self, Failure, Session};

/// How long a session is kept open after its last command.
pub const IDLE: Duration = Duration::from_secs(120);
/// How long an AP that refused apctl's logins, or showed another host key, is not tried
/// again: a page asking every few seconds would log a failed login (and an event) each time.
const HOLD_OFF: Duration = Duration::from_secs(60);

/// How long a command may take: those apctl runs take well under a second, so one that
/// takes longer most likely went to an AP that is gone.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);

/// The sessions open, per AP (a clone is the same runner).
#[derive(Clone)]
pub struct Runner {
    aps: Arc<Mutex<HashMap<Mac, Arc<tokio::sync::Mutex<Slot>>>>>,
    /// [`COMMAND_TIMEOUT`] (shorter in tests).
    timeout: Duration,
    /// Whether a command a kept session ended under is sent again on a new one.
    resend: bool,
}

impl Default for Runner {
    fn default() -> Runner {
        Runner { aps: Default::default(), timeout: COMMAND_TIMEOUT, resend: true }
    }
}

#[derive(Default)]
struct Slot {
    open: Option<Open>,
    /// Whether a task closes it once idle ([`close_when_idle`]).
    watched: bool,
    /// The last refusal (host key or logins): when, to which address and host key, and why.
    refused: Option<(Instant, String, String, String)>,
}

/// A session, where it goes and when it last ran a command.
struct Open {
    session: Session,
    ip: String,
    expected: String,
    used: Instant,
}

impl Runner {
    /// Runs `cmd` on the AP and returns what it printed. `what` names the feature in a
    /// refusal ("link detail needs"). The error is for the page: why it could not run.
    pub async fn run(&self, s: &AppState, mac: Mac, what: &str, cmd: &str) -> Result<String, String> {
        self.run_if(s, mac, what, cmd, self.timeout, |_| Ok(())).await
    }

    /// The same runner (sessions and slots), sending a command once: for one that starts
    /// something on the AP that may outlive its session, which a second run would meet.
    pub fn once(&self) -> Runner {
        Runner { resend: false, ..self.clone() }
    }

    /// [`run`](Self::run), given `limit` to finish (not [`COMMAND_TIMEOUT`]: for a command
    /// with time limits of its own on the AP, which must end first), if `check` passes once
    /// the AP's slot is held and apctl may log in to it (whatever the AP started while this
    /// waited for it); else `check`'s error. What `check` gives is held until the command
    /// ends, its own page gone or not (see [`Running`]).
    pub async fn run_if<R: Running>(&self, s: &AppState, mac: Mac, what: &str, cmd: &str, limit: Duration, check: impl FnOnce(&AppState) -> Result<R, String> + Send + 'static) -> Result<String, String> {
        let (st, what) = (s.clone(), what.to_string());
        // The same sessions and slots, its own limit.
        let runner = Runner { timeout: limit, ..self.clone() };
        runner.run_on(
            s,
            mac,
            move || {
                let target = ssh::target(&st, &mac, &what)?;
                Ok((target, check(&st)?))
            },
            cmd,
        )
        .await
    }

    /// [`run`](Self::run) on the target `target` gives. It runs to its end even when the
    /// page asking goes (its request dropped): the AP's slot stays held until then, so the
    /// next command on the AP never starts beside one still running there.
    async fn run_on<R: Running>(&self, s: &AppState, mac: Mac, target: impl FnOnce() -> Result<(ssh::Target, R), String> + Send + 'static, cmd: &str) -> Result<String, String> {
        let (runner, s, cmd) = (self.clone(), s.clone(), cmd.to_string());
        tokio::spawn(async move { runner.run_held(&s, mac, target, &cmd).await }).await.unwrap_or_else(|e| Err(format!("the SSH command failed: {e}")))
    }

    /// [`run_on`](Self::run_on)'s run, with the AP's slot held.
    async fn run_held<R: Running>(&self, s: &AppState, mac: Mac, target: impl FnOnce() -> Result<(ssh::Target, R), String>, cmd: &str) -> Result<String, String> {
        let held = self.aps.lock().unwrap().entry(mac).or_default().clone();
        let mut slot = held.lock().await;
        // Checked with the slot held: a refusal closes what is open.
        let (target, mut running) = match target() {
            Ok(t) => t,
            Err(why) => {
                if let Some(open) = slot.open.take() {
                    open.session.close().await;
                }
                return Err(why);
            }
        };
        // Kept only while it goes to the same AP, as the same host, and is open.
        if let Some(open) = slot.open.take_if(|o| o.ip != target.ip || o.expected != target.expected || o.session.is_closed()) {
            open.session.close().await;
        }
        if let Some(open) = &mut slot.open {
            open.used = Instant::now();
            running.sent(true);
            match open.session.run_finished(cmd, self.timeout).await {
                Ok(out) => return Ok(out),
                // Gone before it was sent: on a new one.
                Err(Failure::Unreachable(_)) => {
                    running.sent(false);
                    if let Some(open) = slot.open.take() {
                        open.session.close().await;
                    }
                }
                // Ended under it: once more on a new one, if it may be sent again.
                Err(Failure::Cut) => {
                    if let Some(open) = slot.open.take() {
                        open.session.close().await;
                    }
                    if !self.resend {
                        return Err(Failure::Cut.to_string());
                    }
                }
                // Not kept: the next command finds out on a new one whether the AP is there.
                Err(Failure::TimedOut) => {
                    if let Some(open) = slot.open.take() {
                        open.session.close().await;
                    }
                    return Err(Failure::TimedOut.to_string());
                }
                Err(f) => return Err(f.to_string()),
            }
        }
        if let Some((at, ip, expected, why)) = &slot.refused
            && at.elapsed() < HOLD_OFF
            && *ip == target.ip
            && *expected == target.expected
        {
            return Err(why.clone());
        }
        let session = match ssh::connect(ssh::runner_config, &target.ip, target.port, &target.logins, Some(target.expected.clone())).await {
            Ok(session) => session,
            Err(f) => {
                let f = if f == Failure::HostKey { ssh::host_key_mismatch(s, mac, &target.ip).await } else { f };
                if matches!(f, Failure::HostKey | Failure::Login) {
                    slot.refused = Some((Instant::now(), target.ip, target.expected, f.to_string()));
                }
                return Err(f.to_string());
            }
        };
        slot.refused = None;
        running.sent(true);
        let out = session.run_finished(cmd, self.timeout).await;
        // Not kept: a session that timed out or ended (under the command, or before it).
        if let Err(f @ (Failure::TimedOut | Failure::Unreachable(_) | Failure::Cut)) = out {
            if matches!(f, Failure::Unreachable(_)) {
                running.sent(false);
            }
            session.close().await;
            return Err(f.to_string());
        }
        let out = out.map_err(|f| f.to_string());
        slot.open = Some(Open { session, ip: target.ip, expected: target.expected, used: Instant::now() });
        if !slot.watched {
            slot.watched = true;
            tokio::spawn(close_when_idle(held.clone()));
        }
        out
    }

    /// Whether a session to the AP is open.
    #[cfg(test)]
    async fn is_open(&self, mac: &Mac) -> bool {
        let Some(slot) = self.aps.lock().unwrap().get(mac).cloned() else { return false };
        slot.lock().await.open.is_some()
    }
}

/// What a command's check gives: held until the command ends (dropped then, with the AP's
/// slot), and told when the command is sent to the AP, which it may not be (a session that
/// can't be opened).
pub trait Running: Send + 'static {
    /// The command is being sent (`true`, again on a new session if the kept one had
    /// ended), or turned out not to be (`false`: the session was gone before it).
    fn sent(&mut self, _yes: bool) {}
}

impl Running for () {}

/// The last answer of each read (by key), shared by the pages asking for it: one asked
/// within its freshness of the last gets that one, so several pages cost the AP one run.
/// A failure is shared likewise: pages waiting on an AP that doesn't answer wait for one
/// run, not each for its own in turn.
pub struct Shared<K> {
    reads: Mutex<HashMap<K, Arc<tokio::sync::Mutex<Option<Answer>>>>>,
}

/// A read's answer, and when it was read.
type Answer = (Instant, Result<Value, String>);

impl<K> Default for Shared<K> {
    fn default() -> Shared<K> {
        Shared { reads: Default::default() }
    }
}

/// How long a read's answer is kept with no page asking for it.
const KEPT: Duration = Duration::from_secs(60);

impl<K: Eq + std::hash::Hash + Clone> Shared<K> {
    /// The answer for `key`: the last one if newer than `fresh`, else `read`'s (waiting for
    /// one under way for the same key, then taking it).
    pub async fn get<F: Future<Output = Result<Value, String>>>(&self, key: K, fresh: Duration, read: impl FnOnce() -> F) -> Result<Value, String> {
        let slot = {
            let mut reads = self.reads.lock().unwrap();
            // Those no page asked for in a while go (one being read is held elsewhere too).
            reads.retain(|k, r| *k == key || Arc::strong_count(r) > 1 || r.try_lock().is_ok_and(|r| r.as_ref().is_some_and(|(at, _)| at.elapsed() < KEPT)));
            reads.entry(key).or_default().clone()
        };
        let mut last = slot.lock().await;
        if let Some((at, answer)) = last.as_ref()
            && at.elapsed() < fresh
        {
            return answer.clone();
        }
        let answer = read().await;
        *last = Some((Instant::now(), answer.clone()));
        answer
    }
}

/// Closes the slot's session once it has run nothing for [`IDLE`], or ends when it is gone.
async fn close_when_idle(slot: Arc<tokio::sync::Mutex<Slot>>) {
    loop {
        let due = {
            let mut held = slot.lock().await;
            match &held.open {
                Some(open) => open.used + IDLE,
                None => {
                    held.watched = false;
                    return;
                }
            }
        };
        tokio::time::sleep_until(due).await;
        let mut held = slot.lock().await;
        if held.open.as_ref().is_some_and(|o| o.used + IDLE <= Instant::now()) {
            held.watched = false;
            if let Some(open) = held.open.take() {
                open.session.close().await;
            }
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::tests::{ed25519_key, serve_counting};
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn target(port: u16, user: &str) -> Result<(ssh::Target, ()), String> {
        let expected = ed25519_key().public_key().fingerprint(russh::keys::HashAlg::Sha256).to_string();
        Ok((ssh::Target { ip: "127.0.0.1".into(), port, expected, logins: vec![ssh::Login::Password(user.into(), "pw".into())] }, ()))
    }

    #[tokio::test]
    async fn commands_share_one_session_per_ap_until_it_idles_or_ssh_is_refused() {
        let (s, _rx, _dir) = crate::api::tests::state();
        let (port, connections) = serve_counting(vec![ed25519_key()], None).await;
        let (runner, mac): (Runner, Mac) = (Runner::default(), "02:00:00:00:00:01".parse().unwrap());
        for _ in 0..3 {
            assert_eq!(runner.run_on(&s, mac, move || target(port, "runs"), "apstats -s -m x").await.unwrap(), "ran apstats -s -m x");
        }
        assert_eq!(connections.load(Ordering::Relaxed), 1, "one session");
        // The site turning SSH off: refused, and the session closed.
        assert_eq!(runner.run_on(&s, mac, || Err::<(ssh::Target, ()), _>("SSH to the APs is off".into()), "x").await.unwrap_err(), "SSH to the APs is off");
        assert!(!runner.is_open(&mac).await);
        runner.run_on(&s, mac, move || target(port, "runs"), "x").await.unwrap();
        assert_eq!(connections.load(Ordering::Relaxed), 2, "a new one");
        // Idle for long enough: closed.
        tokio::time::pause();
        tokio::time::advance(IDLE + Duration::from_secs(1)).await;
        tokio::time::resume();
        for _ in 0..50 {
            if !runner.is_open(&mac).await {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!runner.is_open(&mac).await, "closed when idle");
    }

    #[tokio::test]
    async fn a_session_the_ap_ended_is_opened_again() {
        let (s, _rx, _dir) = crate::api::tests::state();
        let (port, connections) = serve_counting(vec![ed25519_key()], None).await;
        let (runner, mac): (Runner, Mac) = (Runner::default(), "02:00:00:00:00:01".parse().unwrap());
        // Each command is followed by the AP ending the session: the next runs on a new one.
        for n in 1..=3 {
            assert_eq!(runner.run_on(&s, mac, move || target(port, "drops"), "x").await.unwrap(), "ran x");
            assert_eq!(connections.load(Ordering::Relaxed), n);
        }
        // A login the AP refuses: not tried again for a while.
        let (strict, tries) = serve_counting(vec![ed25519_key()], Some(ed25519_key().public_key().clone())).await;
        let other: Mac = "02:00:00:00:00:02".parse().unwrap();
        for _ in 0..3 {
            let refused = runner.run_on(&s, other, move || target(strict, "runs"), "x").await.unwrap_err();
            assert!(refused.contains("refused the logins"), "{refused}");
        }
        assert_eq!(tries.load(Ordering::Relaxed), 1, "held off");
        // A command that doesn't finish: its session isn't kept.
        let quick = Runner { timeout: Duration::from_millis(300), ..Runner::default() };
        let hung = quick.run_on(&s, mac, move || target(port, "hangs"), "x").await.unwrap_err();
        assert!(hung.contains("in time"), "{hung}");
        assert!(!quick.is_open(&mac).await);
        quick.run_on(&s, mac, move || target(port, "runs"), "x").await.unwrap();
        assert!(quick.is_open(&mac).await);
        assert!(quick.run_on(&s, mac, move || target(port, "runs"), "hang").await.unwrap_err().contains("in time"), "on a kept session too");
        assert!(!quick.is_open(&mac).await);
        // Output cut short: not a result (and on a kept session, tried once more on a new one).
        let cut = runner.run_on(&s, mac, move || target(port, "cuts"), "x").await.unwrap_err();
        assert!(cut.contains("ended before the command did"), "{cut}");
        // A command the AP refuses is the command's error, run once.
        let refused = runner.run_on(&s, mac, move || target(port, "refuses"), "x").await.unwrap_err();
        assert!(refused.contains("refused"), "{refused}");
    }

    #[tokio::test]
    async fn a_command_sent_once_is_not_sent_again_when_its_session_ends_under_it() {
        let (s, _rx, _dir) = crate::api::tests::state();
        let (port, connections) = serve_counting(vec![ed25519_key()], None).await;
        let (runner, mac): (Runner, Mac) = (Runner::default(), "02:00:00:00:00:01".parse().unwrap());
        // A kept session, which the next command's ends under it.
        runner.run_on(&s, mac, move || target(port, "runs"), "x").await.unwrap();
        let cut = runner.once().run_on(&s, mac, move || target(port, "runs"), "cut").await.unwrap_err();
        assert!(cut.contains("ended before the command did"), "{cut}");
        assert_eq!(connections.load(Ordering::Relaxed), 1, "not sent again");
        // Sent again by default, on a new session.
        runner.run_on(&s, mac, move || target(port, "runs"), "x").await.unwrap();
        runner.run_on(&s, mac, move || target(port, "runs"), "cut").await.unwrap_err();
        assert_eq!(connections.load(Ordering::Relaxed), 3);
    }

    #[tokio::test]
    async fn a_command_a_gone_session_never_took_is_sent_on_a_new_one_even_once() {
        let (s, _rx, _dir) = crate::api::tests::state();
        let (port, connections) = serve_counting(vec![ed25519_key()], None).await;
        let mac: Mac = "02:00:00:00:00:01".parse().unwrap();
        let once = Runner::default().once();
        let notes = Arc::new(std::sync::Mutex::new(Vec::new()));
        // A kept session that opens no second channel, as one the AP has dropped.
        once.run_on(&s, mac, move || target(port, "one-channel"), "x").await.unwrap();
        let n = notes.clone();
        assert_eq!(once.run_on(&s, mac, move || Ok((target(port, "one-channel")?.0, Noted(n))), "y").await.unwrap(), "ran y");
        assert_eq!(connections.load(Ordering::Relaxed), 2, "on a new session");
        assert_eq!(*notes.lock().unwrap(), ["start", "unsent", "start", "end"]);
    }

    #[tokio::test]
    async fn a_command_whose_caller_goes_runs_to_its_end_before_the_next() {
        let (s, _rx, _dir) = crate::api::tests::state();
        let (port, _) = serve_counting(vec![ed25519_key()], None).await;
        let quick = Runner { timeout: Duration::from_millis(400), ..Runner::default() };
        let mac: Mac = "02:00:00:00:00:01".parse().unwrap();
        let started = Instant::now();
        // The page asking goes 50 ms in, the command still running on the AP.
        let gone = tokio::time::timeout(Duration::from_millis(50), quick.run_on(&s, mac, move || target(port, "hangs"), "x")).await;
        assert!(gone.is_err());
        // The next waits for it to end (here: its time limit).
        assert_eq!(quick.run_on(&s, mac, move || target(port, "runs"), "y").await.unwrap(), "ran y");
        assert!(started.elapsed() >= Duration::from_millis(400), "{:?}", started.elapsed());
    }

    #[tokio::test]
    async fn a_command_runs_only_if_its_check_passes_once_apctl_may_log_in() {
        let (s, _rx, _dir) = crate::api::tests::state();
        let (runner, mac): (Runner, Mac) = (Runner::default(), "02:00:00:00:00:01".parse().unwrap());
        // The site's own checks first (the test state is in shadow mode): the command's
        // check isn't asked.
        let shadow = runner.run_if(&s, mac, "x needs", "y", COMMAND_TIMEOUT, |_| -> Result<(), String> { panic!("checked") }).await.unwrap_err();
        assert!(shadow.starts_with("x needs active mode"), "{shadow}");
        // Refused by the check: nothing sent.
        let (port, connections) = serve_counting(vec![ed25519_key()], None).await;
        let refused = runner.run_on(&s, mac, move || target(port, "runs").and(Err::<(ssh::Target, ()), _>("the AP is scanning".into())), "y").await;
        assert_eq!(refused, Err("the AP is scanning".into()));
        assert_eq!(connections.load(Ordering::SeqCst), 0);
    }

    /// Notes when it is sent (or found not to be) and when it is dropped.
    struct Noted(Arc<std::sync::Mutex<Vec<&'static str>>>);
    impl Running for Noted {
        fn sent(&mut self, yes: bool) {
            self.0.lock().unwrap().push(if yes { "start" } else { "unsent" });
        }
    }
    impl Drop for Noted {
        fn drop(&mut self) {
            self.0.lock().unwrap().push("end");
        }
    }

    #[tokio::test]
    async fn what_a_check_gives_is_told_when_its_command_is_sent_and_held_until_it_ends() {
        let (s, _rx, _dir) = crate::api::tests::state();
        let (port, _) = serve_counting(vec![ed25519_key()], None).await;
        let quick = Runner { timeout: Duration::from_millis(300), ..Runner::default() };
        let mac: Mac = "02:00:00:00:00:01".parse().unwrap();
        let notes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let n = notes.clone();
        quick.run_on(&s, mac, move || Ok((target(port, "runs")?.0, Noted(n))), "x").await.unwrap();
        assert_eq!(*notes.lock().unwrap(), ["start", "end"]);
        // A session that can't be opened (nothing listening): never sent.
        notes.lock().unwrap().clear();
        let n = notes.clone();
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let away: Mac = "02:00:00:00:00:03".parse().unwrap();
        quick.run_on(&s, away, move || Ok((target(closed, "runs")?.0, Noted(n))), "x").await.unwrap_err();
        assert_eq!(*notes.lock().unwrap(), ["end"]);
        // Its page gone, still held until the command ends.
        notes.lock().unwrap().clear();
        let n = notes.clone();
        let other: Mac = "02:00:00:00:00:02".parse().unwrap();
        let gone = tokio::time::timeout(Duration::from_millis(50), quick.run_on(&s, other, move || Ok((target(port, "hangs")?.0, Noted(n))), "x")).await;
        assert!(gone.is_err());
        let notes_now = || notes.lock().unwrap().clone();
        let sent = Instant::now();
        while notes_now().is_empty() && sent.elapsed() < Duration::from_secs(5) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(notes_now(), ["start"], "sent, and still running");
        let ends = Instant::now() + Duration::from_secs(5);
        while notes_now().len() < 2 && Instant::now() < ends {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(notes_now(), ["start", "end"], "dropped once it timed out");
    }

    #[tokio::test]
    async fn pages_waiting_on_one_read_share_its_answer_a_failure_too() {
        let shared = Shared::<u8>::default();
        let runs = AtomicUsize::new(0);
        let read = |answer: Result<Value, String>| {
            let runs = &runs;
            move || async move {
                runs.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(50)).await;
                answer
            }
        };
        let fresh = Duration::from_secs(1);
        let failed = || Err::<Value, String>("the AP didn't finish the command in time".into());
        let (a, b) = tokio::join!(shared.get(1, fresh, read(failed())), shared.get(1, fresh, read(failed())));
        assert_eq!((a, b), (failed(), failed()));
        assert_eq!(runs.load(Ordering::SeqCst), 1, "the second waited for the first's run");
        // Another key is its own read; once not fresh, read again.
        assert_eq!(shared.get(2, fresh, read(Ok(json!(2)))).await, Ok(json!(2)));
        assert_eq!(shared.get(1, Duration::ZERO, read(Ok(json!(1)))).await, Ok(json!(1)));
        assert_eq!(runs.load(Ordering::SeqCst), 3);
    }
}
