//! apctl (working title): a controller for Ubiquiti access points.
//!
//! It runs in one of two modes. In active mode (the default) it answers the APs'
//! informs, pushes their config, answers STUN and adopts APs over SSH; in shadow
//! mode (`--shadow`, `--shadow-cmd`) it learns everything from a capture of another
//! controller's traffic and never talks to the APs itself.

mod actions;
mod adopt;
mod active;
mod alerts;
mod api;
mod auth;
mod backup;
mod capture_tls;
mod channelai;
mod channelplan;
mod clock;
mod connections;
mod dryrun;
mod engine;
mod firmware;
mod fullscan;
mod insights;
mod linkdetail;
mod logevents;
mod model;
mod newsite;
mod packetcap;
mod ratelimit;
mod refused;
mod series;
mod serving;
mod settings;
mod shadow;
mod site;
mod ssh;
mod spectral;
mod sshrun;
mod stun;
mod store;
mod syslog;
mod terminal;
mod threats;
mod unf;
mod usergroups;
mod vendor;
mod web;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use axum::serve::ListenerExt;
use clap::{Parser, Subcommand};
use tokio::sync::{broadcast, mpsc};
use tracing_subscriber::EnvFilter;
use wire::keys::KeyStore;

use engine::{Engine, Input, SharedLive};

/// The controller version rendered configs claim by default (`--emulate-version`).
const EMULATE_VERSION: &str = "10.6.106";

#[derive(Parser)]
#[command(version, about = "Controller for UniFi access points")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the controller.
    Serve(Box<ServeArgs>),
    /// Read a password from stdin and print its Argon2id hash for the users file.
    HashPassword,
    /// Print the config apctl would generate for one AP (for debugging the generator).
    DebugRender {
        /// Settings: a `.unf` backup of the UniFi Network Application, or a JSON snapshot.
        #[arg(long)]
        state: PathBuf,
        /// The AP's latest inform payload as JSON (e.g. from `informdump pcap --save`).
        #[arg(long)]
        inform: PathBuf,
        #[arg(long)]
        mac: String,
        #[arg(long, default_value = "0000000000000000")]
        cfgversion: String,
    },
    /// Decode AP syslog datagrams in a pcap file by trying each known syslog key.
    DebugSyslog {
        pcap: String,
        #[arg(long)]
        keys: String,
        #[arg(long, default_value = "5514")]
        port: u16,
    },
}

#[derive(clap::Args)]
struct ServeArgs {
    /// Directory for config.db, metrics.db and logs.db.
    #[arg(long, env = "APCTL_DATA_DIR", default_value = "data")]
    pub data_dir: PathBuf,
    /// Device keys: a `.unf` backup of the UniFi Network Application, a settings
    /// snapshot (JSON) or a MAC->key JSON map. Shadow mode reads informs with them;
    /// active mode takes each AP's from the imported settings, and these only for an
    /// AP whose record has none.
    #[arg(long, env = "APCTL_KEYS")]
    pub keys: Option<String>,
    /// Shadow mode: pcap stream to read ("-" for stdin, or a file/FIFO path).
    #[arg(long, env = "APCTL_SHADOW", conflicts_with = "shadow_cmd")]
    pub shadow: Option<String>,
    /// Shadow mode: command whose stdout is a pcap stream (restarted if it exits).
    #[arg(long, env = "APCTL_SHADOW_CMD")]
    pub shadow_cmd: Option<String>,
    /// Inform port(s) in the capture, comma-separated or repeated.
    #[arg(long = "inform-port", env = "APCTL_INFORM_PORT", default_value = "8080", value_delimiter = ',')]
    pub inform_ports: Vec<u16>,
    /// Address for the web UI and API.
    #[arg(long, env = "APCTL_LISTEN", default_value = "127.0.0.1:8090")]
    pub listen: SocketAddr,
    /// UDP address to receive AP syslog on; in active mode 0.0.0.0:5514 unless this
    /// says otherwise (then, if that port is taken, apctl runs without). Shadow mode also picks syslog sent to the other controller (on
    /// its port, 5514) out of the capture.
    #[arg(long, env = "APCTL_SYSLOG_LISTEN")]
    pub syslog_listen: Option<SocketAddr>,
    /// File of the account, one `username:argon2-hash` line (see `apctl hash-password`),
    /// kept by hand. Without it apctl keeps its own account, made in the web UI with the
    /// setup code it prints at the start.
    #[arg(long, env = "APCTL_USERS_FILE")]
    pub users_file: Option<PathBuf>,
    /// No account and no login: anyone who reaches the web UI sees everything but
    /// the secrets (Wi-Fi passphrases, backups, terminals), and can change nothing.
    #[arg(long, env = "APCTL_NO_LOGIN")]
    pub no_login: bool,
    /// Controller version to emulate in rendered configs (`unifi.version`). The dry run
    /// compares with the existing controller, so this should match its version.
    #[arg(long, env = "APCTL_EMULATE_VERSION", default_value = EMULATE_VERSION)]
    pub emulate_version: String,
    /// Active mode: answer the APs' informs and push config. The default unless a
    /// shadow source is given; `--active=false` (`APCTL_ACTIVE=false`) starts
    /// neither mode, only the UI over what is stored. `--active` cannot be combined
    /// with shadow mode.
    #[arg(long, env = "APCTL_ACTIVE", num_args = 0..=1, require_equals = true, default_missing_value = "true", value_parser = clap::builder::BoolishValueParser::new())]
    pub active: Option<bool>,
    /// IEEE MAC prefix registry (oui.csv) for manufacturer names; optional.
    #[arg(long, env = "APCTL_OUI_FILE", default_value = "/usr/share/apctl/oui.csv")]
    pub oui_file: PathBuf,
    /// Where to receive informs in active mode.
    #[arg(long, env = "APCTL_INFORM_LISTEN", default_value = "0.0.0.0:8080")]
    pub inform_listen: SocketAddr,
    /// Active mode: the URL APs adopted over SSH are told to inform to
    /// (http://host[:port]/inform, e.g. http://unifi.example:8080/inform). Configs
    /// name its host and port only for an AP whose record has no inform URL: a
    /// managed AP keeps its record's, as with the official controller. Defaults to
    /// the one the managed APs use.
    #[arg(long, env = "APCTL_INFORM_URL")]
    pub inform_url: Option<String>,
    /// Where to answer STUN in active mode (the APs' `stun_url`; also used to
    /// ask APs to inform right away).
    #[arg(long, env = "APCTL_STUN_LISTEN", default_value = "0.0.0.0:3478")]
    pub stun_listen: SocketAddr,
    /// File holding the 64-hex-character key that encrypts backups (e.g. from a
    /// SealedSecret). Without it backups are written unencrypted.
    #[arg(long, env = "APCTL_BACKUP_KEY")]
    pub backup_key: Option<PathBuf>,
    /// Reverse proxies in front of apctl, as comma-separated addresses or CIDR
    /// ranges (e.g. 10.42.0.0/16). Only on connections from these are
    /// X-Forwarded-For (the login throttle, AP addresses), X-Forwarded-Host (the
    /// origin check of the live socket and terminals) and X-Forwarded-Proto (the
    /// session cookie's Secure flag) believed; by default they are ignored.
    #[arg(long, env = "APCTL_TRUSTED_PROXIES", value_delimiter = ',')]
    pub trusted_proxies: Vec<String>,
}

impl ServeArgs {
    /// What the arguments rule out between them. Active and shadow mode, and a users
    /// file and no login, are checked here, on the parsed values, not by clap: to clap
    /// a flag set in the environment is given whatever its value, so `APCTL_ACTIVE=false`
    /// beside a shadow source, or `APCTL_NO_LOGIN=false` beside a users file, would be
    /// refused.
    fn check(&self) -> Result<()> {
        anyhow::ensure!(!(self.active == Some(true) && self.shadowing()), "--active cannot be combined with shadow mode (--shadow, --shadow-cmd)");
        anyhow::ensure!(!(self.no_login && self.users_file.is_some()), "--users-file cannot be combined with --no-login");
        Ok(())
    }

    fn shadowing(&self) -> bool {
        self.shadow.is_some() || self.shadow_cmd.is_some()
    }

    /// Whether apctl is the active controller: as `--active` says, else unless it shadows.
    fn is_active(&self) -> bool {
        self.active.unwrap_or(!self.shadowing())
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();
    match Cli::parse().cmd {
        Cmd::Serve(args) => {
            // Ended here, as returning from main would wait for every blocking task still
            // running (a firmware feed fetch, a backup), past what `finish` stored.
            let status = serve(*args).await.unwrap_or_else(|e| {
                eprintln!("Error: {e:?}");
                1
            });
            std::process::exit(status.into())
        }
        Cmd::HashPassword => {
            let mut line = String::new();
            std::io::stdin().read_line(&mut line)?;
            let password = line.trim_end_matches(['\n', '\r']);
            anyhow::ensure!(password.chars().count() >= 8, "use a password of at least 8 characters");
            println!("{}", auth::hash_password(password)?);
            Ok(())
        }
        Cmd::DebugSyslog { pcap, keys, port } => debug_syslog(&pcap, &keys, port),
        Cmd::DebugRender { state, inform, mac, cfgversion } => {
            let state = unf::settings_file(&state)?;
            let inform: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&inform)?)?;
            let render = dryrun::apcfg_renderer(EMULATE_VERSION.into());
            let req = dryrun::RenderRequest { state: &state, device_mac: &mac, inform: Some(&inform), cfgversion: &cfgversion, previous_system_cfg: None };
            let (mgmt, system) = render(&req)?;
            println!("# mgmt_cfg\n{mgmt}\n# system_cfg\n{system}");
            Ok(())
        }
    }
}

/// Runs the controller until a signal, a requested exit (`api::Exit`) or the end of
/// its engine or writer thread ([`core_stopped`]); returns the exit status.
async fn serve(args: ServeArgs) -> Result<u8> {
    args.check()?;
    let active = args.is_active();
    let ServeArgs {
        data_dir, keys, shadow, shadow_cmd, inform_ports, listen, syslog_listen, users_file, no_login, emulate_version, active: _, inform_listen,
        oui_file, backup_key, inform_url, stun_listen, trusted_proxies,
    } = args;
    // The configuration is read first: a mistake in it stops the start before
    // anything has changed (a staged restore applied) or started listening.
    let proxies = Arc::new(auth::Proxies::parse(&trusted_proxies)?);
    // Only active mode gives it out (to APs adopted over SSH, and in configs).
    let inform_url = inform_url.filter(|_| active);
    // The APs' syslog reaches an active apctl on the official port unless told otherwise.
    let syslog_chosen = syslog_listen.is_some();
    let syslog_listen = syslog_listen.or_else(|| active.then(|| SocketAddr::from(([0, 0, 0, 0], apcfg::Controller::default().syslog_port))));
    let inform_at = inform_url.as_deref().map(inform_address).transpose()?;
    let users = match &users_file {
        Some(p) => {
            let users = auth::Users::load(p)?;
            anyhow::ensure!(!users.is_empty(), "{}: no account (add a username:hash line, the hash from apctl hash-password; or start without --users-file to make the account in the web UI)", p.display());
            users
        }
        None if no_login => auth::Users::default(),
        None => auth::Users::managed(&data_dir)?,
    };
    let backups = backup::Backups::new(data_dir.clone(), backup_key.as_deref().map(backup::load_key).transpose()?);
    let vendors = match vendor::Vendors::load(&oui_file) {
        Ok(v) => {
            tracing::info!("loaded {} manufacturer prefixes from {}", v.len(), oui_file.display());
            v
        }
        Err(e) => {
            tracing::warn!("no manufacturer names: {e:#}");
            vendor::Vendors::default()
        }
    };
    let keys = match &keys {
        Some(p) => KeyStore::from_value(&unf::settings_file(p.as_ref())?),
        None => KeyStore::default(),
    };
    for why in keys.skipped() {
        tracing::warn!("device keys: {why}");
    }
    tracing::info!("loaded {} device keys and {} syslog keys", keys.len(), keys.syslog_len());
    let keys = Arc::new(keys);
    match users.source() {
        auth::Source::NoLogin => tracing::warn!("--no-login: the API is read-only and needs no login"),
        auth::Source::File(p) => tracing::info!("login enabled for {} from {}", users.name().unwrap_or_default(), p.display()),
        auth::Source::Managed(_) => {
            if let Some(name) = users.name() {
                tracing::info!("login enabled for {name}");
            }
        }
    }
    if backups.key.is_none() {
        tracing::warn!("no --backup-key: backups are written unencrypted");
    }

    // The listeners too are part of the configuration: a --listen, --syslog-listen or
    // (active) --inform-listen that cannot be bound stops the start here. Connections
    // and datagrams wait until they are served.
    let listener = tokio::net::TcpListener::bind(listen).await.with_context(|| format!("binding {listen}"))?;
    // A port given that cannot be had stops the start; the default only goes without:
    // something else on the host may hold it, and syslog is not needed to run.
    let syslog_socket = match syslog_listen {
        Some(addr) => match tokio::net::UdpSocket::bind(addr).await {
            Ok(socket) => Some((socket, addr)),
            Err(e) if !syslog_chosen => {
                tracing::warn!("no AP syslog: cannot listen on {addr} ({e}); --syslog-listen picks another address");
                None
            }
            Err(e) => return Err(anyhow::Error::new(e).context(format!("binding syslog {addr}"))),
        },
        None => None,
    };
    let syslog_listen = syslog_socket.as_ref().map(|(_, addr)| *addr);
    // Most often taken by the controller apctl replaces, on the same host.
    let taken = |what: &str, addr: SocketAddr| {
        format!("binding {what} {addr}: if another controller (the UniFi Network Application) runs here, stop it first, or start apctl with --active=false for the web UI only")
    };
    let inform_socket = if active { Some(tokio::net::TcpListener::bind(inform_listen).await.with_context(|| taken("inform", inform_listen))?) } else { None };

    // A restore chosen in the UI is applied now, before the databases are opened.
    backup::apply_pending(&backups);
    let (store, writer) = store::Store::open(&data_dir)?;
    let live: SharedLive = Default::default();
    // Packet captures (active mode): uploaded over TLS on the inform port, the key made once.
    let captures_dir = data_dir.join("captures");
    let capture_tls = if active {
        match capture_tls::tls(&data_dir) {
            Ok(t) => {
                live.write().unwrap().captures = packetcap::load(&captures_dir);
                Some(t)
            }
            Err(e) => {
                tracing::warn!("no packet captures: their upload certificate could not be made: {e:#}");
                None
            }
        }
    } else {
        None
    };
    // apctl's own SSH key (active mode), made once: the APs' config lists it when the site
    // says so. Without it, the configs pushed would take it off the APs, which with
    // password logins off locks apctl out: no start, as without the settings.
    let ssh_key = if active {
        let key = ssh::OwnKey::load_or_create(&data_dir).with_context(|| {
            format!("active mode does not start without its SSH key (the APs' configs would drop it): delete {} for a new one, which the APs get with their next config", data_dir.join(ssh::KEY_FILE).display())
        })?;
        Some(Arc::new(key))
    } else {
        None
    };
    let (live_tx, _) = broadcast::channel(4096);
    let (in_tx, in_rx) = mpsc::channel::<Input>(10_000);

    let source = match (shadow, shadow_cmd) {
        (Some(s), _) if s == "-" => Some(shadow::Source::Stdin),
        (Some(s), _) => Some(shadow::Source::Path(s.into())),
        (None, Some(c)) => Some(shadow::Source::Command(c)),
        (None, None) => None,
    };
    let clock = Arc::new(shadow::Clock::default());
    let source_desc = source.as_ref().map_or("none".to_string(), |s| s.to_string());
    match source {
        Some(src) => {
            tracing::info!("shadow mode: reading inform traffic from {src}");
            // Syslog sent to the other controller, which takes it on its fixed port.
            let syslog_port = apcfg::Controller::default().syslog_port;
            shadow::spawn(src, inform_ports, syslog_port, keys.clone(), in_tx.clone(), clock.clone());
        }
        None if active => {}
        None => tracing::warn!("neither active nor shadow mode (--active=false): nothing will be ingested"),
    }

    if let Some((socket, addr)) = syslog_socket {
        let counters = live.read().unwrap().counters.clone();
        spawn_syslog(socket, addr, in_tx.clone(), counters);
    }

    // The engine owns all mutable state and processes inputs in order.
    let mut engine = Engine::new(writer.clone(), keys.clone(), live.clone(), live_tx.clone());
    restore(&mut engine, &store, active)?;
    // The APs' last contact as restored, for the alert watcher, before the engine
    // runs: an AP that informs moves out of the known ones.
    let restored_contacts = alerts::last_contacts(&live.read().unwrap());
    // The controller the configs describe: in active mode, the configs pushed
    // name this controller's own address and ports; else the official defaults.
    let controller = if active {
        // Without --inform-url, the name `unifi` and the inform listener's port.
        let (host, inform_port) = inform_at.clone().unwrap_or_else(|| ("unifi".into(), inform_listen.port()));
        let official = dryrun::controller(emulate_version, reporter_id(&store)?);
        // Syslog "to this controller" goes where apctl listens (active mode always does).
        let syslog_port = syslog_listen.map_or(official.syslog_port, |a| a.port());
        let ssh_key = ssh_key.as_ref().map(|k| k.public().to_string());
        apcfg::Controller { host, inform_port, stun_port: stun_listen.port(), syslog_port, ssh_key, ..official }
    } else {
        dryrun::controller(emulate_version, String::new())
    };
    // The config generator, for dry runs: what active mode would push.
    let renderer = dryrun::renderer_for(&controller);
    engine.set_renderer(renderer.clone());
    // Alert-worthy events reach the alert watcher on a channel of their own.
    let (alert_sink, alert_events) = alerts::channel();
    engine.set_alerts(alert_sink);
    let (alert_clock, api_clock) = (clock.clone(), clock.clone());
    // The engine tells a jump of the wall clock itself, at each input (see `Engine::read_clock`).
    engine.set_clock(clock.clone());
    let tick_tx = in_tx.clone();
    tokio::spawn(async move {
        let mut every = tokio::time::interval(Duration::from_secs(engine::TICK_SECS as u64));
        // Ticks missed while the engine's queue was full are not made up back to back.
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            every.tick().await;
            // The capture's time in shadow mode; a replay ticks itself (see `shadow::Clock`).
            let Some(now) = clock.now() else { continue };
            if tick_tx.send(Input::Tick(now)).await.is_err() {
                return;
            }
        }
    });
    // The engine is synchronous and at times busy (diffs, dry-run renders): it
    // gets a thread of its own rather than an async worker.
    let runtime = tokio::runtime::Handle::current();
    let (drain, closing, drained) = Drain::new(in_tx.clone());
    std::thread::Builder::new().name("engine".into()).spawn(move || {
        // However the thread ends, its queue closes with it, which /healthz reports.
        struct Stopped;
        impl Drop for Stopped {
            fn drop(&mut self) {
                if std::thread::panicking() {
                    tracing::error!("the engine stopped after a panic: nothing more is processed");
                }
            }
        }
        let _stopped = Stopped;
        let _runtime = runtime.enter();
        engine_loop(in_rx, &closing, &drained, |input| engine.handle(input));
    })?;

    // Where the APs upload their captures: the inform port, over TLS, at the address each
    // reports informing to (this one, as the configs name it, for one that reports none).
    let uploads = capture_tls.as_ref().map(|(_, pin)| {
        let host = packetcap::url_host(&controller.host);
        Arc::new(capture_tls::Uploads { dir: captures_dir.clone(), base: format!("https://{host}:{}", controller.inform_port), pin: pin.clone() })
    });
    if let Some(socket) = inform_socket {
        let active_state = active::Active::new(&store, writer.clone(), live.clone(), keys.clone(), in_tx.clone(), controller, proxies.clone())?;
        let tls = capture_tls.map(|(acceptor, _)| (acceptor, capture_tls::UploadState { live: live.clone(), engine: in_tx.clone(), dir: captures_dir }));
        start_active(Arc::new(active_state), &live, inform_at.as_ref().map(|(host, _)| host.as_str()), socket, inform_listen, stun_listen, tls).await?;
    }

    let auth = Arc::new(auth::Auth::new(users, &store, writer.clone(), proxies)?);
    if let Some(code) = auth.setup_code() {
        tracing::warn!("no account yet: open the web UI and make it with the setup code {code}");
    }
    let threat_state: Arc<threats::ThreatState> = Default::default();
    threats::watch(store.clone(), threat_state.clone(), live.clone(), in_tx.clone(), writer.clone());
    alerts::spawn(store.clone(), writer.clone(), live.clone(), live_tx.clone(), alert_events, alert_clock, restored_contacts);
    backup::schedule(backups.clone(), store.clone(), live.clone());
    firmware::schedule(writer.clone());
    let state = api::AppState::new(api::AppStateInner {
        backups, active, writer: writer.clone(), store, vendors, renderer, auth, engine: in_tx.clone(), live, tx: api::live_json(&live_tx), started: clock::now_ts(),
        source: source_desc, inform_url, syslog_listen: syslog_listen.map(|a| a.port()), keys, memo: Default::default(), clock: api_clock, threats: threat_state,
        exit: Default::default(), uploads, ssh_key, ssh_runner: Default::default(), link_reads: Default::default(), spectral_reads: Default::default(),
    });
    channelai::schedule(state.clone());
    packetcap::spawn_prune(state.clone());
    series::Memo::spawn_sweep(state.clone());
    ratelimit::spawn(state.clone());
    adopt::spawn(state.clone());
    let app = api::router(state.clone());
    tracing::info!("web UI and API on http://{listen}");
    // A connection left open mid-request would keep a graceful shutdown waiting
    // forever: it is given `SHUTDOWN_GRACE` after the signal, then the exit goes
    // on without it. (An upgraded live socket does not hold it up.)
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let serving = serving::serve(listener.tap_io(keep_alive), app, serving::WEB_HEADERS, async {
        let _ = stopped.await;
    });
    let grace = async {
        tokio::select! {
            () = shutdown() => {}
            status = state.exit.requested() => tracing::info!("exiting with status {status}"),
            what = core_stopped(&drain, &writer) => {
                tracing::error!("{what} has stopped, so nothing more is processed or stored: exiting with status {EXIT_CORE_STOPPED}, to be started again");
                state.exit.request(EXIT_CORE_STOPPED);
            }
        }
        let _ = stop.send(());
        tokio::time::sleep(SHUTDOWN_GRACE).await;
    };
    tokio::select! {
        () = serving => {}
        () = grace => tracing::info!("open connections not closed after {}s: exiting without them", SHUTDOWN_GRACE.as_secs()),
    }
    finish(writer, drain).await;
    Ok(state.exit.status().unwrap_or(0))
}

/// Restores what the engine remembers (see `Engine::restore`). Stored settings that
/// do not parse fail an active start: configs rendered from no settings would
/// reconfigure the APs. A shadow start goes on without them, and says so (on
/// /api/status too), so that a backup can be restored or the settings imported.
fn restore(engine: &mut Engine, store: &store::Store, active: bool) -> Result<()> {
    let Some(e) = engine.restore(store)? else { return Ok(()) };
    if active {
        return Err(e.context(
            "active mode does not start without its settings (it would push configs made from none): start apctl with --active=false \
             (APCTL_ACTIVE=false), restore a backup (Settings > Backups, POST /api/backups/restore) or import the settings again, then start it in \
             active mode",
        ));
    }
    tracing::error!("{e:#}: running without settings until a backup is restored (Settings > Backups, POST /api/backups/restore) or they are imported again");
    Ok(())
}

/// The engine thread's loop: `handle` each input in turn, until the queue
/// closes. At exit (`closing`), nothing more is taken and what is queued still
/// is; `drained` tells when it is done.
fn engine_loop(mut queue: mpsc::Receiver<Input>, closing: &AtomicBool, drained: &tokio::sync::watch::Sender<bool>, mut handle: impl FnMut(Input)) {
    while let Some(input) = queue.blocking_recv() {
        handle(input);
        if closing.load(Ordering::Relaxed) {
            queue.close();
        }
    }
    let _ = drained.send(true);
}

/// How long an exit waits for the engine to handle what is queued.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Ends the engine's work at exit: it stops taking inputs and handles the
/// ones queued, so that their writes are among those committed last.
#[derive(Clone)]
struct Drain {
    closing: Arc<AtomicBool>,
    queue: mpsc::Sender<Input>,
    /// True once the engine's loop has ended; closed if the engine thread panicked.
    drained: tokio::sync::watch::Receiver<bool>,
}

impl Drain {
    /// The drain, and the engine thread's ends: the flag it checks after each input, and what it sets when done.
    fn new(queue: mpsc::Sender<Input>) -> (Drain, Arc<AtomicBool>, tokio::sync::watch::Sender<bool>) {
        let closing = Arc::new(AtomicBool::new(false));
        let (done, drained) = tokio::sync::watch::channel(false);
        (Drain { closing: closing.clone(), queue, drained }, closing, done)
    }

    /// Stops the engine taking inputs (it still handles the queued ones).
    fn start(&self) {
        self.closing.store(true, Ordering::Relaxed);
        // An idle engine is woken to see the flag. A full queue needs no
        // wake: the engine looks at the flag after the input it is on.
        let _ = self.queue.try_send(Input::Wake);
    }

    /// Waits for the queue to be handled, at most `DRAIN_TIMEOUT`.
    async fn wait(&self) {
        let mut drained = self.drained.clone();
        if tokio::time::timeout(DRAIN_TIMEOUT, drained.wait_for(|d| *d)).await.is_err() {
            let left = self.queue.max_capacity() - self.queue.capacity();
            tracing::warn!("the engine did not get through its queue before exit: {left} input(s) not handled");
        }
    }
}

/// The exit status when the engine or the writer thread ended by itself (sysexits'
/// EX_SOFTWARE): a failure, so that a restart policy starts apctl again.
const EXIT_CORE_STOPPED: u8 = 70;

/// Resolves once the engine thread or the writer thread has ended, with which: a
/// panic (the engine's also after one under the live view's lock, which poisons
/// it), or databases the writer could not open. Without either, apctl would run on
/// answering 503 with only /healthz to say so: it exits instead, the usual way.
/// Never resolves before `Drain::start`, which ends the engine at an exit, unless
/// one of them stopped by itself.
async fn core_stopped(drain: &Drain, writer: &store::Writer) -> &'static str {
    let mut drained = drain.drained.clone();
    let writer_stopped = async {
        // The writer thread is no task: its flag is looked at once a second.
        let mut every = tokio::time::interval(Duration::from_secs(1));
        while !writer.stopped() {
            every.tick().await;
        }
    };
    tokio::select! {
        // Done, or closed by a panic.
        _ = drained.wait_for(|d| *d) => "the engine",
        () = writer_stopped => "the database writer",
    }
}

/// What an exit does last: the engine's queue handled, then the writes committed.
async fn finish(writer: store::Writer, drain: Drain) {
    drain.start();
    drain.wait().await;
    flush_writes(writer).await;
}

/// Receives AP syslog on `socket` (bound to `addr`) and hands each datagram to the engine.
fn spawn_syslog(socket: tokio::net::UdpSocket, addr: SocketAddr, tx: mpsc::Sender<Input>, counters: Arc<engine::Counters>) {
    tracing::info!("receiving AP syslog on udp://{addr}");
    tokio::spawn(async move {
        let mut buf = vec![0u8; 8192];
        // Syslog shares the engine's queue with the informs: when the queue is
        // full, datagrams are dropped (and counted) rather than holding up the
        // APs' informs behind a flood. The drops are logged at most once a
        // minute, at the next datagram, whether that one gets through or not.
        let (mut dropped, mut last_warning) = (0u64, None::<std::time::Instant>);
        loop {
            match socket.recv_from(&mut buf).await {
                Ok((n, src)) => {
                    // An IPv4 AP on a dual-stack socket goes by its IPv4 address, as its informs report it.
                    let input = Input::Datagram { ts: clock::now_ts(), src_ip: src.ip().to_canonical().to_string(), payload: buf[..n].to_vec(), captured: false };
                    match tx.try_send(input) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            dropped += 1;
                            counters.syslog_dropped.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => return,
                    }
                    if dropped > 0 && last_warning.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
                        tracing::warn!("engine busy: dropped {dropped} syslog datagram(s)");
                        (dropped, last_warning) = (0, Some(std::time::Instant::now()));
                    }
                }
                Err(e) => {
                    // A socket that keeps failing must not spin a core and flood the log.
                    tracing::warn!("syslog socket: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    });
}

/// The other controller's installation ID, so rendered configs stay identical
/// to what the APs run; a new one only when none was ever seen.
fn reporter_id(store: &store::Store) -> Result<String> {
    let seen: Option<String> = store.read(store::Db::Config, |c| {
        use rusqlite::OptionalExtension;
        let cfg: Option<String> = c
            .query_row("SELECT system_cfg FROM device_config WHERE instr(system_cfg, 'unifi.reporterid=') > 0 LIMIT 1", [], |r| r.get(0))
            .optional()?;
        Ok(cfg.as_deref().and_then(dryrun::reporter_of).map(str::to_string))
    })?;
    Ok(seen.unwrap_or_else(|| {
        let h = random_hex::<16>();
        format!("{}-{}-4{}-a{}-{}", &h[0..8], &h[8..12], &h[13..16], &h[17..20], &h[20..32])
    }))
}

/// `N` bytes from the system's random source.
pub(crate) fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("system random source");
    b
}

/// `N` random bytes, in hex.
pub(crate) fn random_hex<const N: usize>() -> String {
    hex::encode(random_bytes::<N>())
}

/// Active mode's servers: STUN (`inform_host`, `--inform-url`'s host, is the
/// address its answers give), and the APs' informs on `inform_socket`, bound to `inform_listen`.
/// STUN that cannot be served is only a warning.
/// Answers the APs: STUN, and informs on `inform_socket`; with `tls`, the packet captures'
/// uploads too, on the same port (see `capture_tls`).
async fn start_active(
    state: Arc<active::Active>, live: &SharedLive, inform_host: Option<&str>, inform_socket: tokio::net::TcpListener, inform_listen: SocketAddr, stun_listen: SocketAddr,
    tls: Option<(tokio_rustls::TlsAcceptor, capture_tls::UploadState)>,
) -> Result<()> {
    let advertised = match inform_host {
        Some(h) => advertised_ip(h).await,
        None => None,
    };
    if let Err(e) = stun::serve(stun_listen, advertised, live).await {
        tracing::warn!("STUN not available on {stun_listen}: {e}");
    }
    let inform_app = inform_router(state, BODY_TIMEOUT, BODIES_IN_FLIGHT, INFORMS_IN_FLIGHT);
    tracing::warn!("ACTIVE MODE: answering AP informs on http://{inform_listen}/inform and pushing config");
    let Some((acceptor, uploads)) = tls else {
        tokio::spawn(serving::serve(inform_socket.tap_io(keep_alive), inform_app, serving::AP_HEADERS, std::future::pending()));
        return Ok(());
    };
    let (plain, secure) = capture_tls::split(inform_socket, acceptor, keep_alive)?;
    tracing::info!("packet captures are uploaded on https://{inform_listen}");
    tokio::spawn(serving::serve(plain, inform_app, serving::AP_HEADERS, std::future::pending()));
    tokio::spawn(serving::serve(secure, capture_tls::router(uploads), serving::AP_HEADERS, std::future::pending()));
    Ok(())
}

/// How long an inform's body may take to arrive: an AP sends its own in a moment (its
/// whole exchange takes well under a second), so only a sender that trickles one in is
/// cut off. Nothing bounds the rest: an inform whose body is in is handled to its end.
const BODY_TIMEOUT: Duration = Duration::from_secs(10);

/// The largest inform body taken: axum's default limit (2 MiB), kept by name so that
/// it is stated here and cannot move with axum. Real bodies are a few KB; what one
/// opens to is limited by the codec, not by this.
const INFORM_BODY_MAX: usize = 2 << 20;

/// How many informs are handled at once, from when the body is in to the end (see
/// [`inform_router`]): far more than the APs send together (each is answered well
/// within a second), so that only an engine that is stuck, with every inform waiting
/// on its queue, fills it. The next inform is then answered 503, and its AP tries
/// again at its next interval.
const INFORMS_IN_FLIGHT: usize = 256;

/// How many inform bodies are read at once (see [`inform_router`]): an AP's arrives
/// in a moment, so only senders that trickle theirs in fill it. What the port buffers
/// is then at most this many bodies of [`INFORM_BODY_MAX`] being read, besides those
/// of the informs being handled. The next request is answered 503 before its body is
/// read.
const BODIES_IN_FLIGHT: usize = 32;

/// How many of the [`BODIES_IN_FLIGHT`] one sender (an address, or an IPv6 /64: see
/// `auth::sender`; behind a trusted proxy, the address it forwards for, as
/// `active::inform` takes it) has read at once: an AP sends one inform at a time, but a remote
/// site's APs reach apctl through one address (NAT over a routed link), and a slow link
/// can have several of their bodies arriving at once. So no sender can take more than
/// half the places from the other APs; its next request is answered 503 before its body
/// is read.
const BODIES_PER_SENDER: usize = 16;

/// Requests turned away at a cap, and how many since the last warning (given at most
/// once a minute).
struct Refused {
    cap: usize,
    /// What the warning says the cap holds, after its number.
    what: &'static str,
    since: std::sync::Mutex<(u64, Option<std::time::Instant>)>,
}

impl Refused {
    fn new(cap: usize, what: &'static str) -> Refused {
        Refused { cap, what, since: Default::default() }
    }

    /// Counts one more, warned of at most once a minute.
    fn count(&self) {
        let (refused, warned) = &mut *self.since.lock().unwrap();
        *refused += 1;
        if warned.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
            tracing::warn!("{} {}: turned {refused} away", self.cap, self.what);
            (*refused, *warned) = (0, Some(std::time::Instant::now()));
        }
    }
}

/// The requests in one phase (bodies being read, informs being handled), up to a cap
/// (see [`BODIES_IN_FLIGHT`], [`INFORMS_IN_FLIGHT`]).
struct InFlight {
    permits: Arc<tokio::sync::Semaphore>,
    refused: Refused,
}

impl InFlight {
    fn new(cap: usize, what: &'static str) -> InFlight {
        InFlight { permits: Arc::new(tokio::sync::Semaphore::new(cap)), refused: Refused::new(cap, what) }
    }

    /// A permit for one more request; None, counted and warned of, when the cap is reached.
    fn enter(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        let permit = self.permits.clone().try_acquire_owned().ok();
        if permit.is_none() {
            self.refused.count();
        }
        permit
    }
}

/// The bodies each sender has being read, up to [`BODIES_PER_SENDER`].
struct PerSender {
    reading: Arc<std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, usize>>>,
    refused: Refused,
}

/// One body of a sender's being read; its place is given back when it is dropped.
struct SenderSlot {
    reading: Arc<std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, usize>>>,
    sender: std::net::IpAddr,
}

impl PerSender {
    fn new(cap: usize) -> PerSender {
        PerSender { reading: Default::default(), refused: Refused::new(cap, "inform bodies of one sender are being read already (one that trickles them in?)") }
    }

    /// A place for one more body of `source`'s sender; None, counted and warned of, when it has all its places.
    fn enter(&self, source: std::net::IpAddr) -> Option<SenderSlot> {
        let sender = auth::sender(source);
        let mut reading = self.reading.lock().unwrap();
        let n = reading.entry(sender).or_default();
        if *n >= self.refused.cap {
            self.refused.count();
            return None;
        }
        *n += 1;
        Some(SenderSlot { reading: self.reading.clone(), sender })
    }
}

impl Drop for SenderSlot {
    fn drop(&mut self) {
        let mut reading = self.reading.lock().unwrap();
        if let Some(n) = reading.get_mut(&self.sender) {
            *n -= 1;
            if *n == 0 {
                reading.remove(&self.sender);
            }
        }
    }
}

/// The APs' side: POST /inform. The port is open to anyone who can reach it, and an
/// inform is counted against the gates (see `active::Gate`) only once its body is in:
/// a body is held to [`INFORM_BODY_MAX`], and one not in within `timeout` (a sender
/// that stops short of its last byte) is answered 408 and let go. From then on the
/// inform is handled to its end in a task of its own, however long it waits (on the
/// engine, say) and whatever becomes of the connection: once it is opened it may
/// change state (an adoption completed, a forget begun) that the engine has to hear of.
/// At most `bodies` are read at once ([`BODIES_IN_FLIGHT`]), [`BODIES_PER_SENDER`] of
/// them from one sender, and `in_flight` handled ([`INFORMS_IN_FLIGHT`]): one past any is
/// answered 503 at once, past the first two before its body is read, past the last
/// before it is looked at.
fn inform_router(state: Arc<active::Active>, timeout: Duration, bodies: usize, in_flight: usize) -> axum::Router {
    use axum::extract::{ConnectInfo, FromRequest, Request, State};
    use axum::response::IntoResponse;
    let reading = Arc::new(InFlight::new(bodies, "inform bodies are being read already (senders that trickle them in?)"));
    let per_sender = Arc::new(PerSender::new(BODIES_PER_SENDER));
    let in_flight = Arc::new(InFlight::new(in_flight, "informs are being handled already (is the engine stuck?)"));
    let handler = move |State(active): State<Arc<active::Active>>, peer: ConnectInfo<SocketAddr>, headers: axum::http::HeaderMap, request: Request| {
        let (reading, per_sender, in_flight) = (reading.clone(), per_sender.clone(), in_flight.clone());
        async move {
            // The headers are in before the body: the sender is the AP's own address behind a trusted proxy.
            let Some(read) = per_sender.enter(active.source(&headers, peer.ip())).and_then(|slot| Some((slot, reading.enter()?))) else {
                return axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response();
            };
            let body = match tokio::time::timeout(timeout, axum::body::Bytes::from_request(request, &())).await {
                Ok(Ok(body)) => body,
                Ok(Err(refused)) => return refused.into_response(),
                Err(_) => return axum::http::StatusCode::REQUEST_TIMEOUT.into_response(),
            };
            drop(read);
            let Some(permit) = in_flight.enter() else { return axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response() };
            let handled = async move {
                let response = active::inform(State(active), peer, headers, body).await;
                drop(permit);
                response
            };
            tokio::spawn(handled).await.unwrap_or_else(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
    };
    axum::Router::new().route("/inform", axum::routing::post(handler)).layer(axum::extract::DefaultBodyLimit::max(INFORM_BODY_MAX)).with_state(state)
}

/// How long an accepted connection is silent before the kernel probes its peer.
const KEEPALIVE_IDLE: Duration = Duration::from_secs(60);
/// How often it then probes, until an answer or the system's count of probes (9 on Linux).
const KEEPALIVE_PROBE: Duration = Duration::from_secs(10);

/// Turns TCP keepalive on for a connection just accepted, on either listener. A peer
/// that vanished without closing it (an AP that lost power or its uplink, a laptop
/// asleep) is found out by the kernel within a few minutes, and the connection's task
/// and descriptor are let go rather than kept until apctl restarts.
fn keep_alive(tcp: &mut tokio::net::TcpStream) {
    let probes = socket2::TcpKeepalive::new().with_time(KEEPALIVE_IDLE).with_interval(KEEPALIVE_PROBE);
    if let Err(e) = socket2::SockRef::from(&*tcp).set_tcp_keepalive(&probes) {
        tracing::debug!("no TCP keepalive on a connection: {e}");
    }
}

/// Commits the writes still queued (they are batched about once a second).
async fn flush_writes(writer: store::Writer) {
    let flushed = tokio::task::spawn_blocking(move || writer.flush(Duration::from_secs(5))).await.unwrap_or(false);
    if !flushed {
        tracing::warn!("pending writes could not be committed before exit");
    }
}

fn debug_syslog(pcap: &str, keys: &str, port: u16) -> Result<()> {
    let keys = KeyStore::from_value(&unf::settings_file(keys.as_ref())?);
    for why in keys.skipped() {
        tracing::warn!("device keys: {why}");
    }
    // Every key's cipher, set up once.
    let mut ciphers = syslog::Ciphers::default();
    ciphers.refresh(None, &keys);
    let input = wire::capture::open_input(pcap)?;
    let end = wire::capture::run_with_udp(input, &[], &[port], |ev| {
        if let wire::capture::HttpEvent::Datagram { ts, src, payload, .. } = ev {
            let found = if payload.starts_with(&wire::syslog_frame::MAGIC) {
                ciphers.all().find_map(|(mac, cipher)| Some((Some(mac), syslog::decrypt(&payload, cipher)?)))
            } else {
                Some((None, String::from_utf8_lossy(&payload).into_owned()))
            };
            match found {
                Some((mac, text)) => {
                    if std::env::var_os("APCTL_DEBUG_RAW").is_some() {
                        println!("raw: {:?}", text.chars().take(70).collect::<String>());
                    }
                    // Line by line, as the engine stores them (a datagram can carry several).
                    for line in text.lines().filter(|l| !l.trim().is_empty()) {
                        let line = syslog::parse(ts / 1_000_000, &src.ip().to_string(), mac, line);
                        println!("{} {:?} prog={:?} sev={:?} {}", line.ts, line.device_mac, line.program, line.severity, line.msg);
                    }
                }
                None => println!("{ts} {src}: could not decode {} bytes", payload.len()),
            }
        }
        std::ops::ControlFlow::Continue(())
    })?;
    if end == wire::capture::End::Truncated {
        tracing::warn!("the capture ends in the middle of a packet (truncated?); ignoring the rest");
    }
    Ok(())
}

/// How long an exit waits for the open connections to close.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(3);

/// Resolves on Ctrl-C or SIGTERM (what Kubernetes sends). The exit is `serve`'s
/// (see `finish`).
async fn shutdown() {
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term => {}
    }
    tracing::info!("shutting down");
}

/// The controller's host and inform port as pushed configs give them, from
/// `--inform-url`: an http URL with a host and the path /inform, as the APs
/// inform to. The port is 80 when it names none; an IPv6 address keeps its brackets.
fn inform_address(inform_url: &str) -> Result<(String, u16)> {
    let wrong = || format!("--inform-url {inform_url:?} is not an inform URL like http://unifi.example:8080/inform");
    let uri: axum::http::Uri = inform_url.parse().with_context(wrong)?;
    let host = uri.host().filter(|h| !h.is_empty());
    match (uri.scheme_str(), host, uri.path_and_query().map(|p| p.as_str())) {
        (Some("http"), Some(host), Some("/inform")) => Ok((host.to_string(), uri.port_u16().unwrap_or(80))),
        _ => Err(anyhow::anyhow!(wrong())),
    }
}

/// The address put in STUN answers: the inform URL's host, an address or a
/// name resolved once (to IPv4). None if it does not resolve; the socket's own
/// address is used then.
async fn advertised_ip(host: &str) -> Option<std::net::IpAddr> {
    // An IPv6 address comes in brackets (http://[fd00::1]:8080/inform).
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host.parse() {
        return Some(ip);
    }
    let lookup = tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host((host, 0))).await;
    match lookup.map(|r| r.map(|mut addrs| addrs.find(|a| a.is_ipv4()))) {
        Ok(Ok(Some(a))) => Some(a.ip()),
        Ok(Ok(None)) => {
            tracing::warn!("{host} has no IPv4 address: STUN answers carry the socket's address");
            None
        }
        Ok(Err(e)) => {
            tracing::warn!("cannot resolve {host} ({e}): STUN answers carry the socket's address");
            None
        }
        Err(_) => {
            tracing::warn!("resolving {host} timed out: STUN answers carry the socket's address");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configs_name_the_inform_urls_host_and_port() {
        let addr = |u: &str| inform_address(u).ok();
        assert_eq!(addr("http://unifi.example.net:8088/inform"), Some(("unifi.example.net".into(), 8088)));
        assert_eq!(addr("http://unifi.example.net/inform"), Some(("unifi.example.net".into(), 80)));
        assert_eq!(addr("http://[fd00::1]:8080/inform"), Some(("[fd00::1]".into(), 8080)));
        // What an AP could not inform to stops the start.
        for wrong in ["not a url", "unifi.lan:8080/inform", "https://unifi.lan:8443/inform", "http://unifi.lan:8080/", "http://unifi.lan:8080/inform?x=1", "http:///inform", ""] {
            assert_eq!(addr(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn inform_ports_take_a_comma_list_or_repeated_flags() {
        let ports = |args: &[&str]| match Cli::try_parse_from([&["apctl", "serve"], args].concat()).unwrap().cmd {
            Cmd::Serve(a) => a.inform_ports,
            _ => unreachable!(),
        };
        assert_eq!(ports(&["--inform-port", "8080,8443"]), [8080, 8443]);
        assert_eq!(ports(&["--inform-port", "8080", "--inform-port", "8443"]), [8080, 8443]);
    }

    #[test]
    fn active_mode_is_checked_against_a_shadow_source_as_parsed() {
        let serve = |args: &[&str]| match Cli::try_parse_from([&["apctl", "serve"], args].concat()).map(|c| c.cmd) {
            Ok(Cmd::Serve(a)) => a,
            _ => panic!("{args:?} does not parse"),
        };
        // A shadow source makes shadow mode, also beside `--active=false` (as `APCTL_ACTIVE=false` sets it).
        for source in [["--shadow", "-"], ["--shadow-cmd", "tcpdump"]] {
            for args in [serve(&source), serve(&[&["--active=false"], &source[..]].concat())] {
                assert!(!args.is_active() && args.check().is_ok(), "{source:?}");
            }
            let e = serve(&[&["--active"], &source[..]].concat()).check().unwrap_err();
            assert!(e.to_string().starts_with("--active cannot be combined with shadow mode"), "{source:?}: {e}");
        }
        // A users file and no login rule each other out, as parsed.
        let e = serve(&["--no-login", "--users-file", "users"]).check().unwrap_err();
        assert_eq!(e.to_string(), "--users-file cannot be combined with --no-login");
        assert!(serve(&["--users-file", "users"]).check().is_ok() && serve(&["--no-login"]).check().is_ok());
        // Active by default; `--active` is still taken, and `--active=false` starts neither mode.
        for (args, active) in [(&[][..], true), (&["--active"], true), (&["--active=true"], true), (&["--active=false"], false), (&["--active=no"], false)] {
            let a = serve(args);
            assert!(a.check().is_ok() && a.is_active() == active, "{args:?}");
        }
    }

    #[tokio::test]
    async fn at_exit_the_engine_handles_what_is_queued_and_takes_nothing_more() {
        let (tx, rx) = mpsc::channel::<Input>(100);
        let (drain, closing, drained) = Drain::new(tx.clone());
        let handled = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = handled.clone();
        // Idle at first: the drain wakes it.
        let engine = std::thread::spawn(move || {
            engine_loop(rx, &closing, &drained, |_| {
                count.fetch_add(1, Ordering::Relaxed);
            })
        });
        drain.start();
        drain.wait().await;
        assert!(tx.is_closed() && tx.try_send(Input::DecodeError).is_err(), "nothing more is taken");
        engine.join().unwrap();
        assert_eq!(handled.load(Ordering::Relaxed), 1, "the wake-up only");

        // Busy: what is queued is handled before the end, though the queue is full.
        let (tx, rx) = mpsc::channel::<Input>(50);
        for _ in 0..50 {
            tx.try_send(Input::DecodeError).unwrap();
        }
        let (drain, closing, drained) = Drain::new(tx.clone());
        drain.start();
        let handled = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = handled.clone();
        let engine = std::thread::spawn(move || {
            engine_loop(rx, &closing, &drained, |_| {
                count.fetch_add(1, Ordering::Relaxed);
            })
        });
        drain.wait().await;
        engine.join().unwrap();
        assert_eq!(handled.load(Ordering::Relaxed), 50);
    }

    #[tokio::test]
    async fn the_end_of_the_engine_or_the_writer_thread_is_noticed() {
        let dir = model::tests::TestDir::new("core-stopped");
        let (_store, writer) = store::Store::open(&dir).unwrap();
        let engine = |handle: fn(Input)| {
            let (tx, rx) = mpsc::channel::<Input>(8);
            let (drain, closing, drained) = Drain::new(tx.clone());
            let thread = std::thread::spawn(move || engine_loop(rx, &closing, &drained, handle));
            (tx, drain, thread)
        };
        // Both at work: nothing to notice.
        let (tx, drain, thread) = engine(|_| {});
        tx.try_send(Input::DecodeError).unwrap();
        assert!(tokio::time::timeout(Duration::from_millis(1200), core_stopped(&drain, &writer)).await.is_err());
        // The engine panics on an input.
        let (tx, panicked, panicking) = engine(|_| panic!("in a test: the engine thread panics"));
        tx.try_send(Input::DecodeError).unwrap();
        assert_eq!(core_stopped(&panicked, &writer).await, "the engine");
        assert!(panicking.join().is_err());
        // The writer thread has ended (as on a panic, or databases it could not open).
        writer.mark_stopped();
        assert_eq!(core_stopped(&drain, &writer).await, "the database writer");
        // At an exit the engine ends too: by then nothing waits on this any more.
        drain.start();
        thread.join().unwrap();
        assert_eq!(EXIT_CORE_STOPPED, 70);
    }

    #[tokio::test]
    async fn accepted_connections_have_tcp_keepalive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _client = tokio::net::TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        // As `axum::serve` accepts through the tap.
        let (mut tcp, _) = axum::serve::Listener::accept(&mut listener.tap_io(keep_alive)).await;
        assert!(socket2::SockRef::from(&tcp).keepalive().unwrap());
        // Whatever the socket does with it, a connection is served.
        keep_alive(&mut tcp);
    }

    #[tokio::test(start_paused = true)]
    async fn the_inform_port_holds_a_body_to_a_size_and_a_time_and_an_inform_read_to_its_end() {
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use futures_util::StreamExt;
        use tower::ServiceExt;
        const AP: &str = "02:00:00:00:00:01";
        let dir = model::tests::TestDir::new("inform-router");
        let (store, writer) = store::Store::open(&dir).unwrap();
        let mut keys = KeyStore::default();
        keys.insert(AP, &"42".repeat(16)).unwrap();
        // Room for one input, taken by one that waits for the engine.
        let (tx, mut rx) = mpsc::channel(1);
        tx.send(Input::Tick(0)).await.unwrap();
        let state = Arc::new(active::Active::new(&store, writer, Default::default(), Arc::new(keys), tx, apcfg::Controller::default(), Default::default()).unwrap());
        let app = inform_router(state.clone(), BODY_TIMEOUT, BODIES_IN_FLIGHT, INFORMS_IN_FLIGHT);
        let peer = axum::extract::ConnectInfo(SocketAddr::from(([192, 0, 2, 1], 4711)));
        let post = |body: Body| app.clone().oneshot(Request::post("/inform").extension(peer).body(body).unwrap());
        // In whole and in time, an inform gets the handler's answer (this one is no packet).
        assert_eq!(post(Body::from(vec![0u8; INFORM_BODY_MAX])).await.unwrap().status(), StatusCode::BAD_REQUEST);
        assert_eq!(post(Body::from(vec![0u8; INFORM_BODY_MAX + 1])).await.unwrap().status(), StatusCode::PAYLOAD_TOO_LARGE);
        // A body that stops short of its end is not waited for past the timeout.
        let stalled = futures_util::stream::once(async { Ok::<_, std::io::Error>(vec![0u8; 64]) }).chain(futures_util::stream::pending());
        let started = tokio::time::Instant::now();
        assert_eq!(post(Body::from_stream(stalled)).await.unwrap().status(), StatusCode::REQUEST_TIMEOUT);
        assert_eq!(started.elapsed().as_secs(), BODY_TIMEOUT.as_secs());
        // An inform of the AP under its key, in AES-GCM: it pins AES-GCM, then waits for the engine,
        // past the timeout and after the AP gave up on it, and is still handed to the engine.
        let payload = serde_json::json!({ "mac": AP, "uptime": 100 });
        let packet = inform::seal(AP.parse().unwrap(), inform::Flags(inform::Flags::ENCRYPTED.0 | inform::Flags::GCM.0), [7; 16], &[0x42; 16], payload.to_string().as_bytes());
        assert!(tokio::time::timeout(BODY_TIMEOUT * 6, post(Body::from(packet))).await.is_err(), "waits for the engine");
        assert!(matches!(rx.recv().await, Some(Input::Tick(0))));
        assert!(matches!(tokio::time::timeout(Duration::from_secs(5), rx.recv()).await, Ok(Some(Input::Inform { payload, .. })) if payload["uptime"] == 100));
        assert_eq!((BODY_TIMEOUT, INFORM_BODY_MAX), (Duration::from_secs(10), 2 << 20));
    }

    #[tokio::test(start_paused = true)]
    async fn past_the_cap_an_inform_is_turned_away_before_it_is_looked_at_and_one_taken_runs_to_its_end() {
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use tower::ServiceExt;
        const AP: &str = "02:00:00:00:00:01";
        const GONE: &str = "02:00:00:00:00:02";
        let dir = model::tests::TestDir::new("inform-cap");
        let (store, writer) = store::Store::open(&dir).unwrap();
        let mut keys = KeyStore::default();
        for ap in [AP, GONE] {
            keys.insert(ap, &"42".repeat(16)).unwrap();
        }
        // The engine's queue is full: an inform taken waits on it.
        let (tx, mut rx) = mpsc::channel(1);
        tx.send(Input::Tick(0)).await.unwrap();
        // GONE is being forgotten: the next inform of it handled finishes that.
        let live = SharedLive::default();
        let gone: inform::Mac = GONE.parse().unwrap();
        live.write().unwrap().adoption.forgetting.insert(gone, 0);
        let state = Arc::new(active::Active::new(&store, writer, live.clone(), Arc::new(keys), tx, apcfg::Controller::default(), Default::default()).unwrap());
        let app = inform_router(state, BODY_TIMEOUT, BODIES_IN_FLIGHT, 1);
        let peer = axum::extract::ConnectInfo(SocketAddr::from(([192, 0, 2, 1], 4711)));
        let post = |body: Vec<u8>| app.clone().oneshot(Request::post("/inform").extension(peer).body(Body::from(body)).unwrap());
        let packet = |ap: &str, uptime: i64| {
            let payload = serde_json::json!({ "mac": ap, "uptime": uptime });
            inform::seal(ap.parse().unwrap(), inform::Flags(inform::Flags::ENCRYPTED.0 | inform::Flags::GCM.0), [7; 16], &[0x42; 16], payload.to_string().as_bytes())
        };
        // One inform takes the only place, and waits for the engine.
        let first = tokio::spawn(post(packet(AP, 100)));
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!first.is_finished());
        // The next is turned away at once, before anything changes: the forget is still pending, and the engine is told nothing.
        assert_eq!(post(packet(GONE, 200)).await.unwrap().status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(live.read().unwrap().adoption.forgetting.contains_key(&gone));
        // The one taken runs to its end once the engine takes it.
        assert!(matches!(rx.recv().await, Some(Input::Tick(0))));
        assert!(matches!(rx.recv().await, Some(Input::Inform { payload, .. }) if payload["uptime"] == 100), "the first inform, not GONE's");
        let engine = tokio::spawn(async move { while rx.recv().await.is_some() {} });
        assert_eq!(first.await.unwrap().unwrap().status(), StatusCode::OK);
        // Its place is free again: GONE's next inform is handled, and told to reset.
        assert_eq!(post(packet(GONE, 230)).await.unwrap().status(), StatusCode::OK);
        assert!(live.read().unwrap().adoption.forgetting.is_empty());
        engine.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn past_the_bodies_being_read_a_request_is_turned_away_before_its_body_is_read() {
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use tower::ServiceExt;
        let dir = model::tests::TestDir::new("inform-bodies");
        let (store, writer) = store::Store::open(&dir).unwrap();
        let (tx, _rx) = mpsc::channel(1);
        let state = Arc::new(active::Active::new(&store, writer, Default::default(), Arc::new(KeyStore::default()), tx, apcfg::Controller::default(), Default::default()).unwrap());
        let app = inform_router(state, BODY_TIMEOUT, BODIES_IN_FLIGHT, INFORMS_IN_FLIGHT);
        let post = |from: u8, body: Body| {
            let peer = axum::extract::ConnectInfo(SocketAddr::from(([192, 0, 2, from], 4711)));
            app.clone().oneshot(Request::post("/inform").extension(peer).body(body).unwrap())
        };
        // Bodies that trickle in, as many from each sender as it may have read: each ends when its sender is dropped.
        let mut senders = Vec::new();
        let mut slow = Vec::new();
        for i in 0..BODIES_IN_FLIGHT {
            let (tx, body) = trickled();
            tx.send(Ok(vec![0u8; 64])).await.unwrap();
            senders.push(tx);
            slow.push(tokio::spawn(post((i / BODIES_PER_SENDER) as u8, body)));
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(slow.iter().all(|r| !r.is_finished()));
        // The next, from another sender, is answered at once, its body not read.
        let (polled, body) = watched();
        assert_eq!(post(100, body).await.unwrap().status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(!polled.load(Ordering::Relaxed), "its body was not read");
        // One body is in (and is no packet): its place goes to the next, whose body is read.
        drop(senders.remove(0));
        assert_eq!(slow.remove(0).await.unwrap().unwrap().status(), StatusCode::BAD_REQUEST);
        assert_eq!(post(100, Body::from(vec![0u8; 64])).await.unwrap().status(), StatusCode::BAD_REQUEST);
        assert_eq!(BODIES_IN_FLIGHT, 32);
    }

    /// A body that trickles in: a chunk for each one sent, and its end when the sender is dropped.
    fn trickled() -> (mpsc::Sender<Result<Vec<u8>, std::io::Error>>, axum::body::Body) {
        let (tx, rx) = mpsc::channel::<Result<Vec<u8>, std::io::Error>>(1);
        let body = futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|chunk| (chunk, rx)) });
        (tx, axum::body::Body::from_stream(body))
    }

    /// A body that says whether it was read.
    fn watched() -> (Arc<AtomicBool>, axum::body::Body) {
        let polled = Arc::new(AtomicBool::new(false));
        let flag = polled.clone();
        let body = futures_util::stream::once(async move {
            flag.store(true, Ordering::Relaxed);
            Ok::<_, std::io::Error>(vec![0u8; 64])
        });
        (polled, axum::body::Body::from_stream(body))
    }

    #[tokio::test(start_paused = true)]
    async fn one_sender_has_at_most_sixteen_bodies_read_at_once_and_each_within_ten_seconds() {
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use std::net::IpAddr;
        use tower::ServiceExt;
        let dir = model::tests::TestDir::new("inform-senders");
        let (store, writer) = store::Store::open(&dir).unwrap();
        let (tx, _rx) = mpsc::channel(1);
        let state = Arc::new(active::Active::new(&store, writer, Default::default(), Arc::new(KeyStore::default()), tx, apcfg::Controller::default(), Default::default()).unwrap());
        let app = inform_router(state, BODY_TIMEOUT, BODIES_IN_FLIGHT, INFORMS_IN_FLIGHT);
        let post = |from: &str, body: Body| {
            let peer = axum::extract::ConnectInfo(SocketAddr::new(from.parse::<IpAddr>().unwrap(), 4711));
            app.clone().oneshot(Request::post("/inform").extension(peer).body(body).unwrap())
        };
        // One sender (an IPv6 /64) trickles in sixteen bodies, a chunk a second.
        let mut senders = Vec::new();
        let mut slow = Vec::new();
        for i in 0..BODIES_PER_SENDER {
            let (tx, body) = trickled();
            tx.send(Ok(vec![0u8; 64])).await.unwrap();
            senders.push(tx);
            slow.push(tokio::spawn(post(&format!("2001:db8::{}", i + 1), body)));
        }
        let started = tokio::time::Instant::now();
        tokio::time::sleep(Duration::from_secs(1)).await;
        // Its seventeenth is answered at once, its body not read, while another sender's inform is read.
        let (polled, body) = watched();
        assert_eq!(post("2001:db8::99", body).await.unwrap().status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(!polled.load(Ordering::Relaxed), "its body was not read");
        let (polled, body) = watched();
        assert_eq!(post("192.0.2.1", body).await.unwrap().status(), StatusCode::BAD_REQUEST, "read: it is no packet");
        assert!(polled.load(Ordering::Relaxed));
        // The sixteen keep trickling: each is cut off ten seconds after it began.
        let feed = tokio::spawn(async move {
            loop {
                for tx in &senders {
                    let _ = tx.try_send(Ok(vec![0u8; 64]));
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
        for r in slow {
            assert_eq!(r.await.unwrap().unwrap().status(), StatusCode::REQUEST_TIMEOUT);
        }
        assert_eq!(started.elapsed().as_secs(), BODY_TIMEOUT.as_secs());
        feed.abort();
        // Their places are free again.
        assert_eq!(post("2001:db8::99", Body::from(vec![0u8; 64])).await.unwrap().status(), StatusCode::BAD_REQUEST);
        assert_eq!(BODIES_PER_SENDER, 16);
    }

    #[tokio::test(start_paused = true)]
    async fn behind_a_trusted_proxy_the_bodies_per_sender_are_counted_by_the_forwarded_address() {
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use tower::ServiceExt;
        let dir = model::tests::TestDir::new("inform-forwarded");
        let (store, writer) = store::Store::open(&dir).unwrap();
        let (tx, _rx) = mpsc::channel(1);
        let proxies = Arc::new(auth::Proxies::parse(&["192.0.2.1".to_string()]).unwrap());
        let state = Arc::new(active::Active::new(&store, writer, Default::default(), Arc::new(KeyStore::default()), tx, apcfg::Controller::default(), proxies).unwrap());
        let app = inform_router(state, BODY_TIMEOUT, BODIES_IN_FLIGHT, INFORMS_IN_FLIGHT);
        let post = |peer: [u8; 4], forwarded: &str, body: Body| {
            let peer = axum::extract::ConnectInfo(SocketAddr::from((peer, 4711)));
            app.clone().oneshot(Request::post("/inform").extension(peer).header("x-forwarded-for", forwarded).body(body).unwrap())
        };
        // Through the proxy, one AP's address trickles in its sixteen bodies.
        let mut senders = Vec::new();
        let mut slow = Vec::new();
        for _ in 0..BODIES_PER_SENDER {
            let (tx, body) = trickled();
            tx.send(Ok(vec![0u8; 64])).await.unwrap();
            senders.push(tx);
            slow.push(tokio::spawn(post([192, 0, 2, 1], "198.51.100.1", body)));
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(slow.iter().all(|r| !r.is_finished()));
        // Its seventeenth is turned away unread; another AP's, through the same proxy, is read.
        let (polled, body) = watched();
        assert_eq!(post([192, 0, 2, 1], "198.51.100.1", body).await.unwrap().status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(!polled.load(Ordering::Relaxed), "its body was not read");
        let (polled, body) = watched();
        assert_eq!(post([192, 0, 2, 1], "198.51.100.2", body).await.unwrap().status(), StatusCode::BAD_REQUEST, "read: it is no packet");
        assert!(polled.load(Ordering::Relaxed));
        drop(senders);
        for r in slow {
            assert_eq!(r.await.unwrap().unwrap().status(), StatusCode::BAD_REQUEST);
        }
        // From a peer that is no trusted proxy, its own address counts, whatever it forwards for.
        let mut senders = Vec::new();
        let mut slow = Vec::new();
        for i in 0..BODIES_PER_SENDER {
            let (tx, body) = trickled();
            tx.send(Ok(vec![0u8; 64])).await.unwrap();
            senders.push(tx);
            slow.push(tokio::spawn(post([192, 0, 2, 7], &format!("198.51.100.{}", i + 10), body)));
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        let (polled, body) = watched();
        assert_eq!(post([192, 0, 2, 7], "198.51.100.99", body).await.unwrap().status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(!polled.load(Ordering::Relaxed), "its body was not read");
        drop(senders);
        for r in slow {
            assert_eq!(r.await.unwrap().unwrap().status(), StatusCode::BAD_REQUEST);
        }
    }

    #[tokio::test]
    async fn the_advertised_address_is_the_inform_urls_host() {
        let ip = |s: &str| Some(s.parse::<std::net::IpAddr>().unwrap());
        let host = |u: &str| inform_address(u).unwrap().0;
        assert_eq!(advertised_ip(&host("http://192.0.2.1:8080/inform")).await, ip("192.0.2.1"));
        assert_eq!(advertised_ip(&host("http://[fd00::1]:8080/inform")).await, ip("fd00::1"));
    }
}
