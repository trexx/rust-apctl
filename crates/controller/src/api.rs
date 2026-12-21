//! HTTP API and live WebSocket for the web UI.

use std::sync::Arc;

use axum::Router;
use axum::extract::ws::{Message, Utf8Bytes, WebSocket, WebSocketUpgrade};
use axum::extract::rejection::{JsonRejection, PathRejection, QueryRejection};
use axum::extract::{FromRequest, FromRequestParts, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use inform::Mac;
use rusqlite::types::Value as Sql;
use rusqlite::params_from_iter;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::{Value, json};
use tokio::sync::broadcast;

use crate::clock;
use crate::connections::WEAK_SIGNAL;
use crate::engine::{AliasEdit, ClientView, DeviceView, KnownDevice, Live, LiveMsg, SharedLive};
use crate::model::{ClientSample, Ts};
use crate::series::client_name;
use crate::store::{self, Db, Store};

/// What the handlers share. Cloned for every request (and by some handlers
/// again), so it is one `Arc`: a clone is a single count, and what is kept
/// for the whole process (the insights memo) needs no `Arc` of its own.
#[derive(Clone)]
pub struct AppState(Arc<AppStateInner>);

impl std::ops::Deref for AppState {
    type Target = AppStateInner;

    fn deref(&self) -> &AppStateInner {
        &self.0
    }
}

impl AppState {
    pub fn new(inner: AppStateInner) -> Self {
        AppState(Arc::new(inner))
    }

    /// To change a test's state before it is handed out.
    #[cfg(test)]
    pub fn get_mut(&mut self) -> &mut AppStateInner {
        Arc::get_mut(&mut self.0).expect("the state is not shared yet")
    }
}

pub struct AppStateInner {
    pub store: Arc<Store>,
    /// Manufacturer names by MAC prefix (IEEE registry).
    pub vendors: crate::vendor::Vendors,
    /// The config generator (for on-demand dry runs and settings previews).
    pub renderer: crate::dryrun::RenderFn,
    pub auth: crate::auth::SharedAuth,
    /// Commands for the engine (e.g. setting aliases).
    pub engine: tokio::sync::mpsc::Sender<crate::engine::Input>,
    pub live: SharedLive,
    /// The live messages as JSON text, for the UI's sockets (see `live_json`).
    pub tx: broadcast::Sender<Utf8Bytes>,
    pub started: Ts,
    pub source: String,
    pub backups: crate::backup::Backups,
    /// Active mode: apctl answers the APs (and can upgrade them).
    pub active: bool,
    pub writer: crate::store::Writer,
    /// `--inform-url` in active mode (see `ssh::inform_url`).
    pub inform_url: Option<String>,
    /// The port apctl takes AP syslog on (`--syslog-listen`'s); None without a listener.
    pub syslog_listen: Option<u16>,
    /// The key file's keys (`--keys`), which informs fall back on (see `adopt::device_key`).
    pub keys: Arc<wire::keys::KeyStore>,
    /// What the insights views read lately (see `series::memo_read`).
    pub memo: crate::series::Memo,
    /// The engine's clock (see [`crate::shadow::Clock`]): /healthz asks it whether a capture is replayed.
    pub clock: Arc<crate::shadow::Clock>,
    /// What the threat checks keep between runs, shared with `threats::watch`.
    pub threats: Arc<crate::threats::ThreatState>,
    /// Ends the process the way a SIGTERM does (e.g. after a restore is staged).
    pub exit: Exit,
    /// Where packet captures are uploaded (active mode, with its certificate made).
    pub uploads: Option<Arc<crate::capture_tls::Uploads>>,
    /// apctl's own SSH key (active mode, which does not start without it).
    pub ssh_key: Option<Arc<crate::ssh::OwnKey>>,
    /// The SSH sessions apctl's own commands on the APs run on.
    pub ssh_runner: crate::sshrun::Runner,
    /// Clients' last link-detail reads, shared by the pages asking for them.
    pub link_reads: crate::linkdetail::Reads,
    /// Spectrum analyser reads, shared likewise.
    pub spectral_reads: crate::spectral::Reads,
}

/// A request to end the process through its one exit (the engine's queue handled,
/// then the writes committed), with the exit status to end with.
#[derive(Default)]
pub struct Exit(tokio::sync::watch::Sender<Option<u8>>);

impl Exit {
    pub fn request(&self, status: u8) {
        self.0.send_replace(Some(status));
    }

    /// Resolves once an exit is requested, with its status.
    pub async fn requested(&self) -> u8 {
        let mut asked = self.0.subscribe();
        // Never an error: the sender is `self`.
        asked.wait_for(Option::is_some).await.ok().and_then(|s| *s).unwrap_or(0)
    }

    /// The status asked for, if one was.
    pub fn status(&self) -> Option<u8> {
        *self.0.borrow()
    }
}

pub fn router(state: AppState) -> Router {
    let public = Router::new()
        // For Kubernetes probes: no login, no data.
        .route("/healthz", get(healthz))
        .route("/api/login", axum::routing::post(crate::auth::login))
        .route("/api/logout", axum::routing::post(crate::auth::logout))
        .route("/api/me", get(crate::auth::me))
        // The account, made with the setup code: before anyone can log in.
        .route("/api/setup", axum::routing::post(crate::auth::setup));
    // Routes that hand out secrets: withheld in read-only mode.
    let secret = axum::middleware::from_fn_with_state(state.clone(), crate::auth::withhold_in_read_only);
    let by_page = axum::middleware::from_fn(crate::auth::asked_by_page);
    let protected = Router::new()
        .route("/api/status", get(status))
        .route("/api/devices", get(devices))
        .route("/api/devices/{mac}", get(device))
        .route("/api/clients", get(clients))
        .route("/api/clients/names", get(client_names))
        .route("/api/clients/{mac}", get(client))
        .route("/api/clients/{mac}/controls", get(client_controls))
        // A read over SSH with the site's login: withheld in read-only mode, as the terminal is.
        .route("/api/clients/{mac}/link", get(crate::linkdetail::get).route_layer(secret.clone()).route_layer(by_page.clone()))
        .route("/api/clients/{mac}/alias", axum::routing::put(set_alias))
        .route("/api/devices/pending", get(crate::adopt::pending))
        .route("/api/devices/adopt-ssh", axum::routing::post(crate::ssh::adopt))
        .route("/api/devices/{mac}/adopt", axum::routing::post(crate::adopt::adopt))
        .route("/api/devices/{mac}/forget", axum::routing::post(crate::adopt::forget))
        .route("/api/devices/{mac}/restart", axum::routing::post(crate::actions::restart))
        .route("/api/devices/{mac}/locate", axum::routing::post(crate::actions::locate))
        .route("/api/devices/{mac}/provision", axum::routing::post(crate::actions::provision))
        .route("/api/clients/{mac}/kick", axum::routing::post(crate::actions::kick))
        .route("/api/clients/{mac}/block", axum::routing::post(crate::actions::block))
        .route("/api/clients/{mac}/lock", axum::routing::post(crate::actions::lock))
        .route(
            "/api/settings/state",
            get(state_summary).post(import_state).layer(axum::extract::DefaultBodyLimit::max(8 << 20)),
        )
        .route("/api/settings/state/new", get(crate::newsite::choices).post(crate::newsite::create))
        .route("/api/settings/state/backup", axum::routing::post(import_backup).layer(axum::extract::DefaultBodyLimit::max(crate::unf::MAX_FILE)))
        .route("/api/accounts", get(crate::auth::accounts))
        .route("/api/account/password", axum::routing::put(crate::auth::set_password))
        .route("/api/settings/site", get(crate::site::get_site).put(crate::site::put_site))
        .route("/api/settings/wlans", get(crate::settings::wlans).post(crate::settings::post_wlan))
        .route("/api/settings/wlans/{id}", axum::routing::put(crate::settings::put_wlan).delete(crate::settings::delete_wlan_route))
        .route("/api/settings/wlans/{id}/passphrase", get(crate::settings::passphrase).route_layer(secret.clone()))
        .route("/api/settings/devices/{mac}", get(crate::settings::device).put(crate::settings::put_device))
        .route("/api/settings/usergroups", get(crate::usergroups::usergroups).post(crate::usergroups::post_usergroup))
        .route("/api/settings/usergroups/{id}", axum::routing::put(crate::usergroups::put_usergroup).delete(crate::usergroups::delete_usergroup))
        .route("/api/clients/{mac}/speed-limit", axum::routing::put(crate::usergroups::put_client_group))
        .route("/api/dryrun", get(dryrun))
        .route("/api/site/activity", get(crate::insights::activity))
        .route("/api/site/top", get(crate::insights::top))
        .route("/api/site/connectivity", get(crate::connections::connectivity))
        .route("/api/connections", get(crate::connections::list))
        .route("/api/firmware", get(crate::firmware::index))
        .route("/api/firmware/check", axum::routing::post(crate::firmware::check_now))
        .route("/api/firmware/upgrade", axum::routing::post(crate::firmware::upgrade))
        .route("/api/firmware/upgrade-url", axum::routing::post(crate::firmware::upgrade_url))
        .route("/api/firmware/cancel", axum::routing::post(crate::firmware::cancel))
        .route("/api/firmware/resume", axum::routing::post(crate::firmware::resume))
        .route("/api/backups", get(crate::backup::index).post(crate::backup::create_now))
        .route("/api/backups/settings", axum::routing::put(crate::backup::put_settings))
        .route("/api/backups/file/{name}", get(crate::backup::download).delete(crate::backup::delete).route_layer(secret.clone()))
        .route("/api/backups/upload", axum::routing::post(crate::backup::upload))
        .route("/api/backups/restore", axum::routing::post(crate::backup::restore))
        .route("/api/alerts", get(crate::alerts::list))
        .route("/api/alerts/read", axum::routing::post(crate::alerts::mark_read))
        .route("/api/wlans", get(crate::insights::wlans))
        .route("/api/roaming", get(crate::connections::roaming))
        .route("/api/site/density", get(crate::insights::density))
        .route("/api/site/retries", get(crate::insights::retries))
        .route("/api/site/client-quality", get(crate::insights::client_quality))
        .route("/api/site/multicast", get(crate::insights::multicast))
        .route("/api/rf/radios", get(crate::insights::radios))
        .route("/api/rf/neighbors", get(crate::insights::neighbors))
        .route("/api/rf/spectrum", get(crate::insights::spectrum))
        .route("/api/rf/channel-plan", get(crate::channelplan::channel_plan))
        .route("/api/rf/channel-plan/apply", axum::routing::post(crate::channelai::apply_plan))
        .route("/api/rf/channel-ai", get(crate::channelai::status).put(crate::channelai::put_settings))
        .route("/api/rf/channel-ai/run", axum::routing::post(crate::channelai::run_now))
        .route("/api/rf/scan", axum::routing::post(crate::channelai::scan))
        .route("/api/rf/full-scan", axum::routing::post(crate::channelai::full_scan))
        .route("/api/devices/{mac}/captures", get(crate::packetcap::list).post(crate::packetcap::create))
        // An SSH login to the AP, as the link detail's.
        .route("/api/devices/{mac}/spectral", get(crate::spectral::get).route_layer(secret.clone()).route_layer(by_page.clone()))
        .route("/api/devices/{mac}/spectral/blocks", get(crate::spectral::other_blocks))
        .route("/api/captures/{id}/stop", axum::routing::post(crate::packetcap::stop_one))
        .route("/api/captures/{id}", axum::routing::delete(crate::packetcap::delete))
        // Packet data: withheld in read-only mode, as secrets are.
        .route("/api/captures/{id}/file", get(crate::packetcap::download).route_layer(secret.clone()))
        .route("/api/rf/threats", get(crate::threats::list))
        .route("/api/rf/threats/ack", axum::routing::put(crate::threats::ack))
        .route("/api/series/{table}", get(series))
        .route("/api/events", get(events))
        .route("/api/logs", get(logs))
        .route_layer(axum::middleware::from_fn_with_state(state.clone(), crate::auth::require_login));
    // The sockets are added after compression, which must not touch an upgrade, and are
    // only for pages of this server (checked first: the last layer runs first). A
    // terminal is a root shell on an AP: withheld in read-only mode, as secrets are.
    let socket = Router::new()
        .route("/api/ws", get(ws))
        .route("/api/devices/{mac}/terminal", get(crate::terminal::open).route_layer(secret.clone()))
        .route_layer(axum::middleware::from_fn_with_state(state.clone(), crate::auth::require_login))
        .route_layer(axum::middleware::from_fn_with_state(state.clone(), crate::auth::pages_only));
    // JSON and the UI's scripts and styles compress well (gzip only; images are left alone).
    let app = public.merge(protected).fallback(crate::web::handler).layer(tower_http::compression::CompressionLayer::new().compress_when(compressible())).merge(socket);
    with_security_headers(app).with_state(state)
}

/// On every answer, the UI's and the API's: no page of another site may frame
/// apctl's (a sibling subdomain gets the session cookie, see `Auth::same_origin`), and no
/// browser guesses a type other than the one sent.
fn with_security_headers(app: Router<AppState>) -> Router<AppState> {
    use axum::http::{HeaderValue, header};
    use tower_http::set_header::SetResponseHeaderLayer;
    let set = |name, value| SetResponseHeaderLayer::if_not_present(name, HeaderValue::from_static(value));
    app.layer(set(header::X_FRAME_OPTIONS, "DENY"))
        .layer(set(header::CONTENT_SECURITY_POLICY, "frame-ancestors 'none'"))
        .layer(set(header::X_CONTENT_TYPE_OPTIONS, "nosniff"))
}

/// What is worth compressing: the defaults (nothing tiny, no images), and no
/// octet-stream, which apctl only sends for backups, already compressed or
/// encrypted (compressing them again costs CPU and loses their length).
fn compressible() -> impl tower_http::compression::Predicate {
    use tower_http::compression::predicate::{DefaultPredicate, NotForContentType, Predicate};
    DefaultPredicate::new().and(NotForContentType::const_new("application/octet-stream"))
}

/// 409 unless apctl is the active controller. `what` says what needs it ("upgrades need").
pub fn require_active(s: &AppState, what: &str) -> Result<(), ApiError> {
    if s.active { Ok(()) } else { Err(ApiError::conflict(format!("{what} active mode: in shadow mode apctl never talks to the APs"))) }
}

/// The imported settings, as they are now.
pub fn current_state(s: &AppState) -> Result<Arc<Value>, ApiError> {
    s.live.read().unwrap().state.clone().ok_or_else(ApiError::no_state)
}

pub struct ApiError(pub StatusCode, pub String);

impl ApiError {
    pub fn internal(msg: impl Into<String>) -> Self {
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, msg.into())
    }

    /// A request that can't be done as asked (400), saying what is wrong with it.
    pub fn bad(msg: impl Into<String>) -> Self {
        ApiError(StatusCode::BAD_REQUEST, msg.into())
    }

    /// What the request names isn't there (404).
    pub fn not_found(msg: impl Into<String>) -> Self {
        ApiError(StatusCode::NOT_FOUND, msg.into())
    }

    /// The request clashes with the current state (409): shadow mode, an AP that is away, a run already going.
    pub fn conflict(msg: impl Into<String>) -> Self {
        ApiError(StatusCode::CONFLICT, msg.into())
    }

    /// Not allowed, whoever asks (403).
    pub fn forbidden(msg: impl Into<String>) -> Self {
        ApiError(StatusCode::FORBIDDEN, msg.into())
    }

    /// Needs a (valid) login (401).
    pub fn unauthorized(msg: impl Into<String>) -> Self {
        ApiError(StatusCode::UNAUTHORIZED, msg.into())
    }

    /// The AP a command is for is offline: queued, it would run whenever the AP is back.
    pub fn ap_offline() -> Self {
        Self::conflict("the AP is offline")
    }

    /// Nothing to work on: no settings were imported yet.
    pub fn no_state() -> Self {
        Self::conflict("no settings imported yet")
    }

    /// The engine thread is gone (it ended, or panicked).
    pub fn engine_stopped() -> Self {
        ApiError(StatusCode::SERVICE_UNAVAILABLE, "engine stopped".into())
    }
}

impl AppState {
    /// Hands the engine an input.
    pub async fn send(&self, input: crate::engine::Input) -> Result<(), ApiError> {
        self.engine.send(input).await.map_err(|_| ApiError::engine_stopped())
    }

    /// Hands the engine an input that answers on `rx`, and waits for the answer.
    pub async fn ask<T>(&self, input: crate::engine::Input, rx: tokio::sync::oneshot::Receiver<T>) -> Result<T, ApiError> {
        self.send(input).await?;
        rx.await.map_err(|_| ApiError::engine_stopped())
    }

    /// Records an event. Nothing to tell the caller if the engine has stopped:
    /// the action it describes is done either way.
    pub async fn note(&self, event: crate::engine::Event) {
        let _ = self.engine.send(crate::engine::Input::Note(event)).await;
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

/// An unexpected failure: the details (paths, SQL) go to the log, not to the browser.
impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        tracing::error!("request failed: {e:#}");
        ApiError::internal(INTERNAL)
    }
}

impl From<std::io::Error> for ApiError {
    fn from(e: std::io::Error) -> Self {
        ApiError::from(anyhow::Error::from(e))
    }
}

const INTERNAL: &str = "internal error (the details are in apctl's log)";

/// A blocking task that panicked or was cancelled: logged, and as unexpected
/// as any other failure to the browser (a panic message can name paths or data).
impl From<tokio::task::JoinError> for ApiError {
    fn from(e: tokio::task::JoinError) -> Self {
        ApiError::from(anyhow::Error::from(e))
    }
}

type ApiResult = Result<Json<Value>, ApiError>;

/// A MAC address from the URL or body; 400 when it isn't one.
pub fn parse_mac(s: &str) -> Result<Mac, ApiError> {
    s.parse().map_err(|_| ApiError::bad(format!("invalid MAC {s}")))
}

// axum's extractors answer a malformed request in plain text. These wrap them
// so the UI gets `{"error": ...}` like any other failure, with the same status
// and text. `Json` also stands in for axum's as a response.

/// A JSON request body (and response).
pub struct Json<T>(pub T);

/// A query string.
pub struct Query<T>(pub T);

/// A path parameter.
pub struct Path<T>(pub T);

/// A MAC address path parameter; 400 when it isn't one.
pub struct MacPath(pub Mac);

macro_rules! rejection_to_api_error {
    ($($rejection:ty),*) => {$(
        impl From<$rejection> for ApiError {
            fn from(r: $rejection) -> Self {
                ApiError(r.status(), r.body_text())
            }
        }
    )*};
}

rejection_to_api_error!(JsonRejection, QueryRejection, PathRejection);

impl<T: serde::de::DeserializeOwned, S: Send + Sync> FromRequest<S> for Json<T> {
    type Rejection = ApiError;

    async fn from_request(req: axum::extract::Request, state: &S) -> Result<Self, ApiError> {
        Ok(Json(axum::Json::<T>::from_request(req, state).await?.0))
    }
}

impl<T: Serialize> IntoResponse for Json<T> {
    fn into_response(self) -> Response {
        axum::Json(self.0).into_response()
    }
}

impl<T: serde::de::DeserializeOwned, S: Send + Sync> FromRequestParts<S> for Query<T> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, ApiError> {
        Ok(Query(axum::extract::Query::<T>::from_request_parts(parts, state).await?.0))
    }
}

impl<T: serde::de::DeserializeOwned + Send, S: Send + Sync> FromRequestParts<S> for Path<T> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, ApiError> {
        Ok(Path(axum::extract::Path::<T>::from_request_parts(parts, state).await?.0))
    }
}

impl<S: Send + Sync> FromRequestParts<S> for MacPath {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, ApiError> {
        let Path(text) = Path::<String>::from_request_parts(parts, state).await?;
        parse_mac(&text).map(MacPath)
    }
}

/// Runs a read query on the blocking pool.
pub async fn read<T: Send + 'static>(
    store: &Arc<Store>,
    db: Db,
    f: impl FnOnce(&rusqlite::Connection) -> anyhow::Result<T> + Send + 'static,
) -> Result<T, ApiError> {
    let store = store.clone();
    tokio::task::spawn_blocking(move || store.read(db, f)).await?.map_err(ApiError::from)
}

async fn status(State(s): State<AppState>) -> ApiResult {
    // Counted under the lock, serialised after it (the counters are atomics, read as they are then).
    let (counters, connected, weak, by_band, settings_unreadable) = {
        let live = s.live.read().unwrap();
        // The overview's client counters, so that it needs no client list: the
        // connected clients by radio, and how many of them have a weak signal.
        let (mut connected, mut weak, mut by_band) = (0, 0, std::collections::BTreeMap::<&str, usize>::new());
        for (_, c) in live.connected_clients() {
            connected += 1;
            weak += usize::from(c.sample.signal.is_some_and(|s| s < WEAK_SIGNAL));
            if let Some(radio) = c.sample.radio.as_deref() {
                *by_band.entry(radio).or_default() += 1;
            }
        }
        let by_band: std::collections::BTreeMap<String, usize> = by_band.into_iter().map(|(radio, n)| (radio.to_string(), n)).collect();
        (live.counters.clone(), connected, weak, by_band, live.without_settings())
    };
    Ok(Json(json!({
        "mode": if s.active { "active" } else { "shadow" },
        "source": s.source,
        "started": s.started,
        "counters": &*counters,
        "clients_connected": connected,
        "clients_by_band": by_band,
        "clients_weak": weak,
        "weak_signal_dbm": WEAK_SIGNAL,
        "settings_unreadable": settings_unreadable,
        "version": crate::backup::VERSION,
    })))
}

/// For Kubernetes probes. Fails once nothing can be stored or processed any more,
/// while every write batch is rolled back (e.g. a file system remounted read-only),
/// and while the writer's backlog stays over its limit (`Writer::behind`), but for
/// as long as a shadow capture is replayed and `BEHIND_AFTER` after.
async fn healthz(State(s): State<AppState>) -> Response {
    if s.writer.stopped() {
        return (StatusCode::SERVICE_UNAVAILABLE, "database writer stopped").into_response();
    }
    if s.writer.failing() {
        return (StatusCode::SERVICE_UNAVAILABLE, "database writes failing").into_response();
    }
    // Neither stopped nor failing, but not getting through its queue: a volume that hangs. Not
    // while a capture is replayed, which queues writes as fast as the engine makes them, and
    // not until the writer has been over the limit that long since.
    if s.writer.behind() && s.clock.since_replay().is_none_or(|d| d >= crate::store::BEHIND_AFTER) {
        return (StatusCode::SERVICE_UNAVAILABLE, "database writer behind").into_response();
    }
    // The engine thread drops its end of the queue however it ends, a panic
    // included; a panic under the live view's lock poisons it for every reader.
    if s.engine.is_closed() || s.live.is_poisoned() {
        return (StatusCode::SERVICE_UNAVAILABLE, "engine stopped").into_response();
    }
    "ok".into_response()
}

/// An AP known from the database only (see `Live::known_devices`), as a live
/// device view of it, offline: it has what its row and its page show, the rest is empty.
fn stored_view(k: &KnownDevice) -> DeviceView {
    let ap = crate::model::ApSample {
        hostname: k.hostname.clone(), model: k.model.clone(), model_display: k.model_display.clone(), version: k.version.clone(), ip: k.ip.clone(),
        ..Default::default()
    };
    DeviceView {
        snapshot: crate::model::Snapshot { ap, ..Default::default() },
        online: false, last_seen: k.last_seen, interval: 0, last_full_inform: 0, last_config_push: None,
    }
}

/// An AP's row in the device list, with `clients` connected to it.
fn device_row(mac: Mac, d: &DeviceView, clients: usize) -> DeviceRow {
    let a = &d.snapshot.ap;
    DeviceRow {
        mac, name: a.hostname.clone(), model: a.model.clone(), model_display: a.model_display.clone(), version: a.version.clone(), ip: a.ip.clone(),
        online: d.online, last_seen: d.last_seen, uptime: a.uptime, cpu: a.cpu, mem: a.mem, clients,
        uplink: d.snapshot.uplink.as_ref().map(|u| UplinkRow { speed: u.speed, up: u.up, full_duplex: u.full_duplex }),
        radios: d.snapshot.radios.iter().map(|r| RadioRow { radio: r.radio.clone(), channel: r.channel, bw: r.bw, cu_total: r.cu_total, clients: r.num_sta }).collect(),
    }
}

/// An AP in the device list: what the overview's cards show. The rest is on its page.
#[derive(Serialize)]
struct DeviceRow {
    mac: Mac,
    name: Option<String>,
    model: Option<String>,
    model_display: Option<String>,
    version: Option<String>,
    ip: Option<String>,
    online: bool,
    last_seen: Ts,
    uptime: Option<i64>,
    cpu: Option<f64>,
    mem: Option<f64>,
    clients: usize,
    uplink: Option<UplinkRow>,
    radios: Vec<RadioRow>,
}

#[derive(Serialize)]
struct UplinkRow {
    speed: Option<i64>,
    up: Option<bool>,
    full_duplex: Option<bool>,
}

#[derive(Serialize)]
struct RadioRow {
    radio: String,
    channel: Option<i64>,
    bw: Option<i64>,
    cu_total: Option<i64>,
    clients: i64,
}

async fn devices(State(s): State<AppState>) -> Json<Vec<DeviceRow>> {
    // The rows are copied out under the lock (a few short strings each) and
    // serialised after it.
    let list = {
        let live = s.live.read().unwrap();
        // Connected clients per AP, counted in one pass.
        let mut per_ap: std::collections::HashMap<Mac, usize> = std::collections::HashMap::new();
        for (_, c) in live.connected_clients() {
            *per_ap.entry(c.sample.ap_mac).or_default() += 1;
        }
        let mut list: Vec<DeviceRow> = live.devices.iter().map(|(mac, d)| device_row(*mac, d, per_ap.get(mac).copied().unwrap_or(0))).collect();
        // Then the APs not reporting since apctl started, by MAC as the others.
        let mut stored: Vec<DeviceRow> = live.known_devices.iter().map(|(mac, k)| device_row(*mac, &stored_view(k), 0)).collect();
        stored.sort_unstable_by_key(|d| d.mac);
        list.append(&mut stored);
        list
    };
    Json(list)
}

/// An AP's page: its view, its connected clients (without their multicast tables,
/// as the client list sends them), and whether it is blinking to be found.
#[derive(Serialize)]
struct DeviceDetail<'a> {
    device: DeviceOut<'a>,
    clients: Vec<ListedView<'a>>,
    locating: bool,
    /// The manufacturer of the switch or router its uplink is plugged into, by the
    /// MAC it reports over LLDP.
    uplink_vendor: Option<&'a str>,
}

#[derive(Serialize)]
struct DeviceOut<'a> {
    #[serde(flatten)]
    view: &'a DeviceView,
    /// Known from the database only: it has not reported since apctl started.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    stored_only: bool,
}

async fn device(State(s): State<AppState>, MacPath(mac): MacPath) -> Result<Response, ApiError> {
    // Copied out under the lock (the clients' samples are shared), and serialised after it.
    let (view, clients, locating, stored_only) = {
        let live = s.live.read().unwrap();
        match (live.devices.get(&mac), live.known_devices.get(&mac)) {
            (Some(d), _) => {
                let clients: Vec<_> = live.connected_clients().map(|(_, c)| c).filter(|c| c.sample.ap_mac == mac).cloned().collect();
                (d.clone(), clients, crate::actions::locating(&live, &mac), false)
            }
            // Known but not reporting since apctl started: offline, with what was stored.
            (None, Some(k)) => (stored_view(k), Vec::new(), false, true),
            (None, None) => return Err(ApiError::not_found("unknown device")),
        }
    };
    let clients = clients.iter().map(ListedView::new).collect();
    let neighbor = view.snapshot.uplink.as_ref().and_then(|u| u.neighbor.as_ref());
    // As for a BSSID: a locally administered MAC on a router or bridge is no phone's privacy MAC.
    let uplink_vendor = neighbor.and_then(|n| s.vendors.lookup_str(&n.chassis_id));
    Ok(Json(DeviceDetail { device: DeviceOut { view: &view, stored_only }, clients, locating, uplink_vendor }).into_response())
}

/// A client as its page shows it: its view, plus its name, manufacturer and controls.
/// The list sends less (`ListedClient`).
#[derive(Serialize)]
struct ClientRow<'a> {
    #[serde(flatten)]
    view: &'a ClientView,
    alias: Option<&'a str>,
    note: Option<&'a str>,
    vendor: Option<&'a str>,
    #[serde(flatten)]
    controls: crate::actions::Controls<'a>,
}

/// A client in the client list: the smaller view, its name, and the name of the AP it is on.
/// The manufacturer and the controls are only on its page.
#[derive(Serialize)]
struct ListedClient<'a> {
    #[serde(flatten)]
    view: ListedView<'a>,
    alias: Option<&'a str>,
    note: Option<&'a str>,
    /// Null when that AP has no name (see `series::ap_name_of`), or was forgotten.
    ap_name: Option<&'a str>,
}

/// A client's view as the list (and an AP's page) sends it: the sample with only what the lists
/// show. The multicast tables (with the peers in its groups), the counters and the rest are only
/// on the client's own page, so the list of every client of the past year doesn't carry them.
#[derive(Serialize)]
struct ListedView<'a> {
    sample: ListedSample<'a>,
    connected: bool,
    last_seen: Ts,
}

impl<'a> ListedView<'a> {
    fn new(view: &'a ClientView) -> ListedView<'a> {
        // In full, so that a field added to the view is a compile error here rather than missing from the list.
        let ClientView { sample, connected, first_seen: _, last_seen, assoc_start: _, tx_retry_pct: _ } = view;
        ListedView { sample: ListedSample(sample), connected: *connected, last_seen: *last_seen }
    }
}

/// A sample, serialised with only the fields the lists read.
struct ListedSample<'a>(&'a ClientSample);

impl Serialize for ListedSample<'_> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        // Destructured in full, as above: a new field must be added here too, or left out by name.
        macro_rules! only {
            ($($f:ident),*; not $($g:ident),*) => {{
                let ClientSample { $($f,)* $($g: _,)* } = self.0;
                let mut st = s.serialize_struct("ClientSample", [$(stringify!($f)),*].len())?;
                $(st.serialize_field(stringify!($f), $f)?;)*
                st.end()
            }};
        }
        only!(
            mac, ap_mac, essid, radio, channel, hostname, ip, signal, tx_rate, rx_rate, uptime, wifi_gen, nss;
            not multicast, tx_packets, rx_packets, bssid, noise, tx_bytes, rx_bytes, tx_retries, wifi_tx_attempts, wifi_tx_dropped, ap_uptime, satisfaction, latency_avg, power_save, tcp_tx_latency, tcp_rx_latency
        )
    }
}

type ClientCopy = (ClientView, Option<crate::engine::Alias>);

#[derive(Deserialize)]
struct ClientsQuery {
    /// Only the connected clients.
    #[serde(default)]
    connected: bool,
}

/// Every client: the ones seen in this run and the ones restored from the
/// database at start (`Engine::restore` loads them all, so the live view is
/// the whole list); with `?connected=true`, only the connected ones.
async fn clients(State(s): State<AppState>, Query(q): Query<ClientsQuery>) -> Response {
    // What each client's entry needs, copied under the lock (the samples are
    // shared, the rest is small); the serialising happens after it.
    // The APs' names once each, rather than once per client.
    let (list, ap_names) = {
        let live = s.live.read().unwrap();
        let pick = |(mac, c): (&Mac, &ClientView)| (c.clone(), live.aliases.get(mac).cloned());
        let list: Vec<ClientCopy> = if q.connected { live.connected_clients().map(pick).collect() } else { live.clients.iter().map(pick).collect() };
        let aps = live.devices.keys().chain(live.known_devices.keys());
        let ap_names: std::collections::HashMap<Mac, String> = aps.filter_map(|m| Some((*m, crate::series::ap_name_of(&live, m)?))).collect();
        (list, ap_names)
    };
    let rows: Vec<ListedClient> = list
        .iter()
        .map(|(view, alias)| ListedClient {
            view: ListedView::new(view),
            alias: alias.as_ref().and_then(|a| a.alias.as_deref()),
            note: alias.as_ref().and_then(|a| a.note.as_deref()),
            ap_name: ap_names.get(&view.sample.ap_mac).map(String::as_str),
        })
        .collect();
    Json(rows).into_response()
}

/// Each named client's display name (its alias, else its hostname) by MAC:
/// what event lists and links show, without the client list's samples.
async fn client_names(State(s): State<AppState>) -> Json<std::collections::HashMap<String, String>> {
    let live = s.live.read().unwrap();
    let names = live
        .clients
        .keys()
        .filter_map(|mac| Some((mac.to_string(), client_name(&live, Some(*mac))?.to_string())))
        .collect();
    Json(names)
}

/// A client's page: its view (with the multicast tables), plus the peers in its multicast groups.
#[derive(Serialize)]
struct ClientPage<'a> {
    #[serde(flatten)]
    client: ClientRow<'a>,
    /// For each group it joined, the other connected clients that joined it too (groups without any are left out).
    peers: std::collections::BTreeMap<String, Vec<Peer>>,
}

/// Another client in a multicast group, by its display name (else its MAC).
#[derive(Serialize)]
struct Peer {
    mac: Mac,
    name: String,
}

/// The other connected clients in each of `groups`, sorted by name: a scan of the connected clients,
/// made only for a client that joined some.
fn multicast_peers(live: &Live, mac: &Mac, groups: &[String]) -> std::collections::BTreeMap<String, Vec<Peer>> {
    let mut by: std::collections::BTreeMap<String, Vec<Peer>> = std::collections::BTreeMap::new();
    if groups.is_empty() {
        return by;
    }
    for (m, c) in live.connected_clients().filter(|(m, _)| *m != mac) {
        let Some(joined) = c.sample.multicast.as_ref().map(|x| &x.memberships) else { continue };
        let mut shared = joined.iter().filter(|g| groups.contains(g)).peekable();
        if shared.peek().is_none() {
            continue;
        }
        let name = client_name(live, Some(*m)).map_or_else(|| m.to_string(), str::to_string);
        for g in shared {
            by.entry(g.clone()).or_default().push(Peer { mac: *m, name: name.clone() });
        }
    }
    for peers in by.values_mut() {
        peers.sort_by_cached_key(|p| p.name.to_lowercase());
    }
    by
}

async fn client(State(s): State<AppState>, MacPath(mac): MacPath) -> Result<Response, ApiError> {
    let (view, alias, state, peers) = {
        let live = s.live.read().unwrap();
        let view = live.clients.get(&mac).cloned().ok_or_else(|| ApiError::not_found("unknown client"))?;
        let peers = multicast_peers(&live, &mac, view.sample.multicast.as_ref().map_or(&[], |m| &m.memberships));
        (view, live.aliases.get(&mac).cloned().unwrap_or_default(), live.state.clone(), peers)
    };
    let row = ClientRow {
        view: &view,
        alias: alias.alias.as_deref(),
        note: alias.note.as_deref(),
        vendor: s.vendors.lookup(&mac),
        controls: crate::actions::controls(state.as_deref(), &mac),
    };
    Ok(Json(ClientPage { client: row, peers }).into_response())
}

/// GET /api/clients/{mac}/controls: a client's block, lock and own speed limit as the
/// settings have them (`blocked`, `locked_to`, `usergroup_id`, as its page gets them), for
/// any MAC: also one no AP ever listed (it only failed to join) or one forgotten since,
/// which `client` answers 404 for. False and nulls when the settings have no entry.
async fn client_controls(State(s): State<AppState>, MacPath(mac): MacPath) -> Response {
    let state = s.live.read().unwrap().state.clone();
    Json(crate::actions::controls(state.as_deref(), &mac)).into_response()
}

async fn state_summary(State(s): State<AppState>) -> ApiResult {
    // Summarised after the lock is released.
    let (imported_at, state) = {
        let live = s.live.read().unwrap();
        (live.state_imported_at, live.state.clone())
    };
    Ok(Json(json!({ "imported_at": imported_at, "summary": state.as_deref().map(crate::dryrun::summarize_state) })))
}

/// Replaces the imported controller settings with an `informdump import` snapshot.
async fn import_state(State(s): State<AppState>, Json(state): Json<Value>) -> ApiResult {
    crate::dryrun::validate_state(&state).map_err(|e| ApiError::bad(format!("{e:#}")))?;
    s.send(crate::engine::Input::SetState { ts: clock::now_ts(), state }).await?;
    Ok(Json(json!({ "ok": true })))
}

/// Replaces the imported controller settings with those of a backup of the official
/// controller (a `.unf` file, [`crate::unf`]); answers with what it held.
async fn import_backup(State(s): State<AppState>, body: axum::body::Bytes) -> ApiResult {
    let (state, info) = tokio::task::spawn_blocking(move || crate::unf::read(body.into())).await?.map_err(|e| ApiError::bad(format!("{e:#}")))?;
    crate::dryrun::validate_state(&state).map_err(|e| ApiError::bad(format!("{e:#}")))?;
    // Counted as the settings summary counts them (`dryrun::summarize_state`): the site's.
    let docs = |k: &'static str| crate::settings::docs(&state, k);
    let aps = docs("devices").filter(|d| d["type"] == "uap");
    let (aps, with_keys) = aps.fold((0, 0), |(n, k), d| (n + 1, k + usize::from(d["x_authkey"].as_str().is_some_and(|k| inform::parse_key::<16>(k).is_ok()))));
    let (wlans, clients) = (crate::settings::listed_wlans(&state).count(), docs("clients").count());
    let summary = json!({ "ok": true, "version": info.version, "aps": aps, "aps_with_keys": with_keys, "wlans": wlans, "clients": clients });
    s.send(crate::engine::Input::SetState { ts: clock::now_ts(), state }).await?;
    Ok(Json(summary))
}

/// Dry-run status: for each AP, what apctl would push now compared with the last
/// config the other controller pushed; plus the comparisons made at each push.
async fn dryrun(State(s): State<AppState>) -> Result<Json<DryRunStatus>, ApiError> {
    // What each AP's render needs, copied under a short lock: the unredacted
    // config seen in this run when there is one. Only full configs count: a
    // management-only push says nothing about system_cfg (nor, after a restart,
    // one without mgmt_cfg about mgmt_cfg).
    let (state, aps) = {
        let live = s.live.read().unwrap();
        let aps: Vec<_> = live
            .devices
            .iter()
            .map(|(mac, d)| {
                let seen = live.last_config.get(mac).filter(|c| c.complete()).cloned();
                (*mac, d.snapshot.ap.hostname.clone(), d.snapshot.ap.cfgversion.clone(), seen, live.raw_informs.get(mac).cloned())
            })
            .collect();
        (live.state.clone(), aps)
    };
    // Then from the database, in one go: the stored redacted copy for APs not
    // pushed to since start (a full one, as above), and the comparisons made at each push.
    let need: Vec<Mac> = aps.iter().filter(|a| a.3.is_none()).map(|a| a.0).collect();
    let (stored, history, (history_total, history_matches)) = read(&s.store, Db::Config, move |c| {
        let stored: std::collections::HashMap<Mac, Arc<_>> = if need.is_empty() {
            Default::default()
        } else {
            crate::store::stored_pushes(c, Some(&need))?.into_iter().filter(|(_, p)| p.complete()).map(|(mac, p)| (mac, Arc::new(p))).collect()
        };
        // Without the diffs' text, which older rows have and the history never shows (only the counts); text that isn't JSON becomes null.
        let mut stmt = c.prepare_cached(
            "SELECT id, ts, mac, matches, CASE WHEN json_valid(comparison) THEN json_remove(comparison, '$.mgmt_cfg.diff', '$.system_cfg.diff') END
             FROM dryrun_results ORDER BY ts DESC LIMIT 100",
        )?;
        let history = stmt
            .query_map([], |r| Ok(DryRunHistory { id: r.get(0)?, ts: r.get(1)?, mac: r.get(2)?, matches: r.get(3)?, comparison: raw_json(r.get(4)?) }))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        // Of all those stored (the list is the newest only), and how many matched.
        let counts = c.prepare_cached("SELECT COUNT(*), COALESCE(SUM(matches != 0), 0) FROM dryrun_results")?.query_row([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok((stored, history, counts))
    })
    .await?;

    // The renders run on the blocking pool.
    let renderer = s.renderer.clone();
    let active = s.active;
    let devices = tokio::task::spawn_blocking(move || {
        // The settings' AP records by MAC, looked up once (the first for a MAC counts).
        let mut docs: std::collections::HashMap<Mac, &Value> = std::collections::HashMap::new();
        for d in state.as_deref().and_then(|st| st["devices"].as_array()).into_iter().flatten() {
            if let Some(mac) = d["mac"].as_str().and_then(|m| m.parse().ok()) {
                docs.entry(mac).or_insert(d);
            }
        }
        let mut stored = stored;
        let mut devices = Vec::new();
        for (mac, name, running_version, seen, inform) in aps {
            let actual = seen.map(|c| (c, false)).or_else(|| stored.remove(&mac).map(|c| (c, true)));
            let settings_stale = settings_stale(active, docs.get(&mac).and_then(|d| d["cfgversion"].as_str()), running_version.as_deref());
            let entry = |status| DryRunDevice { mac, name: name.clone(), status, settings_stale, comparison: None, against_redacted: None, error: None };
            let Some(state) = state.as_deref() else {
                devices.push(entry(DryRunState::NoSettings));
                continue;
            };
            let Some((actual, redacted)) = actual else {
                devices.push(entry(DryRunState::NoConfigSeen));
                continue;
            };
            let req = crate::dryrun::RenderRequest {
                state,
                device_mac: &mac.to_string(),
                inform: inform.as_deref(),
                cfgversion: actual.cfgversion.as_deref().unwrap_or(""),
                previous_system_cfg: Some(&actual.system_cfg),
            };
            match renderer(&req) {
                Ok(ours) => {
                    let c = crate::dryrun::compare(&ours, &actual.mgmt_cfg, &actual.system_cfg, redacted, true);
                    let status = if c.mgmt_cfg.identical && c.system_cfg.identical {
                        DryRunState::Match
                    } else if c.matches() {
                        DryRunState::Equivalent
                    } else {
                        DryRunState::Differs
                    };
                    devices.push(DryRunDevice { comparison: Some(c), against_redacted: Some(redacted), ..entry(status) });
                }
                Err(e) => devices.push(DryRunDevice { error: Some(format!("{e:#}")), ..entry(DryRunState::Error) }),
            }
        }
        devices
    })
    .await?;
    Ok(Json(DryRunStatus { devices, history, history_total, history_matches }))
}

/// A comparison made at a push, as stored.
#[derive(Serialize)]
struct DryRunHistory {
    /// The row's id: what the page keys the comparisons by.
    id: i64,
    ts: Ts,
    mac: String,
    matches: bool,
    comparison: Option<Box<RawValue>>,
}

#[derive(Serialize)]
struct DryRunStatus {
    devices: Vec<DryRunDevice>,
    /// The newest comparisons made at a push.
    history: Vec<DryRunHistory>,
    /// How many comparisons are stored, and how many of them matched.
    history_total: i64,
    history_matches: i64,
}

/// The imported settings record the cfgversion the other controller expected
/// for each AP at import time. If the AP now runs another one, that controller
/// has pushed new config since: the settings are probably out of date. Never in
/// active mode, where the version an AP runs is apctl's own (see
/// `active::decide_version`) and a re-import would undo apctl's edits.
fn settings_stale(active: bool, imported: Option<&str>, running: Option<&str>) -> bool {
    !active && matches!((imported, running), (Some(a), Some(b)) if a != b)
}

/// An AP's dry run now: how what apctl would push compares with what it runs.
#[derive(Serialize)]
struct DryRunDevice {
    mac: Mac,
    name: Option<String>,
    status: DryRunState,
    /// The AP runs another cfgversion than the imported settings expect.
    settings_stale: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    comparison: Option<crate::dryrun::Comparison>,
    /// Compared with the stored copy, whose secrets are masked.
    #[serde(skip_serializing_if = "Option::is_none")]
    against_redacted: Option<bool>,
    /// Why the render failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum DryRunState {
    /// Nothing to render from: no settings imported.
    NoSettings,
    /// No full config pushed to the AP seen yet.
    NoConfigSeen,
    /// Identical configs.
    Match,
    /// The same settings, in other words (see `dryrun::compare`).
    Equivalent,
    Differs,
    Error,
}

#[derive(Deserialize)]
struct AliasBody {
    alias: Option<String>,
    note: Option<String>,
}

/// Sets (or, with empty values, clears) a client's alias and note.
async fn set_alias(
    State(s): State<AppState>,
    MacPath(mac): MacPath,
    Json(body): Json<AliasBody>,
) -> ApiResult {
    if let Some(e) = crate::engine::alias_error(body.alias.as_deref(), body.note.as_deref()) {
        return Err(ApiError::bad(e));
    }
    let entries = vec![AliasEdit { mac, alias: body.alias, note: body.note }];
    let input = crate::engine::Input::SetAliases { ts: clock::now_ts(), entries };
    s.send(input).await?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct SeriesQuery {
    /// Key values in the table's key order, comma-separated (e.g. `mac,radio`).
    key: String,
    /// The numbers wanted, comma-separated (e.g. `cpu,mem`): every one if not given.
    fields: Option<String>,
    /// Seconds back from the window's end, where there is no `from` (an hour by default): the web's live charts send it without `to`, so the window ends at the server's now.
    range: Option<Ts>,
    from: Option<Ts>,
    to: Option<Ts>,
}

async fn series(State(s): State<AppState>, Path(table): Path<String>, Query(q): Query<SeriesQuery>) -> Result<Json<store::Series>, ApiError> {
    let t = store::table(&table).ok_or_else(|| ApiError::bad(format!("unknown series {table}")))?;
    // A MAC (or BSSID) in any form it is written in is looked up as stored.
    let keys: Vec<String> = q.key.split(',').map(|k| k.parse::<Mac>().map_or_else(|_| k.to_string(), |m| m.to_string())).collect();
    if keys.len() != t.keys.len() {
        return Err(ApiError::bad(format!("{table} needs key {}", t.keys.join(","))));
    }
    let only = q.fields.as_deref().map(|f| t.numbers_named(f)).transpose().map_err(|f| ApiError::bad(format!("{table} has no field {f}")))?;
    // An hour by default. No shortest window: a live chart asks for what is newer than its last sample.
    let (from, to, tier) = crate::series::bounded(q.from, q.to, q.range.unwrap_or(3600));
    Ok(Json(read(&s.store, Db::Metrics, move |c| store::series(c, t, &keys, only.as_deref(), from, to, tier)).await?))
}

/// A WHERE clause made of optional filters, with numbered parameters.
#[derive(Default)]
struct Where {
    cond: Vec<String>,
    params: Vec<Sql>,
}

impl Where {
    /// Adds a condition; its `?` stands for `value`.
    fn and(&mut self, sql: &str, value: Sql) {
        let mark = self.param(value);
        self.cond.push(sql.replace('?', &mark));
    }

    /// Adds a parameter, and returns its placeholder (`?N`) for SQL written outside the conditions.
    fn param(&mut self, value: Sql) -> String {
        self.params.push(value);
        format!("?{}", self.params.len())
    }

    fn sql(&self) -> String {
        if self.cond.is_empty() { "1 = 1".into() } else { self.cond.join(" AND ") }
    }
}

#[derive(Deserialize)]
struct EventQuery {
    /// MACs in any form a MAC is written in (else 400).
    device: Option<Mac>,
    client: Option<Mac>,
    kind: Option<String>,
    limit: Option<i64>,
    /// Only the events stored after the one with this id (a list catching up).
    after: Option<i64>,
}

/// A stored JSON column, passed on as stored; text that isn't JSON becomes null.
fn raw_json(text: Option<String>) -> Option<Box<RawValue>> {
    text.and_then(|t| RawValue::from_string(t).ok())
}

#[derive(Serialize)]
struct EventRow {
    id: i64,
    ts: Ts,
    kind: String,
    device_mac: Option<String>,
    client_mac: Option<String>,
    data: Option<Box<RawValue>>,
}

/// The event kinds starting with `prefix`, read from the kind index one kind
/// at a time (a handful of lookups, however many events there are).
fn kinds_with_prefix(c: &rusqlite::Connection, prefix: &str) -> rusqlite::Result<Vec<String>> {
    let mut stmt = c.prepare_cached(
        "WITH RECURSIVE k(kind) AS (
            SELECT (SELECT MIN(kind) FROM events WHERE kind >= ?1 AND kind < ?2)
            UNION ALL SELECT (SELECT MIN(kind) FROM events WHERE kind > k.kind AND kind < ?2) FROM k WHERE k.kind IS NOT NULL)
         SELECT kind FROM k WHERE kind IS NOT NULL",
    )?;
    stmt.query_map((prefix, format!("{prefix}{}", char::MAX)), |r| r.get(0))?.collect()
}

/// A list catching up over at most this many rows (by id) reads them all by id.
const CATCH_UP_SCAN: i64 = 10_000;

/// Whether a list catching up on the rows of `table` stored after `after`
/// reads them by id (the rowid), which visits every row stored since: when
/// there are few. An index on the filters would walk back through every older
/// row when fewer than the limit are new; but over many rows (a list filtered
/// to something rare, whose newest row is old) it serves better, as without
/// `after`, which then only drops the older rows.
fn catch_up_by_id(c: &rusqlite::Connection, table: &str, after: Option<i64>) -> rusqlite::Result<bool> {
    let Some(after) = after else { return Ok(false) };
    let newest: i64 = c.prepare_cached(&format!("SELECT coalesce(max(id), 0) FROM {table}"))?.query_row([], |r| r.get(0))?;
    // Saturating: `after` comes from the client, and i64::MIN would wrap to "few".
    Ok(newest.saturating_sub(after) <= CATCH_UP_SCAN)
}

async fn events(State(s): State<AppState>, Query(q): Query<EventQuery>) -> Result<Json<Vec<EventRow>>, ApiError> {
    let mut w = Where::default();
    if let Some(d) = q.device {
        w.and("device_mac = ?", Sql::Text(d.to_string()));
    }
    if let Some(c) = q.client {
        w.and("client_mac = ?", Sql::Text(c.to_string()));
    }
    // Prefix match, so `client` selects all client events; several kinds
    // can be given separated by commas.
    let prefixes: Vec<String> = q.kind.iter().flat_map(|k| k.split(',')).map(|k| k.trim().to_ascii_lowercase()).filter(|k| !k.is_empty()).take(10).collect();
    let limit = q.limit.unwrap_or(200).clamp(1, 2000);
    let after = q.after;
    const COLUMNS: &str = "ts, kind, device_mac, client_mac, data, id";
    let rows = read(&s.store, Db::Config, move |c| {
        let mut kinds: Vec<String> = Vec::new();
        for p in &prefixes {
            kinds.extend(kinds_with_prefix(c, p)?);
        }
        kinds.sort();
        kinds.dedup();
        if !prefixes.is_empty() && kinds.is_empty() {
            return Ok(vec![]);
        }
        let by_id = catch_up_by_id(c, "events", after)?;
        // Bound, as every value is, so that each shape of query is compiled once per connection.
        let limit = w.param(Sql::Integer(limit));
        if let Some(after) = after.filter(|_| !by_id) {
            // Unary plus: not by the rowid range, which would visit every event since.
            w.and("+id > ?", Sql::Integer(after));
        }
        let sql = if let Some(after) = after.filter(|_| by_id) {
            w.and("id > ?", Sql::Integer(after));
            if !kinds.is_empty() {
                let marks: Vec<String> = kinds.into_iter().map(|k| w.param(Sql::Text(k))).collect();
                w.cond.push(format!("kind IN ({})", marks.join(", ")));
            }
            format!("SELECT {COLUMNS} FROM events NOT INDEXED WHERE {} ORDER BY ts DESC, id DESC LIMIT {limit}", w.sql())
        } else if kinds.is_empty() {
            format!("SELECT {COLUMNS} FROM events WHERE {} ORDER BY ts DESC, id DESC LIMIT {limit}", w.sql())
        } else {
            // The newest of each matching kind from the (kind, ts) index, or for
            // a device its (device_mac, kind, ts) one, then the newest of those:
            // each reads no more than the limit, and a kind not there reads
            // nothing. (For a client, the kind's events are walked until enough
            // are the client's: the pages never ask for that.)
            let filters = w.sql();
            let parts: Vec<String> = kinds
                .into_iter()
                .map(|k| format!("SELECT * FROM (SELECT {COLUMNS} FROM events WHERE {filters} AND kind = {} ORDER BY ts DESC, id DESC LIMIT {limit})", w.param(Sql::Text(k))))
                .collect();
            format!("{} ORDER BY ts DESC, id DESC LIMIT {limit}", parts.join(" UNION ALL "))
        };
        let mut stmt = c.prepare_cached(&sql)?;
        let rows = stmt
            .query_map(params_from_iter(w.params), |r| {
                Ok(EventRow { id: r.get(5)?, ts: r.get(0)?, kind: r.get(1)?, device_mac: r.get(2)?, client_mac: r.get(3)?, data: raw_json(r.get(4)?) })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    })
    .await?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
struct LogQuery {
    /// In any form a MAC is written in (else 400).
    device: Option<Mac>,
    /// Full-text query (SQLite FTS5 syntax).
    q: Option<String>,
    limit: Option<i64>,
    /// Only the lines stored after the one with this id (a list catching up).
    after: Option<i64>,
}

/// The SQL for a log query, newest first; `by_id` as `catch_up_by_id` decides.
fn logs_sql(w: &mut Where, device: Option<Mac>, search: Option<&str>, after: Option<i64>, by_id: bool, limit: i64) -> String {
    const COLUMNS: &str = "l.ts, l.device_mac, l.src_ip, l.severity, l.program, l.msg, l.id";
    // Bound, as every value is, so that each shape of query is compiled once per connection.
    let limit = w.param(Sql::Integer(limit));
    if let Some(text) = search {
        // Quote each word so user input cannot break FTS syntax; words are ANDed. A
        // control character goes first: FTS5 reads the query as a C string, so a NUL
        // would end it inside the quotes.
        let quoted = |w: &str| format!("\"{}\"", w.replace(char::is_control, "").replace('"', "\"\""));
        let fts: Vec<String> = text.split_whitespace().map(quoted).collect();
        w.and("logs_fts MATCH ?", Sql::Text(fts.join(" ")));
    }
    if let Some(d) = device {
        w.and("l.device_mac = ?", Sql::Text(d.to_string()));
    }
    if search.is_some() {
        // The newest matches straight from the full-text index, which can
        // stop at the limit (a line's id is its rowid there, and ids rise
        // with time); then in time order, as without a search.
        if let Some(after) = after {
            w.and("logs_fts.rowid > ?", Sql::Integer(after));
        }
        return format!(
            "SELECT * FROM (SELECT {COLUMNS} FROM logs_fts CROSS JOIN logs l ON l.id = logs_fts.rowid WHERE {} ORDER BY logs_fts.rowid DESC LIMIT {limit}) ORDER BY ts DESC, id DESC",
            w.sql()
        );
    }
    // Catching up over few lines, they are read by id (see `catch_up_by_id`);
    // over many, from an index (the unary plus keeps the rowid range out).
    let from = match after {
        Some(after) if by_id => {
            w.and("l.id > ?", Sql::Integer(after));
            "logs l NOT INDEXED"
        }
        Some(after) => {
            w.and("+l.id > ?", Sql::Integer(after));
            "logs l"
        }
        None => "logs l",
    };
    format!("SELECT {COLUMNS} FROM {from} WHERE {} ORDER BY l.ts DESC, l.id DESC LIMIT {limit}", w.sql())
}

/// A stored syslog line.
#[derive(Serialize)]
struct LogRow {
    id: i64,
    ts: Ts,
    device_mac: Option<String>,
    src_ip: Option<String>,
    severity: Option<i64>,
    program: Option<String>,
    msg: String,
}

async fn logs(State(s): State<AppState>, Query(q): Query<LogQuery>) -> Result<Json<Vec<LogRow>>, ApiError> {
    let device = q.device;
    let search = q.q.as_deref().filter(|t| !t.trim().is_empty());
    let limit = q.limit.unwrap_or(500).clamp(1, 5000);
    let (search, after) = (search.map(str::to_string), q.after);
    let rows = read(&s.store, Db::Logs, move |c| {
        let by_id = search.is_none() && catch_up_by_id(c, "logs", after)?;
        let mut w = Where::default();
        let sql = logs_sql(&mut w, device, search.as_deref(), after, by_id, limit);
        let mut stmt = c.prepare_cached(&sql)?;
        let rows = stmt
            .query_map(params_from_iter(w.params), |r| {
                Ok(LogRow {
                    id: r.get(6)?, ts: r.get(0)?, device_mac: r.get(1)?, src_ip: r.get(2)?, severity: r.get(3)?, program: r.get(4)?, msg: r.get(5)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    })
    .await?;
    Ok(Json(rows))
}

async fn ws(State(s): State<AppState>, session: Option<axum::Extension<crate::auth::SessionId>>, upgrade: WebSocketUpgrade) -> Response {
    let rx = s.tx.subscribe();
    // The session require_login let the request in with, which the socket keeps checking.
    let (auth, session) = (s.auth.clone(), session.map(|s| s.0.hash));
    upgrade.read_buffer_size(LIVE_FRAME).max_frame_size(LIVE_FRAME).max_message_size(LIVE_FRAME).on_upgrade(move |socket| live_socket(socket, rx, auth, session, PING))
}

/// The most a frame, and a message, from a page may hold on the live socket:
/// it sends nothing but control frames (pongs to [`PING`]s, and its close: 125 bytes at most).
/// A bigger one closes the socket before it is read in. Its read buffer is
/// this size too: tungstenite holds the buffer while the socket is open and
/// zero-fills it on every read, once per message sent (128 KiB by default).
const LIVE_FRAME: usize = 1 << 10;

/// How often an open socket checks that its session is still there.
const SESSION_RECHECK: std::time::Duration = std::time::Duration::from_secs(30);

/// Tells a client that missed messages to refetch rather than dropping it.
const RESYNC: &str = r#"{"type":"resync"}"#;

/// How often a socket pings its page (the live socket and the terminal). A
/// browser answers with a pong, which no script sees: each ping also comes
/// with [`PING_TEXT`], which a page can watch for (the page takes 75 s
/// without a frame, two and a half pings, as a dead socket).
pub(crate) const PING: std::time::Duration = std::time::Duration::from_secs(30);
/// How many pings in a row a page may leave unanswered (while its frames are
/// read): then it has gone (a laptop asleep, a network change, a proxy that
/// dropped the connection). Anything from the page answers, as a pong does.
pub(crate) const UNANSWERED: u32 = 3;
/// What a socket sends its page as text with each ping.
pub(crate) const PING_TEXT: &str = r#"{"type":"ping"}"#;
/// How long a page may take to take in a frame: one that takes in nothing
/// for that long has gone.
pub(crate) const SEND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);
/// How long a page has to answer a close.
const CLOSING: std::time::Duration = std::time::Duration::from_secs(2);

/// Sends a page a frame; false when it has gone, or took in nothing for [`SEND_TIMEOUT`].
pub(crate) async fn send(socket: &mut WebSocket, msg: Message) -> bool {
    matches!(tokio::time::timeout(SEND_TIMEOUT, socket.send(msg)).await, Ok(Ok(())))
}

/// A socket's pings, `every` apart from `every` after it opened. A loop held up
/// (a slow send, a stalled runtime) sends the next one `every` after it resumes,
/// never the missed ones back to back, so a page always has a ping's time to answer.
pub(crate) fn pings(every: std::time::Duration) -> tokio::time::Interval {
    let mut pings = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
    pings.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    pings
}

/// Pings a page: a ping, then [`PING_TEXT`]. False when it has gone.
pub(crate) async fn ping(socket: &mut WebSocket) -> bool {
    send(socket, Message::Ping(Default::default())).await && send(socket, Message::Text(Utf8Bytes::from_static(PING_TEXT))).await
}

/// Closes a socket with `frame` (unless the page has gone), then drops what the
/// page sends until it answers the close, for [`CLOSING`] at most: closing with
/// its frames unread would reset the connection, and the page could miss why it closed.
pub(crate) async fn close(mut socket: WebSocket, frame: Message) {
    if send(&mut socket, frame).await {
        let answered = async { while let Some(Ok(m)) = socket.recv().await && !matches!(m, Message::Close(_)) {} };
        let _ = tokio::time::timeout(CLOSING, answered).await;
    }
}

/// Serialises each live message once, whatever the number of sockets: a task
/// forwards the engine's messages as JSON text to the channel they read.
/// Messages the task itself misses, or fails to serialise, become a resync.
pub fn live_json(typed: &broadcast::Sender<LiveMsg>) -> broadcast::Sender<Utf8Bytes> {
    let (tx, _) = broadcast::channel(4096);
    let mut rx = typed.subscribe();
    let out = tx.clone();
    tokio::spawn(async move {
        loop {
            let text = match rx.recv().await {
                Ok(_) if out.receiver_count() == 0 => continue, // no socket open
                Ok(m) => match serde_json::to_string(&m) {
                    Ok(text) => Utf8Bytes::from(text),
                    // A resync in its place, as for a missed one (an empty frame is no JSON to the page).
                    Err(e) => {
                        tracing::error!("live message not sent: {e}");
                        Utf8Bytes::from_static(RESYNC)
                    }
                },
                // What is still buffered is stale once the pages refetch: skipped.
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    rx = rx.resubscribe();
                    Utf8Bytes::from_static(RESYNC)
                }
                Err(broadcast::error::RecvError::Closed) => return,
            };
            let _ = out.send(text);
        }
    });
    tx
}

/// Resolves once a socket's session ends: at once if it has already, then
/// checked at every logout and now and then (for expiry). Never for none
/// (read-only mode has no sessions).
pub(crate) async fn session_ends(auth: &crate::auth::Auth, session: Option<&str>) {
    let Some(hash) = session else { return std::future::pending().await };
    // Subscribed before the first check, which a logout since the request came in fails.
    let mut logouts = auth.logouts();
    let mut recheck = tokio::time::interval_at(tokio::time::Instant::now() + SESSION_RECHECK, SESSION_RECHECK);
    while auth.alive(hash) {
        // (The logouts' sender lives in `auth`: it never closes while this borrows it.)
        tokio::select! {
            _ = recheck.tick() => {}
            _ = logouts.changed() => {}
        }
    }
}

/// The close frame for a socket whose session ended (1008: the page then asks /api/me).
pub(crate) fn logged_out() -> Message {
    Message::Close(Some(axum::extract::ws::CloseFrame { code: axum::extract::ws::close_code::POLICY, reason: Utf8Bytes::from_static("logged out") }))
}

/// Streams the live messages until the client goes (closes, answers no pings
/// sent `every` apart, or takes in nothing for [`SEND_TIMEOUT`]), or its session
/// does (checked at the upgrade, then by [`session_ends`]).
async fn live_socket(mut socket: WebSocket, mut rx: broadcast::Receiver<Utf8Bytes>, auth: crate::auth::SharedAuth, session: Option<String>, every: std::time::Duration) {
    let ended = session_ends(&auth, session.as_deref());
    tokio::pin!(ended);
    let mut pings = pings(every);
    // Pings sent since the page last sent anything.
    let mut unanswered = 0;
    loop {
        tokio::select! {
            _ = &mut ended => return close(socket, logged_out()).await,
            _ = pings.tick() => {
                unanswered += 1;
                if unanswered > UNANSWERED || !ping(&mut socket).await {
                    return;
                }
            }
            msg = rx.recv() => match msg {
                // Shared text: sending it copies nothing.
                Ok(text) => {
                    if !send(&mut socket, Message::Text(text)).await {
                        return;
                    }
                }
                // The page refetches everything: what is still buffered is stale, and skipped.
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    rx = rx.resubscribe();
                    if !send(&mut socket, Message::Text(Utf8Bytes::from_static(RESYNC))).await {
                        return;
                    }
                }
                Err(broadcast::error::RecvError::Closed) => return,
            },
            incoming = socket.recv() => match incoming {
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => return,
                _ => unanswered = 0,
            },
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::model::tests::{TestDir, flushed};
    use axum::body::Body;
    use axum::http::{Request, header};
    use tower::ServiceExt;

    /// The app's state, the engine's end of its queue (dropping it stops the
    /// "engine"), and the data directory.
    pub(crate) fn state() -> (AppState, tokio::sync::mpsc::Receiver<crate::engine::Input>, TestDir) {
        let dir = TestDir::new("api");
        let (store, writer) = Store::open(&dir).unwrap();
        let auth = Arc::new(crate::auth::Auth::new(Default::default(), &store, writer.clone(), Default::default()).unwrap());
        let (engine, engine_rx) = tokio::sync::mpsc::channel(1);
        let (tx, _) = broadcast::channel(1);
        let state = AppState::new(AppStateInner {
            backups: crate::backup::Backups::new(dir.to_path_buf(), None),
            store, vendors: Default::default(), renderer: crate::dryrun::apcfg_renderer(crate::EMULATE_VERSION.into()), auth, engine, live: Default::default(), tx, started: 0, source: "none".into(),
            active: false, writer, inform_url: None, syslog_listen: None, keys: Default::default(), memo: Default::default(), clock: Default::default(), threats: Default::default(),
            exit: Default::default(),
            uploads: None,
            ssh_key: None,
            ssh_runner: Default::default(),
            link_reads: Default::default(),
            spectral_reads: Default::default(),
        });
        (state, engine_rx, dir)
    }

    fn app() -> (Router, tokio::sync::mpsc::Receiver<crate::engine::Input>, TestDir) {
        let (state, engine, dir) = state();
        (router(state), engine, dir)
    }

    /// An AP's report, decoded, as the engine gets it at time 50.
    fn report(payload: Value) -> crate::engine::Input {
        crate::engine::Input::Inform { ts: 50, payload }
    }

    async fn get_json(app: &Router, path: &str) -> Value {
        let res = app.clone().oneshot(Request::get(path).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        serde_json::from_slice(&axum::body::to_bytes(res.into_body(), 1 << 22).await.unwrap()).unwrap()
    }

    #[tokio::test]
    async fn the_channel_scan_view_lists_each_aps_latest_scan_beside_the_bands_channels() {
        let (s, _engine, _dir) = state();
        let (tx, _) = broadcast::channel(16);
        let mut engine = crate::engine::Engine::new(s.writer.clone(), Default::default(), s.live.clone(), tx);
        // One AP on 36/80 that scanned the band's 80 MHz blocks a minute ago, one that never scanned it.
        let scanned = json!({ "mac": "02:00:00:00:00:01", "hostname": "Hall", "uptime": 100,
            "vap_table": [{ "bssid": "b1", "essid": "Home", "radio": "na", "channel": 36, "bw": 80, "usage": "user", "sta_table": [] }],
            "radio_table": [{ "radio": "na", "name": "wifi1", "spectrum_table_time": 60, "spectrum_table": [
                { "channel": 36, "width": 80, "utilization": 12, "interference": -95 },
                { "channel": 52, "width": 80, "utilization": 3, "interference": -96 },
            ] }] });
        let unscanned = json!({ "mac": "02:00:00:00:00:02", "hostname": "Attic", "uptime": 100,
            "vap_table": [{ "bssid": "b2", "essid": "Home", "radio": "na", "channel": 100, "bw": 80, "usage": "user", "sta_table": [] }],
            "radio_table": [{ "radio": "na", "name": "wifi1" }] });
        engine.handle(report(scanned));
        engine.handle(report(unscanned));
        flushed(&s.writer);
        let app = router(s);
        let got = get_json(&app, "/api/rf/spectrum?band=na").await;
        let aps = got["aps"].as_array().unwrap();
        // By name: Attic, which has no scan, then Hall.
        assert_eq!((aps[0]["name"].as_str(), aps[0]["channel"].as_i64(), aps[0]["cells"].as_array().map(Vec::len), &aps[0]["scanned_at"]), (Some("Attic"), Some(100), Some(0), &Value::Null));
        assert_eq!((aps[1]["name"].as_str(), aps[1]["channel"].as_i64(), aps[1]["bw"].as_i64()), (Some("Hall"), Some(36), Some(80)));
        let ran = aps[1]["scanned_at"].as_i64().unwrap();
        assert!(ran < clock::now_ts(), "when it ran, not when it was reported");
        assert_eq!(aps[1]["cells"][0], json!({ "channel": 36, "width": 80, "utilization": 12, "interference": -95, "ts": ran }));
        // No full scan known; this one may not run one (not a model checked, no config sent).
        assert_eq!((&aps[1]["full_scan"], &aps[1]["full_scan_refusal"]), (&Value::Null, &json!("not checked on this model")));
        // The band's 20 MHz channels; radar detection from 52 to 144.
        let channels = got["channels"].as_array().unwrap();
        let ch = |n: i64| channels.iter().find(|c| c["channel"] == n).unwrap();
        assert_eq!((&ch(36)["dfs"], &ch(52)["dfs"], &ch(149)["dfs"]), (&json!(false), &json!(true), &json!(false)));
        assert!(channels.iter().all(|c| c["allowed"] == true), "no settings: no country's rules");
        let app2 = app.clone();
        let res = app2.oneshot(Request::get("/api/rf/spectrum?band=6e").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn device_and_client_lists() {
        let (mut s, _engine, dir) = state();
        let oui = dir.join("oui.csv");
        std::fs::write(&oui, "Registry,Assignment,Organization Name,Organization Address\nMA-L,48A98A,Routerboard.com,\"Riga\"\n").unwrap();
        s.get_mut().vendors = crate::vendor::Vendors::load(&oui).unwrap();
        // One AP reporting with a client, one only in the database.
        let (tx, _) = broadcast::channel(16);
        let mut engine = crate::engine::Engine::new(s.writer.clone(), Default::default(), s.live.clone(), tx);
        let payload = json!({ "mac": "02:00:00:00:00:01", "hostname": "Hall", "uptime": 100, "vap_table": [
            { "bssid": "b1", "essid": "Home", "radio": "na", "channel": 36, "usage": "user", "sta_table": [{ "mac": "02:00:00:00:01:01", "hostname": "phone" }] },
        ], "if_table": [{ "name": "eth0", "up": true }], "lldp_table": [{ "chassis_id": "48:a9:8a:00:00:01", "local_port_name": "eth0", "is_wired": true }] });
        // The one in the database is restored as at start, before any inform.
        s.writer.exec(Db::Config, "INSERT INTO devices (mac, hostname, model, first_seen, last_seen) VALUES ('02:00:00:00:00:02', 'Attic', 'U6', 10, 20)", vec![]);
        s.writer.exec(Db::Config, "INSERT INTO clients (mac, first_seen, last_seen, ap_mac, bssid) VALUES ('02:00:00:00:01:02', 10, 20, '02:00:00:00:00:02', 'b2')", vec![]);
        flushed(&s.writer);
        engine.restore(&s.store).unwrap();
        engine.handle(report(payload));
        let app = router(s);

        let list = get_json(&app, "/api/devices").await;
        assert_eq!((list[0]["name"].as_str(), list[0]["clients"].as_i64(), list[0]["online"].as_bool()), (Some("Hall"), Some(1), Some(true)));
        assert_eq!(list[1], json!({
            "mac": "02:00:00:00:00:02", "name": "Attic", "model": "U6", "model_display": null, "version": null, "ip": null, "online": false,
            "last_seen": 20, "uptime": null, "cpu": null, "mem": null, "clients": 0, "uplink": null, "radios": [],
        }));
        let one = get_json(&app, "/api/devices/02:00:00:00:00:01").await;
        assert_eq!((one["clients"][0]["sample"]["hostname"].as_str(), one["locating"].as_bool()), (Some("phone"), Some(false)));
        // The router its uplink is plugged into, named by its MAC's manufacturer.
        assert_eq!((one["device"]["snapshot"]["uplink"]["neighbor"]["chassis_id"].as_str(), one["uplink_vendor"].as_str()), (Some("48:a9:8a:00:00:01"), Some("Routerboard.com")));
        // One with a locally administered MAC (a Linux bridge, say) has no manufacturer, not a phone's privacy label.
        engine.handle(report(json!({ "mac": "02:00:00:00:00:03", "hostname": "Loft", "uptime": 100, "vap_table": [], "if_table": [{ "name": "eth0", "up": true }],
            "lldp_table": [{ "chassis_id": "02:11:22:33:44:55", "local_port_name": "eth0", "is_wired": true }] })));
        assert_eq!(get_json(&app, "/api/devices/02:00:00:00:00:03").await["uplink_vendor"], Value::Null);
        let stored = get_json(&app, "/api/devices/02:00:00:00:00:02").await;
        assert_eq!((stored["device"]["snapshot"]["ap"]["hostname"].as_str(), stored["device"]["stored_only"].as_bool()), (Some("Attic"), Some(true)));
        // A stored AP is shaped like a live one, with only stored_only added.
        let sorted = |v: &Value| {
            let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
            k.sort();
            k
        };
        for path in ["", "/device", "/device/snapshot", "/device/snapshot/ap"] {
            let mut live = sorted(one.pointer(path).unwrap());
            if path == "/device" {
                live.push("stored_only".into());
                live.sort();
            }
            assert_eq!(sorted(stored.pointer(path).unwrap()), live, "{path}");
        }
        // The snapshot's clients come beside it; its neighbours and spectrum are the RF pages'.
        assert_eq!(sorted(&one["device"]["snapshot"]), ["ap", "radios", "uplink", "vaps"]);
        let clients = get_json(&app, "/api/clients").await;
        assert_eq!((clients[0]["ap_name"].as_str(), clients[0]["connected"].as_bool(), clients[0]["sample"]["essid"].as_str()), (Some("Hall"), Some(true), Some("Home")));
        assert!(clients[0]["alias"].is_null(), "{}", clients[0]);
        // A client of the AP not reporting since the start: the AP by its stored name.
        assert_eq!((clients[1]["ap_name"].as_str(), clients[1]["connected"].as_bool()), (Some("Attic"), Some(false)));
        let keys = |v: &Value| v.as_object().unwrap().keys().cloned().collect::<Vec<_>>().join(",");
        assert_eq!(keys(&clients[0]), "alias,ap_name,connected,last_seen,note,sample", "no manufacturer, controls or first_seen: those are the page's");
        assert_eq!(get_json(&app, "/api/clients?connected=true").await, json!([clients[0]]), "only the connected one, the same row");
        let one = get_json(&app, "/api/clients/02:00:00:00:01:01").await;
        assert_eq!(keys(&one), "alias,blocked,connected,first_seen,last_seen,locked_to,note,peers,sample,tx_retry_pct,usergroup_id,vendor", "no ap_name, as before");
        // The page's sample has what the page reads; the list's, only what the lists read.
        let mut page_sample = one["sample"].clone();
        assert_eq!(keys(&page_sample), "ap_mac,channel,essid,hostname,ip,mac,multicast,noise,nss,power_save,radio,rx_bytes,rx_rate,satisfaction,signal,tcp_rx_latency,tcp_tx_latency,tx_bytes,tx_rate,uptime,wifi_gen");
        for k in ["multicast", "noise", "tx_bytes", "rx_bytes", "satisfaction", "power_save", "tcp_tx_latency", "tcp_rx_latency"] {
            assert!(page_sample.as_object_mut().unwrap().remove(k).is_some(), "{k}");
        }
        assert_eq!(page_sample, clients[0]["sample"]);
        assert_eq!(keys(&clients[0]["sample"]), "ap_mac,channel,essid,hostname,ip,mac,nss,radio,rx_rate,signal,tx_rate,uptime,wifi_gen");
        assert_eq!(one["peers"], json!({}));
        assert_eq!(get_json(&app, "/api/clients/names").await, json!({ "02:00:00:00:01:01": "phone" }));
        let status = get_json(&app, "/api/status").await;
        assert_eq!((&status["clients_connected"], &status["clients_by_band"], &status["clients_weak"]), (&json!(1), &json!({ "na": 1 }), &json!(0)));
        assert_eq!(status["weak_signal_dbm"], -75, "the threshold the count uses, for its label");
        assert_eq!(keys(&status), "clients_by_band,clients_connected,clients_weak,counters,mode,settings_unreadable,source,started,version,weak_signal_dbm", "what the pages read");
        assert_eq!(status["settings_unreadable"], false);
        assert_eq!(status["version"], env!("CARGO_PKG_VERSION"), "the header shows it");
    }

    #[tokio::test]
    async fn stored_settings_that_do_not_parse_fail_an_active_start_and_a_shadow_one_says_so() {
        let (s, _engine, _dir) = state();
        s.writer.exec(Db::Config, "INSERT INTO devices (mac, hostname, first_seen, last_seen) VALUES ('02:00:00:00:00:02', 'Attic', 10, 20)", vec![]);
        s.writer.exec(Db::Config, "INSERT INTO controller_state (id, json, imported_at) VALUES (1, '{\"devices\": [', 5)", vec![]);
        flushed(&s.writer);
        let engine = || crate::engine::Engine::new(s.writer.clone(), Default::default(), s.live.clone(), broadcast::channel(16).0);
        let e = crate::restore(&mut engine(), &s.store, true).unwrap_err();
        assert!(format!("{e:#}").starts_with("active mode does not start without its settings"), "{e:#}");
        assert!(format!("{e:#}").contains("POST /api/backups/restore") && format!("{e:#}").ends_with("the stored controller settings are unreadable: EOF while parsing a list at line 1 column 13"), "{e:#}");
        // In shadow mode it runs without them, the APs restored, and the overview hears of it.
        *s.live.write().unwrap() = Default::default();
        crate::restore(&mut engine(), &s.store, false).unwrap();
        let app = router(s.clone());
        assert_eq!(get_json(&app, "/api/status").await["settings_unreadable"], true);
        assert_eq!(get_json(&app, "/api/devices").await.as_array().map(Vec::len), Some(1));
        // A new site replaces them only when asked to start over (the engine stores it: see its test).
        let new_site = |start_over: bool| {
            let body = serde_json::from_value(json!({ "country": 208, "timezone": "UTC", "start_over": start_over })).unwrap();
            crate::newsite::create(State(s.clone()), Json(body))
        };
        let refused = |r: Result<Json<Value>, ApiError>| r.map(|_| ()).unwrap_err();
        let ApiError(status, why) = refused(new_site(false).await);
        assert!(status == StatusCode::CONFLICT && why.starts_with("the stored settings are unreadable"), "{status} {why}");
        // Settings imported (or restored): no longer.
        s.live.write().unwrap().state = Some(Arc::new(json!({})));
        assert_eq!(get_json(&app, "/api/status").await["settings_unreadable"], false);
        let ApiError(status, why) = refused(new_site(true).await);
        assert!(status == StatusCode::CONFLICT && why.starts_with("apctl has settings already"), "{status} {why}");
    }

    #[tokio::test]
    async fn a_clients_page_lists_its_multicast_peers_and_the_lists_have_no_multicast() {
        let (s, _engine, _dir) = state();
        let (tx, _) = broadcast::channel(16);
        let mut engine = crate::engine::Engine::new(s.writer.clone(), Default::default(), s.live.clone(), tx);
        let joined = |groups: &[&str]| json!({ "types": {}, "memberships": groups.iter().map(|g| json!({ "group_ip": g })).collect::<Vec<_>>() });
        let (ssdp, mdns) = ("239.255.255.250", "224.0.0.251");
        let payload = json!({ "mac": "02:00:00:00:00:01", "hostname": "Hall", "uptime": 100, "vap_table": [
            { "bssid": "b1", "essid": "Home", "radio": "na", "channel": 36, "usage": "user", "sta_table": [
                { "mac": "02:00:00:00:01:01", "hostname": "tv", "multicast": joined(&[ssdp, mdns]) },
                { "mac": "02:00:00:00:01:02", "hostname": "Speaker", "multicast": joined(&[ssdp]) },
                { "mac": "02:00:00:00:01:03", "hostname": "amp", "multicast": joined(&[ssdp]) },
                { "mac": "02:00:00:00:01:04", "multicast": joined(&[mdns]) },
                { "mac": "02:00:00:00:01:05", "hostname": "gone", "multicast": joined(&[ssdp, mdns]) },
                { "mac": "02:00:00:00:01:06", "hostname": "laptop" },
            ] },
        ] });
        engine.handle(report(payload));
        s.live.write().unwrap().clients.get_mut(&"02:00:00:00:01:05".parse().unwrap()).unwrap().connected = false;
        let app = router(s);

        let list = get_json(&app, "/api/clients").await;
        assert_eq!(list.as_array().unwrap().len(), 6);
        let connected = get_json(&app, "/api/clients?connected=true").await;
        assert_eq!(connected.as_array().unwrap().len(), 5, "without the one that left");
        assert!(connected.as_array().unwrap().iter().all(|c| c["connected"] == true));
        assert_eq!(get_json(&app, "/api/clients?connected=false").await.as_array().unwrap().len(), 6, "false: all of them");
        assert!(list.as_array().unwrap().iter().all(|c| c["sample"].get("multicast").is_none() && c["sample"]["essid"] == "Home"), "{list}");
        // Nor does the AP's page list its clients with them.
        let ap = get_json(&app, "/api/devices/02:00:00:00:00:01").await["clients"].clone();
        assert_eq!(ap.as_array().unwrap().len(), 5, "the connected ones");
        assert!(ap.as_array().unwrap().iter().all(|c| c["sample"].get("multicast").is_none() && c["sample"]["essid"] == "Home" && c["connected"] == true), "{ap}");
        // The other connected clients in each group, by name (else MAC); not the client itself, nor one that left.
        let tv = get_json(&app, "/api/clients/02:00:00:00:01:01").await;
        assert_eq!(tv["sample"]["multicast"]["memberships"], json!([ssdp, mdns]));
        assert_eq!(tv["sample"]["multicast"]["delivery"], "flooding", "joined, with no group the AP tracks");
        assert!(tv["sample"]["multicast"].get("groups").is_none(), "the groups only decide the delivery");
        assert_eq!(tv["peers"], json!({
            mdns: [{ "mac": "02:00:00:00:01:04", "name": "02:00:00:00:01:04" }],
            ssdp: [{ "mac": "02:00:00:00:01:03", "name": "amp" }, { "mac": "02:00:00:00:01:02", "name": "Speaker" }],
        }));
        let speaker = get_json(&app, "/api/clients/02:00:00:00:01:02").await;
        assert_eq!(speaker["peers"], json!({ ssdp: [{ "mac": "02:00:00:00:01:03", "name": "amp" }, { "mac": "02:00:00:00:01:01", "name": "tv" }] }));
        // A client that joined no group has no peers, and one that left still sees who is in its groups.
        assert_eq!(get_json(&app, "/api/clients/02:00:00:00:01:06").await["peers"], json!({}));
        let gone = get_json(&app, "/api/clients/02:00:00:00:01:05").await;
        assert_eq!(gone["peers"][mdns], json!([{ "mac": "02:00:00:00:01:04", "name": "02:00:00:00:01:04" }, { "mac": "02:00:00:00:01:01", "name": "tv" }]));
    }

    async fn get(app: &Router, path: &str) -> Response {
        let req = Request::get(path).header(header::ACCEPT_ENCODING, "gzip").body(Body::empty()).unwrap();
        app.clone().oneshot(req).await.unwrap()
    }

    #[tokio::test]
    async fn json_is_gzipped_and_the_live_socket_is_not() {
        let (app, _engine, _dir) = app();
        let res = get(&app, "/api/status").await;
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.headers().get(header::CONTENT_ENCODING).map(|v| v.to_str().unwrap()), Some("gzip"));
        // Not an upgrade request, so refused; but never compressed either.
        let res = get(&app, "/api/ws").await;
        assert!(res.headers().get(header::CONTENT_ENCODING).is_none());
        assert_eq!(get(&app, "/healthz").await.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn no_answer_can_be_framed_or_sniffed() {
        let (app, _engine, _dir) = app();
        // The API, an API error, the UI (or its 404 when unbuilt), the live socket's refusal.
        for path in ["/api/status", "/api/nope", "/", "/clients", "/api/ws", "/healthz"] {
            let res = get(&app, path).await;
            let h = |name| res.headers().get(name).map(|v: &axum::http::HeaderValue| v.to_str().unwrap().to_string());
            assert_eq!(h(header::X_FRAME_OPTIONS).as_deref(), Some("DENY"), "{path}");
            assert_eq!(h(header::CONTENT_SECURITY_POLICY).as_deref(), Some("frame-ancestors 'none'"), "{path}");
            assert_eq!(h(header::X_CONTENT_TYPE_OPTIONS).as_deref(), Some("nosniff"), "{path}");
        }
    }

    #[tokio::test]
    async fn live_messages_are_serialised_once_for_the_sockets() {
        let (typed, _) = broadcast::channel(16);
        let json = live_json(&typed);
        let mut socket = json.subscribe();
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        typed.send(LiveMsg::Log { device_mac: Some(ap) }).unwrap();
        typed.send(LiveMsg::Device { mac: ap }).unwrap();
        assert_eq!(socket.recv().await.unwrap().as_str(), r#"{"type":"log","device_mac":"02:00:00:00:00:01"}"#);
        assert_eq!(socket.recv().await.unwrap().as_str(), r#"{"type":"device","mac":"02:00:00:00:00:01"}"#);
        // Fallen behind: a resync, and what was missed is not sent after it.
        let (typed, _) = broadcast::channel(2);
        let json = live_json(&typed);
        let mut socket = json.subscribe();
        for _ in 0..5 {
            typed.send(LiveMsg::Device { mac: ap }).unwrap();
        }
        assert_eq!(socket.recv().await.unwrap().as_str(), RESYNC);
        typed.send(LiveMsg::Clients).unwrap();
        assert_eq!(socket.recv().await.unwrap().as_str(), r#"{"type":"clients"}"#);
    }

    #[tokio::test]
    async fn dry_run_reads_stored_pushes_and_history() {
        let (s, _engine, _dir) = state();
        let (tx, _) = broadcast::channel(16);
        let mut engine = crate::engine::Engine::new(s.writer.clone(), Default::default(), s.live.clone(), tx);
        engine.handle(report(json!({ "mac": "02:00:00:00:00:01", "hostname": "Hall", "uptime": 100 })));
        s.writer.exec(Db::Config, "INSERT INTO device_config (mac, ts, mgmt_cfg, system_cfg) VALUES ('02:00:00:00:00:01', 1, 'a=1', 'b=2')", vec![]);
        let stored = r#"{"mgmt_cfg":{"added":0,"diff":"- a=1"},"system_cfg":{"added":1,"removed":0,"changed":0,"identical":false,"diff":"+ c=3"}}"#;
        s.writer.exec(Db::Config, "INSERT INTO dryrun_results (ts, mac, matches, comparison) VALUES (7, '02:00:00:00:00:01', 0, ?1)", vec![Sql::Text(stored.into())]);
        s.writer.exec(Db::Config, "INSERT INTO dryrun_results (ts, mac, matches, comparison) VALUES (6, '02:00:00:00:00:01', 0, 'not json')", vec![]);
        s.writer.exec(Db::Config, "INSERT INTO dryrun_results (ts, mac, matches, comparison) VALUES (5, '02:00:00:00:00:01', 1, '{}')", vec![]);
        flushed(&s.writer);
        let app = router(s.clone());
        let d = get_json(&app, "/api/dryrun").await;
        assert_eq!((d["devices"][0]["status"].as_str(), d["history"][0]["ts"].as_i64(), d["history"][0]["id"].as_i64()), (Some("no_settings"), Some(7), Some(1)));
        assert_eq!(d.as_object().unwrap().keys().collect::<Vec<_>>(), ["devices", "history", "history_matches", "history_total"], "the import time is the settings summary's");
        assert_eq!((d["history_total"].as_i64(), d["history_matches"].as_i64()), (Some(3), Some(1)));
        assert_eq!(d["history"][2].as_object().unwrap().keys().collect::<Vec<_>>(), ["comparison", "id", "mac", "matches", "ts"]);
        // The history's comparisons come without the diffs' text.
        assert_eq!(d["history"][0]["comparison"], json!({ "mgmt_cfg": { "added": 0 }, "system_cfg": { "added": 1, "removed": 0, "changed": 0, "identical": false } }));
        assert_eq!(d["history"][1]["comparison"], Value::Null);
        assert_eq!(d["devices"][0], json!({ "mac": "02:00:00:00:00:01", "name": "Hall", "status": "no_settings", "settings_stale": false }));
        // With settings, the stored push is compared with; one without its mgmt_cfg is no config seen.
        s.live.write().unwrap().state = Some(Arc::new(json!({})));
        let d = get_json(&app, "/api/dryrun").await;
        assert_ne!(d["devices"][0]["status"], "no_config_seen");
        s.writer.exec(Db::Config, "UPDATE device_config SET mgmt_cfg = ''", vec![]);
        flushed(&s.writer);
        let d = get_json(&app, "/api/dryrun").await;
        assert_eq!(d["devices"][0]["status"], "no_config_seen");
    }

    #[test]
    fn imported_settings_are_stale_only_in_shadow_mode() {
        assert!(settings_stale(false, Some("a"), Some("b")));
        assert!(!settings_stale(false, Some("a"), Some("a")) && !settings_stale(false, None, Some("b")) && !settings_stale(false, Some("a"), None));
        assert!(!settings_stale(true, Some("a"), Some("b")), "in active mode the AP runs apctl's version");
    }

    #[tokio::test]
    async fn a_series_key_matches_any_form_of_a_mac() {
        let (s, _engine, _dir) = state();
        let at = clock::now_ts() - 60;
        s.writer.exec(Db::Metrics, "INSERT INTO radio_stats (mac, radio, ts, cu_total) VALUES ('02:00:00:00:00:0a', 'na', ?1, 40)", vec![Sql::Integer(at)]);
        flushed(&s.writer);
        let app = router(s);
        for key in ["02:00:00:00:00:0a", "02-00-00-00-00-0A", "02000000000A"] {
            let got = get_json(&app, &format!("/api/series/radio_stats?key={key},na&fields=cu_total")).await;
            assert_eq!(got["ts"], json!([at]), "{key}");
        }
    }

    #[tokio::test]
    async fn a_series_without_an_end_ends_now_and_its_range_reaches_back_from_there() {
        let (s, _engine, _dir) = state();
        let now = clock::now_ts();
        for ago in [7200, 1800, 60] {
            s.writer.exec(Db::Metrics, "INSERT INTO radio_stats (mac, radio, ts, cu_total) VALUES ('02:00:00:00:00:0a', 'na', ?1, 40)", vec![Sql::Integer(now - ago)]);
        }
        flushed(&s.writer);
        let app = router(s);
        let ts = |q: &str| {
            let app = app.clone();
            let url = format!("/api/series/radio_stats?key=02:00:00:00:00:0a,na&fields=cu_total{q}");
            async move { get_json(&app, &url).await["ts"].clone() }
        };
        assert_eq!(ts("").await, json!([now - 1800, now - 60]), "an hour by default");
        assert_eq!(ts("&range=7300").await, json!([now - 7200, now - 1800, now - 60]));
        assert_eq!(ts("&range=600").await, json!([now - 60]));
        assert_eq!(ts(&format!("&range=600&from={}", now - 1800)).await, json!([now - 1800, now - 60]), "a start wins over a range");
    }

    #[tokio::test]
    async fn events_by_kind_prefix_newest_first() {
        let (s, _engine, _dir) = state();
        let rows = [
            (1, "client_connected", Some("02:00:00:00:00:01")), (2, "ap_online", Some("02:00:00:00:00:01")), (3, "client_roamed", Some("02:00:00:00:00:02")),
            (4, "client_connected", Some("02:00:00:00:00:02")), (5, "config_pushed", Some("02:00:00:00:00:01")), (6, "client_connected", None),
        ];
        for (ts, kind, dev) in rows {
            s.writer.exec(Db::Config, "INSERT INTO events (ts, kind, device_mac, data) VALUES (?1, ?2, ?3, '{}')", vec![Sql::Integer(ts), Sql::Text(kind.into()), dev.map_or(Sql::Null, |d| Sql::Text(d.into()))]);
        }
        flushed(&s.writer);
        let writer = s.writer.clone();
        let app = router(s);
        let ts = |v: Value| v.as_array().unwrap().iter().map(|e| e["ts"].as_i64().unwrap()).collect::<Vec<_>>();
        assert_eq!(ts(get_json(&app, "/api/events?kind=client").await), vec![6, 4, 3, 1]);
        assert_eq!(ts(get_json(&app, "/api/events?kind=client&limit=2").await), vec![6, 4]);
        assert_eq!(ts(get_json(&app, "/api/events?kind=CLIENT_CONN,config").await), vec![6, 5, 4, 1], "any case, several prefixes");
        assert_eq!(ts(get_json(&app, "/api/events?kind=client&device=02:00:00:00:00:02").await), vec![4, 3]);
        assert_eq!(ts(get_json(&app, "/api/events?kind=nothing").await), Vec::<i64>::new());
        assert_eq!(ts(get_json(&app, "/api/events?limit=3").await), vec![6, 5, 4]);
        // Catching up: only what was stored after a given event (here the ids follow the times).
        assert_eq!(ts(get_json(&app, "/api/events?after=4").await), vec![6, 5]);
        assert_eq!(ts(get_json(&app, "/api/events?kind=client&after=3").await), vec![6, 4]);
        assert_eq!(ts(get_json(&app, "/api/events?kind=client&device=02:00:00:00:00:02&after=1").await), vec![4, 3]);
        assert_eq!(ts(get_json(&app, "/api/events?after=6").await), Vec::<i64>::new());
        assert_eq!(ts(get_json(&app, &format!("/api/events?after={}&limit=2", i64::MIN)).await), vec![6, 5], "the oldest id there is: everything");
        // Catching up over more rows than are read by id: from the filters' indexes, the same rows.
        writer.exec(Db::Config, "INSERT INTO events (id, ts, kind, device_mac, data) VALUES (?1, 7, 'client_connected', '02:00:00:00:00:02', '{}')", vec![Sql::Integer(CATCH_UP_SCAN + 10)]);
        flushed(&writer);
        assert_eq!(ts(get_json(&app, "/api/events?after=4").await), vec![7, 6, 5]);
        assert_eq!(ts(get_json(&app, "/api/events?kind=client&after=3").await), vec![7, 6, 4]);
        assert_eq!(ts(get_json(&app, "/api/events?device=02:00:00:00:00:02&after=3").await), vec![7, 4]);
        assert_eq!(ts(get_json(&app, "/api/events?kind=client&device=02:00:00:00:00:02&after=1").await), vec![7, 4, 3]);
        assert_eq!(get_json(&app, "/api/events?limit=1").await[0]["data"], json!({}), "the stored payload, as stored");
    }

    #[tokio::test]
    async fn logs_search_and_catch_up() {
        let (s, _engine, _dir) = state();
        let lines = [(1, "02:00:00:00:00:01", "hostapd", "wlan0: STA joined"), (2, "02:00:00:00:00:02", "kernel", "eth0 link up"), (3, "02:00:00:00:00:01", "hostapd", "wlan1: STA left")];
        for (ts, mac, program, msg) in lines {
            let sql = "INSERT INTO logs (ts, device_mac, program, msg) VALUES (?1, ?2, ?3, ?4)";
            s.writer.exec(Db::Logs, sql, vec![Sql::Integer(ts), Sql::Text(mac.into()), Sql::Text(program.into()), Sql::Text(msg.into())]);
        }
        flushed(&s.writer);
        // A search is read from the full-text index, newest first, and stops at the limit.
        let mut w = Where::default();
        let sql = logs_sql(&mut w, None, Some("sta"), None, false, 10);
        assert!(sql.contains("LIMIT ?1)") && w.params[0] == Sql::Integer(10), "the limit is bound, as every value: {sql}");
        let plan: Vec<String> = s
            .store
            .read(Db::Logs, |c| Ok(c.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?.query_map(params_from_iter(w.params), |r| r.get(3))?.collect::<rusqlite::Result<_>>()?))
            .unwrap();
        assert!(plan.iter().any(|p| p.starts_with("SCAN logs_fts VIRTUAL TABLE")) && plan.iter().any(|p| p.starts_with("SEARCH l USING INTEGER PRIMARY KEY")), "{plan:?}");
        // Only the limited rows are sorted by time, after the index's own order.
        assert_eq!(plan.iter().filter(|p| p.contains("TEMP B-TREE")).count(), 1, "{plan:?}");
        assert!(plan.last().is_some_and(|p| p == "USE TEMP B-TREE FOR ORDER BY") && plan.iter().any(|p| p.starts_with("SCAN (subquery")), "{plan:?}");
        // Catching up a device's lines over many rows: from its index, not every line since.
        let plan = |by_id| {
            let mut w = Where::default();
            let sql = logs_sql(&mut w, Some("02:00:00:00:00:02".parse().unwrap()), None, Some(1), by_id, 10);
            s.store.read(Db::Logs, |c| Ok(c.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?.query_map(params_from_iter(w.params), |r| r.get::<_, String>(3))?.collect::<rusqlite::Result<Vec<_>>>()?)).unwrap()
        };
        assert_eq!(plan(false), ["SEARCH l USING INDEX logs_device (device_mac=?)"]);
        assert!(plan(true)[0].starts_with("SEARCH l USING INTEGER PRIMARY KEY (rowid>?)"), "{:?}", plan(true));
        let (writer, s_store) = (s.writer.clone(), s.store.clone());
        let app = router(s);
        let ts = |v: Value| v.as_array().unwrap().iter().map(|e| e["ts"].as_i64().unwrap()).collect::<Vec<_>>();
        assert_eq!(ts(get_json(&app, "/api/logs").await), vec![3, 2, 1]);
        assert_eq!(ts(get_json(&app, "/api/logs?q=sta").await), vec![3, 1]);
        assert_eq!(ts(get_json(&app, "/api/logs?q=sta&limit=1").await), vec![3]);
        assert_eq!(ts(get_json(&app, "/api/logs?q=STA%20joined").await), vec![1], "words are ANDed");
        assert_eq!(ts(get_json(&app, "/api/logs?q=sta&after=1").await), vec![3]);
        // A control character is dropped from its word (a NUL would end the query inside its quotes).
        assert_eq!(ts(get_json(&app, "/api/logs?q=jo%00ined").await), vec![1]);
        assert_eq!(ts(get_json(&app, "/api/logs?q=%00%01%20%22").await), Vec::<i64>::new(), "words with nothing left match nothing");
        assert_eq!(ts(get_json(&app, "/api/logs?after=1").await), vec![3, 2]);
        assert_eq!(ts(get_json(&app, "/api/logs?after=1&device=02:00:00:00:00:02").await), vec![2]);
        assert_eq!(ts(get_json(&app, "/api/logs?q=link&device=02:00:00:00:00:01").await), Vec::<i64>::new());
        let line = json!({
            "id": 3, "ts": 3, "device_mac": "02:00:00:00:00:01", "src_ip": null, "severity": null, "program": "hostapd", "msg": "wlan1: STA left",
        });
        assert_eq!(get_json(&app, "/api/logs?limit=1").await, json!([line]));
        // Catching up over more rows than are read by id: from the indexes, the same lines.
        writer.exec(Db::Logs, "INSERT INTO logs (id, ts, device_mac, msg) VALUES (?1, 4, '02:00:00:00:00:02', 'eth0 link down')", vec![Sql::Integer(CATCH_UP_SCAN + 10)]);
        flushed(&writer);
        assert_eq!(ts(get_json(&app, "/api/logs?after=1&device=02:00:00:00:00:02").await), vec![4, 2]);
        assert_eq!(ts(get_json(&app, "/api/logs?after=2").await), vec![4, 3]);
        assert_eq!(ts(get_json(&app, &format!("/api/logs?after={}&limit=2", i64::MIN)).await), vec![4, 3]);
        // Far behind: from the indexes, not by id.
        let by_id = |after| s_store.read(Db::Logs, move |c| Ok(catch_up_by_id(c, "logs", Some(after))?)).unwrap();
        assert_eq!((by_id(i64::MIN), by_id(-1), by_id(CATCH_UP_SCAN + 9), by_id(i64::MAX)), (false, false, true, true));
    }

    #[tokio::test]
    async fn read_only_mode_keeps_secrets() {
        // No users: read-only, without a login.
        let (app, _engine, _dir) = app();
        assert_eq!(get(&app, "/api/status").await.status(), StatusCode::OK);
        assert_eq!(get(&app, "/api/settings/wlans/w1/passphrase").await.status(), StatusCode::FORBIDDEN);
        assert_eq!(get(&app, "/api/backups/file/apctl-0.1.0-20260101-000000.apb").await.status(), StatusCode::FORBIDDEN);
        assert_eq!(get(&app, "/api/captures/1/file").await.status(), StatusCode::FORBIDDEN, "packet data");
        assert_eq!(get(&app, "/api/clients/00:11:22:33:44:01/link").await.status(), StatusCode::FORBIDDEN, "an SSH login to an AP");
        assert_eq!(get(&app, "/api/devices/02:00:00:00:00:01/spectral?band=na").await.status(), StatusCode::FORBIDDEN, "likewise");
        // With a login they are served (here: there are no settings yet).
        let (state, _engine, cookie, _dir) = logged_in();
        let app = router(state);
        let req = Request::get("/api/settings/wlans/w1/passphrase").header(header::COOKIE, &cookie).body(Body::empty()).unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::CONFLICT);
        // Their answers are kept by no cache; the other routes say nothing of it.
        assert_eq!(res.headers().get(header::CACHE_CONTROL).map(|v| v.to_str().unwrap()), Some("no-store"));
        let req = Request::get("/api/status").header(header::COOKIE, &cookie).body(Body::empty()).unwrap();
        assert!(app.oneshot(req).await.unwrap().headers().get(header::CACHE_CONTROL).is_none());
    }

    #[tokio::test]
    async fn a_clients_controls_are_read_from_the_settings_whether_or_not_it_was_ever_seen() {
        let (state, _engine, cookie, _dir) = logged_in();
        let app = router(state.clone());
        let get = |path: &str, cookie: Option<&str>| {
            let req = cookie.into_iter().fold(Request::get(path), |req, c| req.header(header::COOKIE, c));
            app.clone().oneshot(req.body(Body::empty()).unwrap())
        };
        let body = |res: Response| async move { serde_json::from_slice::<Value>(&axum::body::to_bytes(res.into_body(), 1 << 16).await.unwrap()).unwrap() };
        let path = "/api/clients/02:00:00:00:01:09/controls";
        // No AP ever listed it, so its page has nothing; the settings have no entry either (nor are there any).
        assert_eq!(get("/api/clients/02:00:00:00:01:09", Some(&cookie)).await.unwrap().status(), StatusCode::NOT_FOUND);
        let none = json!({ "blocked": false, "locked_to": null, "usergroup_id": null });
        let res = get(path, Some(&cookie)).await.unwrap();
        assert_eq!((res.status(), body(res).await), (StatusCode::OK, none.clone()));
        state.live.write().unwrap().state = Some(Arc::new(json!({ "clients": [
            { "mac": "02:00:00:00:01:09", "blocked": "true", "fixed_ap_enabled": true, "fixed_ap_mac": "02:00:00:00:00:01", "usergroup_id": "g1" },
            { "mac": "02:00:00:00:01:0a", "fixed_ap_enabled": false, "fixed_ap_mac": "02:00:00:00:00:01" },
        ] })));
        let res = get(path, Some(&cookie)).await.unwrap();
        assert_eq!((res.status(), body(res).await), (StatusCode::OK, json!({ "blocked": true, "locked_to": "02:00:00:00:00:01", "usergroup_id": "g1" })));
        // In any form a MAC is written in; an entry that sets nothing, and no entry, read alike.
        for mac in ["02-00-00-00-01-0A", "02:00:00:00:01:0b"] {
            assert_eq!(body(get(&format!("/api/clients/{mac}/controls"), Some(&cookie)).await.unwrap()).await, none, "{mac}");
        }
        // Guarded as the client's page is.
        assert_eq!(get("/api/clients/nope/controls", Some(&cookie)).await.unwrap().status(), StatusCode::BAD_REQUEST);
        assert_eq!(get(path, None).await.unwrap().status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn an_import_is_acknowledged_and_its_summary_read_from_the_settings() {
        let (state, mut engine, cookie, _dir) = logged_in();
        let app = router(state.clone());
        let doc = json!({ "sites": [{ "_id": "s", "name": "default" }], "wlanconf": [{ "name": "Home" }], "networkconf": [], "setting": [], "devices": [] });
        let req = Request::post("/api/settings/state").header(header::COOKIE, &cookie).header("x-requested-with", "apctl").header(header::CONTENT_TYPE, "application/json");
        let res = app.clone().oneshot(req.body(Body::from(doc.to_string())).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body: Value = serde_json::from_slice(&axum::body::to_bytes(res.into_body(), 1 << 16).await.unwrap()).unwrap();
        assert_eq!(body, json!({ "ok": true }), "the summary is the settings page's to fetch");
        assert!(matches!(engine.try_recv(), Ok(crate::engine::Input::SetState { .. })));
        // As the engine stores it.
        let summary = crate::dryrun::summarize_state(&doc);
        {
            let mut live = state.live.write().unwrap();
            live.state = Some(Arc::new(doc));
            live.state_imported_at = Some(7);
        }
        let req = Request::get("/api/settings/state").header(header::COOKIE, &cookie).body(Body::empty()).unwrap();
        let res = app.oneshot(req).await.unwrap();
        let body: Value = serde_json::from_slice(&axum::body::to_bytes(res.into_body(), 1 << 16).await.unwrap()).unwrap();
        assert_eq!(body, json!({ "imported_at": 7, "summary": summary }));
    }

    #[tokio::test]
    async fn changes_need_the_csrf_header() {
        let (state, _engine, cookie, _dir) = logged_in();
        let app = router(state);
        let post = |csrf: bool| {
            let mut req = Request::post("/api/alerts/read").header(header::COOKIE, &cookie);
            if csrf {
                req = req.header("x-requested-with", "apctl");
            }
            app.clone().oneshot(req.body(Body::empty()).unwrap())
        };
        let refused = post(false).await.unwrap();
        assert_eq!(refused.status(), StatusCode::FORBIDDEN);
        let body: Value = serde_json::from_slice(&axum::body::to_bytes(refused.into_body(), 1 << 16).await.unwrap()).unwrap();
        assert_eq!(body, json!({ "error": "missing X-Requested-With: apctl header" }));
        assert_eq!(post(true).await.unwrap().status(), StatusCode::OK);
        // Reads need no header.
        let req = Request::get("/api/status").header(header::COOKIE, &cookie).body(Body::empty()).unwrap();
        assert_eq!(app.clone().oneshot(req).await.unwrap().status(), StatusCode::OK);
        // But those that log in to an AP do: a link from another site doesn't.
        let ssh = |csrf: bool| {
            let mut req = Request::get("/api/clients/00:11:22:33:44:01/link").header(header::COOKIE, &cookie);
            if csrf {
                req = req.header("x-requested-with", "apctl");
            }
            app.clone().oneshot(req.body(Body::empty()).unwrap())
        };
        assert_eq!(ssh(false).await.unwrap().status(), StatusCode::FORBIDDEN);
        assert_eq!(ssh(true).await.unwrap().status(), StatusCode::NOT_FOUND, "past the check: an unknown client");
        let spectral = Request::get("/api/devices/02:00:00:00:00:01/spectral?band=na").header(header::COOKIE, &cookie).body(Body::empty()).unwrap();
        assert_eq!(app.clone().oneshot(spectral).await.unwrap().status(), StatusCode::FORBIDDEN, "likewise");
    }

    #[tokio::test]
    async fn a_malformed_request_is_answered_in_json() {
        let (state, _engine, cookie, _dir) = logged_in();
        let app = router(state);
        let error = |res: Response| async move {
            let status = res.status();
            let body: Value = serde_json::from_slice(&axum::body::to_bytes(res.into_body(), 1 << 16).await.unwrap()).unwrap();
            (status, body["error"].as_str().unwrap_or_else(|| panic!("no error in {body}")).to_string())
        };
        let get = |path: &str| app.clone().oneshot(Request::get(path).header(header::COOKIE, &cookie).body(Body::empty()).unwrap());
        assert_eq!(error(get("/api/devices/nope").await.unwrap()).await, (StatusCode::BAD_REQUEST, "invalid MAC nope".into()));
        let (status, msg) = error(get("/api/series/clients?from=soon").await.unwrap()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(msg.starts_with("Failed to deserialize query string"), "{msg}");
        let (status, msg) = error(get("/api/series/ap_stats?key=02:00:00:00:00:01&fields=cpu,nope").await.unwrap()).await;
        assert_eq!((status, msg.as_str()), (StatusCode::BAD_REQUEST, "ap_stats has no field nope"));
        let (status, msg) = error(get("/api/site/activity?mac=02:00:00:00:00").await.unwrap()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "not an empty chart: {msg}");
        // A MAC in a query is read as the query is: the same answer on every route.
        for path in ["/api/connections?client=nope", "/api/events?device=nope", "/api/events?client=nope", "/api/logs?device=nope"] {
            let (status, msg) = error(get(path).await.unwrap()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{path}");
            assert!(msg.starts_with("Failed to deserialize query string") && msg.contains("nope"), "{path}: {msg}");
        }
        assert_eq!(get("/api/events?device=02-00-00-00-00-01").await.unwrap().status(), StatusCode::OK);
        assert_eq!(get("/api/connections?client=AA-BB-CC-DD-EE-FF").await.unwrap().status(), StatusCode::OK);
        let put = |content_type: &str, body: &'static str| {
            let req = Request::put("/api/clients/02:00:00:00:01:01/alias").header(header::COOKIE, &cookie).header("x-requested-with", "apctl").header(header::CONTENT_TYPE, content_type);
            app.clone().oneshot(req.body(Body::from(body)).unwrap())
        };
        let (status, msg) = error(put("application/json", "{\"alias\":").await.unwrap()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(msg.starts_with("Failed to parse the request body as JSON"), "{msg}");
        let (status, msg) = error(put("text/plain", "{}").await.unwrap()).await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "the rejection's own status: {msg}");
        let (status, _) = error(put("application/json", "{\"alias\": 5}").await.unwrap()).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    }

    /// The app's state with one user, that user's session cookie, and the data directory.
    #[tokio::test]
    async fn an_aps_page_starts_stops_and_deletes_its_packet_captures() {
        let (mut state, mut engine, cookie, dir) = logged_in();
        const PATH: &str = "/api/devices/02:00:00:00:00:01/captures";
        let ap: Mac = "02:00:00:00:00:01".parse().unwrap();
        let send = |app: &Router, method: &str, path: &str, body: Option<Value>| {
            let req = Request::builder().method(method).uri(path).header(header::COOKIE, &cookie).header("x-requested-with", "apctl").header(header::CONTENT_TYPE, "application/json");
            app.clone().oneshot(req.body(body.map_or(Body::empty(), |b| Body::from(b.to_string()))).unwrap())
        };
        let json_of = |res: Response| async move { serde_json::from_slice::<Value>(&axum::body::to_bytes(res.into_body(), 1 << 16).await.unwrap()).unwrap() };
        let ask = json!({ "target": { "kind": "uplink" }, "duration": 30, "max_kb": 2048 });
        // In shadow mode: none.
        let app = router(state.clone());
        assert_eq!(json_of(send(&app, "GET", PATH, None).await.unwrap()).await["unavailable"], "needs active mode");
        assert_eq!(send(&app, "POST", PATH, Some(ask.clone())).await.unwrap().status(), StatusCode::CONFLICT);
        drop(app);
        let s = state.get_mut();
        s.active = true;
        s.uploads = Some(Arc::new(crate::capture_tls::Uploads { dir: dir.join("captures"), base: "https://unifi:8080".into(), pin: "sha256//x".into() }));
        crate::packetcap::tests::heard(&mut state.live.write().unwrap(), ap, crate::packetcap::tests::inform());
        let app = router(state.clone());
        let page = json_of(send(&app, "GET", PATH, None).await.unwrap()).await;
        assert_eq!(page["unavailable"], Value::Null);
        assert_eq!(page["networks"], json!([{ "essid": "Guests", "bands": ["ng"] }, { "essid": "Home", "bands": ["na"] }, { "essid": "IoT", "bands": ["ng"] }]), "its guest network, not its mesh link");
        let mut wrong = ask.clone();
        wrong["duration"] = json!(5);
        assert_eq!(send(&app, "POST", PATH, Some(wrong)).await.unwrap().status(), StatusCode::BAD_REQUEST);
        let res = send(&app, "POST", PATH, Some(ask.clone())).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let c = json_of(res).await;
        assert_eq!((c["state"].as_str(), c["interfaces"].clone(), c.get("token")), (Some("asked"), json!(["eth0"]), None), "its token is never shown");
        match engine.try_recv() {
            Ok(crate::engine::Input::Note(e)) => assert_eq!(e.kind, crate::engine::EventKind::ApCaptureRequested),
            _ => panic!("no event"),
        }
        let res = send(&app, "POST", PATH, Some(ask)).await.unwrap();
        assert_eq!((res.status(), json_of(res).await["error"].as_str()), (StatusCode::CONFLICT, Some("the AP cannot capture now: capturing already")));
        let id = c["id"].as_u64().unwrap();
        assert_eq!(send(&app, "DELETE", &format!("/api/captures/{id}"), None).await.unwrap().status(), StatusCode::CONFLICT, "under way");
        assert_eq!(send(&app, "POST", &format!("/api/captures/{id}/stop"), None).await.unwrap().status(), StatusCode::OK);
        assert_eq!(json_of(send(&app, "GET", PATH, None).await.unwrap()).await["captures"][0]["state"], "failed");
        assert_eq!(send(&app, "GET", &format!("/api/captures/{id}/file"), None).await.unwrap().status(), StatusCode::NOT_FOUND, "no file came");
        assert_eq!(send(&app, "DELETE", &format!("/api/captures/{id}"), None).await.unwrap().status(), StatusCode::OK);
        assert_eq!(json_of(send(&app, "GET", PATH, None).await.unwrap()).await["captures"], json!([]));
        assert_eq!(send(&app, "POST", &format!("/api/captures/{id}/stop"), None).await.unwrap().status(), StatusCode::NOT_FOUND);
    }

    fn logged_in() -> (AppState, tokio::sync::mpsc::Receiver<crate::engine::Input>, String, TestDir) {
        logged_in_behind(&[])
    }

    /// As `logged_in`, with these trusted proxies.
    fn logged_in_behind(proxies: &[&str]) -> (AppState, tokio::sync::mpsc::Receiver<crate::engine::Input>, String, TestDir) {
        let (mut state, engine, dir) = state();
        let file = state.backups.data_dir.join("users");
        std::fs::write(&file, format!("admin:{}\n", crate::auth::hash_password("x").unwrap())).unwrap();
        let proxies = Arc::new(crate::auth::Proxies::parse(&proxies.iter().map(|p| p.to_string()).collect::<Vec<_>>()).unwrap());
        state.get_mut().auth = Arc::new(crate::auth::Auth::new(crate::auth::Users::load(&file).unwrap(), &state.store, state.writer.clone(), proxies).unwrap());
        let cookie = format!("{}={}", crate::auth::COOKIE, state.auth.create("admin"));
        (state, engine, cookie, dir)
    }

    #[tokio::test]
    async fn saved_backup_settings_are_in_effect_at_once() {
        let (state, _engine, cookie, _dir) = logged_in();
        let app = router(state.clone());
        let index = || async {
            let req = Request::get("/api/backups").header(header::COOKIE, &cookie).body(Body::empty()).unwrap();
            let res = app.clone().oneshot(req).await.unwrap();
            serde_json::from_slice::<Value>(&axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap()).unwrap()
        };
        // Unreadable: the defaults (on) to start the form from, but no run is announced.
        state.writer.exec(Db::Config, "INSERT INTO backup_settings (id, json) VALUES (1, 'not json')", vec![]);
        flushed(&state.writer);
        let unreadable = index().await;
        assert_eq!((unreadable["settings"]["enabled"].as_bool(), unreadable["next_run"].is_null()), (Some(true), true));
        assert!(unreadable["settings_error"].as_str().is_some_and(|e| e.contains("no automatic backup")), "{unreadable}");
        let body = json!({ "enabled": false, "frequency": "weekly", "minute_utc": 60, "weekday": 2, "monthday": 1, "keep": 5, "days": 7 });
        let req = Request::put("/api/backups/settings")
            .header(header::COOKIE, &cookie)
            .header("x-requested-with", "apctl")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        assert_eq!(app.clone().oneshot(req).await.unwrap().status(), StatusCode::OK);
        // Read back straight away, before the writer has committed anything.
        let index = index().await;
        assert_eq!(index["settings"], body);
        assert!(index["next_run"].is_null(), "automatic backups are off");
        let keys: Vec<&str> = index.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys, ["backups", "encrypted", "next_run", "restore_failed", "restore_pending", "settings", "settings_error"]);
        assert!(index["settings_error"].is_null(), "saved again: readable");
    }

    #[tokio::test]
    async fn a_backup_that_cannot_be_deleted_is_reported() {
        let (state, _engine, cookie, _dir) = logged_in();
        // A directory where the backup's file would be: there, but no file to delete.
        let name = "apctl-0.1.0-20260101-000000.apb";
        std::fs::create_dir_all(state.backups.dir().join(name)).unwrap();
        let app = router(state);
        let delete = |name: &str| {
            let req = Request::delete(format!("/api/backups/file/{name}")).header(header::COOKIE, &cookie).header("x-requested-with", "apctl");
            app.clone().oneshot(req.body(Body::empty()).unwrap())
        };
        assert_eq!(delete(name).await.unwrap().status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(delete("apctl-0.1.0-20260101-000001.apb").await.unwrap().status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn backups_download_with_their_length_and_uncompressed() {
        let (state, _engine, cookie, _dir) = logged_in();
        let m = crate::backup::create(&state.backups, &state.backups.data_dir, crate::backup::Kind::Manual, 0).unwrap();
        let raw = std::fs::read(state.backups.dir().join(&m.name)).unwrap();
        let app = router(state);
        let req = Request::get(format!("/api/backups/file/{}", m.name)).header(header::COOKIE, &cookie).header(header::ACCEPT_ENCODING, "gzip").body(Body::empty()).unwrap();
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert!(res.headers().get(header::CONTENT_ENCODING).is_none());
        assert_eq!(res.headers().get(header::CACHE_CONTROL).map(|v| v.to_str().unwrap()), Some("no-store"), "a route that hands out secrets");
        assert_eq!(res.headers().get(header::CONTENT_LENGTH).map(|v| v.to_str().unwrap().to_string()), Some(raw.len().to_string()));
        assert_eq!(axum::body::to_bytes(res.into_body(), 1 << 24).await.unwrap(), raw);
    }

    #[tokio::test]
    async fn a_panicked_task_is_an_internal_error_without_detail() {
        let e = tokio::task::spawn_blocking(|| panic!("reading /data/config.db")).await.unwrap_err();
        let ApiError(status, msg) = ApiError::from(e);
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(msg, INTERNAL);
    }

    /// Serves the app on a port of its own, as a browser reaches it.
    pub(crate) async fn serve(app: Router) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = app.into_make_service_with_connect_info::<std::net::SocketAddr>();
        tokio::spawn(async move { axum::serve(listener, server).await.unwrap() });
        addr
    }

    /// A WebSocket handshake by hand: the status line's code, and the open connection.
    pub(crate) async fn handshake(addr: std::net::SocketAddr, path: &str, cookie: &str, origin: Option<String>) -> (String, tokio::net::TcpStream) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let origin = origin.map(|o| format!("Origin: {o}\r\n")).unwrap_or_default();
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nCookie: {cookie}\r\n{origin}\r\n"
        );
        tcp.write_all(req.as_bytes()).await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut b = [0u8; 1];
            tcp.read_exact(&mut b).await.unwrap();
            head.push(b[0]);
        }
        let status = String::from_utf8(head).unwrap().split(' ').nth(1).unwrap().to_string();
        (status, tcp)
    }

    /// The next frame the server sends (never masked): its opcode and payload.
    pub(crate) async fn frame(tcp: &mut tokio::net::TcpStream) -> (u8, Vec<u8>) {
        use tokio::io::AsyncReadExt;
        let read = async {
            let mut head = [0u8; 2];
            tcp.read_exact(&mut head).await.unwrap();
            let len = match head[1] & 0x7f {
                126 => tcp.read_u16().await.unwrap() as usize,
                127 => tcp.read_u64().await.unwrap() as usize,
                n => n as usize,
            };
            let mut payload = vec![0; len];
            tcp.read_exact(&mut payload).await.unwrap();
            (head[0] & 0x0f, payload)
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), read).await.expect("a frame")
    }

    /// A frame from the page: masked, as a browser sends it (with a zero mask, so as it is).
    pub(crate) async fn from_page(tcp: &mut tokio::net::TcpStream, op: u8, payload: &[u8]) {
        use tokio::io::AsyncWriteExt;
        let mut f = vec![0x80 | op];
        match payload.len() {
            n @ ..126 => f.push(0x80 | n as u8),
            n => {
                f.push(0x80 | 126);
                f.extend_from_slice(&u16::try_from(n).unwrap().to_be_bytes());
            }
        }
        f.extend_from_slice(&[0; 4]);
        f.extend_from_slice(payload);
        tcp.write_all(&f).await.unwrap();
    }

    /// The error the page is told, and that a close follows it.
    pub(crate) async fn error(tcp: &mut tokio::net::TcpStream) -> String {
        let (op, text) = frame(tcp).await;
        assert_eq!((op, frame(tcp).await.0), (1, 8), "text, then closed");
        serde_json::from_slice::<Value>(&text).unwrap()["error"].as_str().unwrap().to_string()
    }

    #[tokio::test]
    async fn the_live_socket_checks_the_origin_and_closes_at_logout() {
        use tokio::io::AsyncReadExt;
        let (state, _engine, cookie, _dir) = logged_in();
        let app = router(state);
        let addr = serve(app.clone()).await;
        let open = |origin: Option<String>| handshake(addr, "/api/ws", &cookie, origin);
        assert_eq!(open(Some("http://evil.example".into())).await.0, "403");
        assert_eq!(open(None).await.0, "101", "no Origin: not a browser page");
        let (status, mut tcp) = open(Some(format!("http://{addr}"))).await;
        assert_eq!(status, "101");
        let logout = |csrf: bool| {
            let req = Request::post("/api/logout").header(header::COOKIE, &cookie);
            app.clone().oneshot(if csrf { req.header("x-requested-with", "apctl") } else { req }.body(Body::empty()).unwrap())
        };
        // Another site cannot log the visitor out.
        assert_eq!(logout(false).await.unwrap().status(), StatusCode::FORBIDDEN);
        assert_eq!(open(None).await.0, "101", "still logged in");
        assert_eq!(logout(true).await.unwrap().status(), StatusCode::OK);
        let (op, close) = frame(&mut tcp).await;
        assert_eq!((op, u16::from_be_bytes([close[0], close[1]]), &close[2..]), (8, 1008, &b"logged out"[..]), "closed at the logout");
        // The server waits for the page's answer, reading what came before it: its close ends
        // cleanly, not in a reset.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        from_page(&mut tcp, 0xa, b"").await;
        from_page(&mut tcp, 0x8, &close[..2]).await;
        let mut rest = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(5), tcp.read_to_end(&mut rest)).await.expect("closed").unwrap();
        assert!(rest.is_empty());
    }

    #[tokio::test]
    async fn the_live_socket_reads_in_no_big_frame() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (state, _engine, cookie, _dir) = logged_in();
        let (status, mut tcp) = handshake(serve(router(state)).await, "/api/ws", &cookie, None).await;
        assert_eq!(status, "101");
        // Only the header of a 2 KiB frame (masked, as from a browser): closed without the rest.
        tcp.write_all(&[0x82, 0x80 | 126, 0x08, 0x00, 0, 0, 0, 0]).await.unwrap();
        let mut rest = Vec::new();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), tcp.read_to_end(&mut rest)).await.expect("closed");
    }

    #[tokio::test]
    async fn the_live_socket_pings_its_page_and_lets_go_of_one_that_answers_none() {
        use tokio::io::AsyncReadExt;
        let (state, _engine, _cookie, _dir) = logged_in();
        let (auth, tx) = (state.auth.clone(), state.tx.clone());
        let page = move |upgrade: WebSocketUpgrade| async move {
            let rx = tx.subscribe();
            upgrade.on_upgrade(move |socket| live_socket(socket, rx, auth, None, std::time::Duration::from_millis(100)))
        };
        let (status, mut tcp) = handshake(serve(Router::new().route("/w", axum::routing::get(page))).await, "/w", "", None).await;
        assert_eq!(status, "101");
        let pinged = async |tcp: &mut tokio::net::TcpStream| {
            assert_eq!(frame(tcp).await, (9, vec![]), "a ping");
            assert_eq!(frame(tcp).await, (1, PING_TEXT.as_bytes().to_vec()), "and one a script sees");
        };
        // Answered (a pong): open past more pings than may go unanswered.
        for _ in 0..UNANSWERED + 2 {
            pinged(&mut tcp).await;
            from_page(&mut tcp, 0xa, b"").await;
        }
        // Unanswered: let go at the next ping, with nothing more sent.
        for _ in 0..UNANSWERED {
            pinged(&mut tcp).await;
        }
        let mut rest = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(5), tcp.read_to_end(&mut rest)).await.expect("closed").unwrap();
        assert!(rest.is_empty());
    }

    #[tokio::test]
    async fn a_session_that_ended_before_its_socket_watches_it_ends_the_socket_at_once() {
        let (state, _engine, _cookie, _dir) = logged_in();
        let token = state.auth.create("admin");
        let session = state.auth.session_of(&token).unwrap();
        let ends = |wait| tokio::time::timeout(std::time::Duration::from_millis(wait), session_ends(&state.auth, Some(&session.hash)));
        assert!(ends(100).await.is_err(), "still there");
        // Expired between the upgrade and the first look: not up to 30 s later.
        state.auth.age_session(&token, 31 * 86400);
        assert!(ends(1000).await.is_ok());
    }

    #[tokio::test]
    async fn a_terminal_is_for_logged_in_pages_of_this_server_and_says_why_it_cannot_open() {
        const PATH: &str = "/api/devices/02:00:00:00:00:01/terminal?cols=100&rows=30";
        // Read-only mode has no logins: no shell for anyone.
        let (app, _engine, _dir) = app();
        assert_eq!(app.oneshot(Request::get(PATH).body(Body::empty()).unwrap()).await.unwrap().status(), StatusCode::FORBIDDEN);
        // Why one cannot open comes over the socket, then a close frame.
        let why = |addr: std::net::SocketAddr, cookie: String| async move {
            let (status, mut tcp) = handshake(addr, PATH, &cookie, Some(format!("http://{addr}"))).await;
            assert_eq!(status, "101");
            error(&mut tcp).await
        };
        let (state, _engine, cookie, _dir) = logged_in();
        let addr = serve(router(state)).await;
        assert_eq!(handshake(addr, PATH, &cookie, Some("http://evil.example".into())).await.0, "403");
        assert_eq!(handshake(addr, PATH, "", Some(format!("http://{addr}"))).await.0, "401");
        assert!(why(addr, cookie).await.contains("active mode"));
        let (mut state, _engine, cookie, _dir) = logged_in();
        state.get_mut().active = true;
        let addr = serve(router(state.clone())).await;
        assert!(why(addr, cookie.clone()).await.contains("unknown AP"));
        // An AP whose host key apctl has not learnt: no login is tried.
        let (tx, _) = broadcast::channel(16);
        let mut engine = crate::engine::Engine::new(state.writer.clone(), Default::default(), state.live.clone(), tx);
        engine.handle(report(json!({ "mac": "02:00:00:00:00:01", "hostname": "Hall", "ip": "192.0.2.9", "uptime": 100 })));
        assert!(why(addr, cookie).await.contains("host key"));
    }

    #[tokio::test]
    async fn a_session_cookie_planted_before_ours_does_not_lock_the_user_out() {
        let (state, _engine, cookie, _dir) = logged_in();
        let app = router(state);
        // As a sibling subdomain can set it: for the parent domain, sent first.
        let both = format!("{}=planted; {cookie}", crate::auth::COOKIE);
        let send = |req: axum::http::request::Builder| app.clone().oneshot(req.header(header::COOKIE, &both).body(Body::empty()).unwrap());
        assert_eq!(send(Request::get("/api/status")).await.unwrap().status(), StatusCode::OK);
        let me = send(Request::get("/api/me")).await.unwrap();
        let me: Value = serde_json::from_slice(&axum::body::to_bytes(me.into_body(), 1 << 16).await.unwrap()).unwrap();
        assert_eq!(me["user"], "admin");
        // A logout ends the valid session among them.
        assert_eq!(send(Request::post("/api/logout").header("x-requested-with", "apctl")).await.unwrap().status(), StatusCode::OK);
        assert_eq!(send(Request::get("/api/status")).await.unwrap().status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn the_first_account_needs_the_setup_code_and_its_password_changes_given_the_current_one() {
        use crate::auth::{Auth, Users};
        let (mut state, _engine, dir) = state();
        state.get_mut().auth = Arc::new(Auth::new(Users::managed(&dir).unwrap(), &state.store, state.writer.clone(), Default::default()).unwrap());
        let code = state.auth.setup_code().expect("no accounts: a setup code");
        assert!(code.len() == 19 && code.split('-').all(|g| g.len() == 4 && g.bytes().all(|b| b.is_ascii_digit() || b.is_ascii_uppercase())), "{code}");
        let app = router(state.clone());
        let call = |method: &str, path: &str, cookie: Option<&str>, body: Option<Value>| {
            let mut req = Request::builder().method(method).uri(path).header("x-requested-with", "apctl").extension(axum::extract::ConnectInfo(std::net::SocketAddr::from(([192, 0, 2, 7], 40000))));
            if let Some(c) = cookie {
                req = req.header(header::COOKIE, c);
            }
            if body.is_some() {
                req = req.header(header::CONTENT_TYPE, "application/json");
            }
            let req = req.body(body.map_or(Body::empty(), |b| Body::from(b.to_string()))).unwrap();
            let app = app.clone();
            async move {
                let res = app.oneshot(req).await.unwrap();
                let status = res.status();
                let cookie = res.headers().get(header::SET_COOKIE).map(|v| v.to_str().unwrap().split(';').next().unwrap().to_string());
                let body = axum::body::to_bytes(res.into_body(), 1 << 16).await.unwrap();
                (status, serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null), cookie)
            }
        };
        let setup = |code: &str, user: &str, password: &str| call("POST", "/api/setup", None, Some(json!({ "code": code, "username": user, "password": password })));

        // Nothing is open before the account is made; the page is told to offer it.
        assert_eq!(call("GET", "/api/status", None, None).await.0, StatusCode::UNAUTHORIZED);
        let (status, me, _) = call("GET", "/api/me", None, None).await;
        assert_eq!((status, &me["setup"]), (StatusCode::UNAUTHORIZED, &json!(true)));
        assert_eq!(setup("2222-2222-2222-2222", "admin", "correct horse").await.0, StatusCode::UNAUTHORIZED, "a wrong code");
        assert_eq!(setup(&code, "admin", "short").await.0, StatusCode::BAD_REQUEST);
        assert_eq!(setup(&code, "ad:min", "correct horse").await.0, StatusCode::BAD_REQUEST);
        assert_eq!(setup(&code, "#admin", "correct horse").await.0, StatusCode::BAD_REQUEST, "the file would read it as a comment");
        // The code as typed: any case, without its dashes.
        let (status, body, cookie) = setup(&code.replace('-', "").to_lowercase(), "admin", "correct horse").await;
        assert_eq!((status, &body["user"]), (StatusCode::OK, &json!("admin")), "{body}");
        let admin = cookie.expect("logged in");
        let file = dir.join(crate::auth::ACCOUNTS_FILE);
        assert!(std::fs::read_to_string(&file).unwrap().lines().any(|l| l.starts_with("admin:$argon2id$")));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(setup(&code, "other", "correct horse").await.0, StatusCode::CONFLICT, "once only");
        assert_eq!(call("GET", "/api/me", None, None).await.1["setup"], false);
        assert_eq!(call("GET", "/api/status", Some(&admin), None).await.0, StatusCode::OK);

        // The one account; its password changed in the UI, given the current one.
        let (status, list, _) = call("GET", "/api/accounts", Some(&admin), None).await;
        assert_eq!((status, list), (StatusCode::OK, json!({ "managed": true, "file": null, "user": "admin" })));
        let login = || call("POST", "/api/login", None, Some(json!({ "username": "admin", "password": "correct horse" })));
        let (status, _, other) = login().await;
        assert_eq!(status, StatusCode::OK);
        let other = other.unwrap();
        let change = |current: &str, password: &str| call("PUT", "/api/account/password", Some(&admin), Some(json!({ "current": current, "password": password })));
        assert_eq!(change("correct horse", "short").await.0, StatusCode::BAD_REQUEST);
        let (status, body, _) = change("wrong horse", "a new password").await;
        assert_eq!((status, &body["error"]), (StatusCode::FORBIDDEN, &json!("wrong current password")), "not a 401: the session stays");
        let missing = call("PUT", "/api/account/password", Some(&admin), Some(json!({ "password": "a new password" }))).await.0;
        assert!(missing.is_client_error() && missing != StatusCode::UNAUTHORIZED, "{missing}");
        assert_eq!(call("GET", "/api/status", Some(&other), None).await.0, StatusCode::OK, "nothing changed");
        // A temporary file left over, readable by all: the accounts written through it are not.
        let tmp = file.with_extension("tmp");
        std::fs::write(&tmp, "").unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)).unwrap();
        // The new password ends the account's other sessions, but not the one that changed it.
        assert_eq!(change("correct horse", "a new password").await.0, StatusCode::OK);
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(call("GET", "/api/status", Some(&other), None).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(call("GET", "/api/status", Some(&admin), None).await.0, StatusCode::OK);
        assert_eq!(login().await.0, StatusCode::UNAUTHORIZED, "the old password is gone");
        // Wrong current passwords count as failed logins: after the wrong setup code, the wrong
        // current password and the old password's login, two more make five, and the address waits.
        for _ in 0..2 {
            assert_eq!(change("correct horse", "another password").await.0, StatusCode::FORBIDDEN);
        }
        assert_eq!(change("a new password", "another password").await.0, StatusCode::TOO_MANY_REQUESTS);
        // No more accounts are made in the UI.
        assert_eq!(call("POST", "/api/accounts", Some(&admin), Some(json!({ "username": "guest", "password": "guest password" }))).await.0, StatusCode::METHOD_NOT_ALLOWED);

        // The next start reads them, keeps the session made under the current password, and has no setup code.
        flushed(&state.writer);
        let users = Users::managed(&dir).unwrap();
        assert!(users.verify("admin", "a new password") && users.name() == Some("admin"));
        let next = Auth::new(users, &state.store, state.writer.clone(), Default::default()).unwrap();
        assert!(next.setup_code().is_none());
        assert_eq!(next.session_of(admin.split_once('=').unwrap().1).map(|s| s.user), Some("admin".into()));
    }

    #[tokio::test]
    async fn accounts_from_a_users_file_or_none_cannot_change_in_the_ui() {
        let (filed, _engine, cookie, _dir) = logged_in();
        let app = router(filed);
        let send = |req: axum::http::request::Builder, body: Value| {
            let req = req.header(header::COOKIE, &cookie).header("x-requested-with", "apctl").header(header::CONTENT_TYPE, "application/json").body(Body::from(body.to_string())).unwrap();
            app.clone().oneshot(req)
        };
        let list = send(Request::get("/api/accounts"), Value::Null).await.unwrap();
        let list: Value = serde_json::from_slice(&axum::body::to_bytes(list.into_body(), 1 << 16).await.unwrap()).unwrap();
        assert_eq!((&list["managed"], &list["user"]), (&json!(false), &json!("admin")));
        assert!(list["file"].as_str().is_some_and(|f| f.ends_with("users")));
        let req = Request::put("/api/account/password").extension(axum::extract::ConnectInfo(std::net::SocketAddr::from(([192, 0, 2, 7], 40000))));
        assert_eq!(send(req, json!({ "current": "x", "password": "long enough" })).await.unwrap().status(), StatusCode::CONFLICT);

        // Without login (`--no-login`, the test state's): read-only, no setup.
        let (open, _engine, _dir) = state();
        assert!(open.auth.setup_code().is_none() && !open.auth.enabled());
        let req = Request::put("/api/account/password").header("x-requested-with", "apctl").header(header::CONTENT_TYPE, "application/json").body(Body::from("{}")).unwrap();
        assert_eq!(router(open).oneshot(req).await.unwrap().status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn a_session_used_a_day_later_gets_its_cookie_again() {
        let (state, _engine, cookie, _dir) = logged_in_behind(&["10.42.0.0/16"]);
        let token = cookie.split_once('=').unwrap().1;
        let auth = state.auth.clone();
        let app = router(state);
        let from = |peer: &str, path: &'static str| {
            let peer = axum::extract::ConnectInfo(std::net::SocketAddr::new(peer.parse().unwrap(), 40000));
            let req = Request::get(path).header(header::COOKIE, &cookie).header("x-forwarded-proto", "https").extension(peer).body(Body::empty()).unwrap();
            let app = app.clone();
            async move {
                let res = app.oneshot(req).await.unwrap();
                assert_eq!(res.status(), StatusCode::OK);
                res.headers().get(header::SET_COOKIE).map(|v| v.to_str().unwrap().to_string())
            }
        };
        const PROXY: &str = "10.42.0.3";
        assert_eq!(from(PROXY, "/api/status").await, None, "fresh from the login");
        for path in ["/api/status", "/api/me"] {
            auth.age_session(token, 2 * 86400);
            let c = from(PROXY, path).await.unwrap_or_else(|| panic!("{path}: no cookie"));
            assert!(c.starts_with(&format!("{}={token};", crate::auth::COOKIE)) && c.contains("Max-Age=2592000") && c.ends_with("; Secure"), "{c}");
            assert_eq!(from(PROXY, path).await, None, "{path}: once a day");
        }
        // X-Forwarded-Proto is believed only from a trusted proxy.
        auth.age_session(token, 2 * 86400);
        let c = from("192.168.1.20", "/api/status").await.unwrap();
        assert!(c.contains("Max-Age=2592000") && !c.contains("Secure"), "{c}");
    }

    #[tokio::test]
    async fn healthz_fails_once_the_engine_has_stopped() {
        let (app, engine, _dir) = app();
        assert_eq!(get(&app, "/healthz").await.status(), StatusCode::OK);
        drop(engine); // as when the engine thread panics
        assert_eq!(get(&app, "/healthz").await.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn an_exit_asked_for_before_it_is_awaited_is_seen() {
        let exit = Exit::default();
        assert_eq!(exit.status(), None);
        exit.request(75);
        assert_eq!((exit.requested().await, exit.status()), (75, Some(75)));
    }

    #[tokio::test]
    async fn healthz_fails_while_the_writers_backlog_stays_over_its_limit() {
        let (mut s, _engine, _dir) = state();
        // A writer that takes nothing off its queue (a volume that hangs).
        let (writer, _kept) = store::capture();
        s.get_mut().writer = writer.clone();
        let app = router(s);
        for _ in 0..=store::BACKLOG_LIMIT {
            writer.exec(Db::Logs, "SELECT 1", vec![]);
        }
        assert_eq!(get(&app, "/healthz").await.status(), StatusCode::OK, "over the limit just now: a burst");
        writer.age_backlog(std::time::Duration::from_secs(61));
        let res = get(&app, "/healthz").await;
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(axum::body::to_bytes(res.into_body(), 1 << 10).await.unwrap(), "database writer behind");
        // Back at the limit: it gets through its queue again.
        writer.taken(1);
        assert_eq!(get(&app, "/healthz").await.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn healthz_finds_the_writer_behind_only_a_minute_after_a_capture_was_replayed() {
        let (mut s, _engine, _dir) = state();
        let (writer, _kept) = store::capture();
        s.get_mut().writer = writer.clone();
        let clock = s.clock.clone();
        let app = router(s);
        for _ in 0..=store::BACKLOG_LIMIT {
            writer.exec(Db::Logs, "SELECT 1", vec![]);
        }
        // A replay, which queues writes as fast as the engine makes them, has kept the backlog over the limit for a minute.
        clock.observe(1000, crate::clock::Boot::now(), crate::shadow::Paced::Replay);
        writer.age_backlog(std::time::Duration::from_secs(61));
        assert_eq!(get(&app, "/healthz").await.status(), StatusCode::OK, "replayed");
        // It ends, and a live capture follows, the backlog still over the limit: behind once it has been so a minute since.
        clock.reset();
        clock.observe(2000, crate::clock::Boot::now(), crate::shadow::Paced::Live);
        clock.age(std::time::Duration::from_secs(59));
        assert_eq!(get(&app, "/healthz").await.status(), StatusCode::OK, "59 s after the replay");
        clock.age(std::time::Duration::from_secs(2));
        let res = get(&app, "/healthz").await;
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(axum::body::to_bytes(res.into_body(), 1 << 10).await.unwrap(), "database writer behind");
    }

    #[tokio::test]
    async fn healthz_fails_while_write_batches_are_lost() {
        let (s, _engine, _dir) = state();
        let app = router(s.clone());
        // A statement that ends the batch's transaction loses the batch, as a full disk does.
        let lose = || {
            s.writer.exec(Db::Config, "ROLLBACK", vec![]);
            s.writer.flush(std::time::Duration::from_secs(5))
        };
        for _ in 0..2 {
            assert!(!lose());
        }
        assert_eq!(get(&app, "/healthz").await.status(), StatusCode::OK, "two lost batches are not yet a failing disk");
        assert!(!lose());
        assert_eq!(get(&app, "/healthz").await.status(), StatusCode::SERVICE_UNAVAILABLE);
        s.writer.exec(Db::Config, "INSERT INTO client_aliases (mac, alias, updated) VALUES ('a', 'x', 1)", vec![]);
        assert!(s.writer.flush(std::time::Duration::from_secs(5)));
        assert_eq!(get(&app, "/healthz").await.status(), StatusCode::OK);
    }
}
