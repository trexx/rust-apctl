//! HTTPS beside the informs, on their port, for the APs' packet captures (see
//! [`crate::packetcap`]): the firmware uploads them only to an https:// URL. A connection
//! that opens with a TLS handshake goes to the upload server; any other, to the informs, as
//! before. The key is made once and kept in the data folder (`capture-key.pem`); the
//! certificate is made from it at each start (the firmware checks only the key, by its pin).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use axum::Router;
use axum::extract::{DefaultBodyLimit, Multipart, Path as UrlPath, State};
use axum::http::{HeaderMap, StatusCode, header};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::server::TlsStream;

use crate::engine::{Input, SharedLive};
use crate::packetcap;

/// The key file, in the data folder.
const KEY_FILE: &str = "capture-key.pem";
/// How long a new connection has to send its first byte, and a TLS one to finish its
/// handshake. An AP sends at once; a connection that sends nothing in time goes to the
/// informs, as it did before there was TLS here.
const FIRST_BYTE: Duration = Duration::from_secs(10);
const HANDSHAKE: Duration = Duration::from_secs(10);
/// The largest upload taken, a capture at the largest size cap (each is held to its own
/// cap: see `packetcap::upload_cap`). Written to disk as it comes.
const UPLOAD_MAX: usize = *packetcap::SIZES_KB.end() as usize * 2048 + (2 << 20);
/// How long an upload may take, from its headers: the LAN carries the largest in seconds.
const UPLOAD_TIME: Duration = Duration::from_secs(300);

/// Where captures go and how the APs reach apctl to upload them.
pub struct Uploads {
    /// The folder the uploads are kept in.
    pub dir: PathBuf,
    /// `https://host:port`, the inform port as the configs name it: where an AP that does not
    /// report the URL it informs to uploads (see `packetcap::upload_base`).
    pub base: String,
    /// The key's pin, for the firmware's `--pinnedpubkey`: "sha256//" and the base64 SHA-256
    /// of its SubjectPublicKeyInfo.
    pub pin: String,
}

/// The TLS setup made from the key in `data_dir` (made there now if there is none), and the
/// key's pin.
pub fn tls(data_dir: &Path) -> Result<(tokio_rustls::TlsAcceptor, String)> {
    use base64::Engine as _;
    use rcgen::PublicKeyData as _;
    use sha2::Digest as _;
    let path = data_dir.join(KEY_FILE);
    let key = match read_private(&path) {
        Ok(pem) => rcgen::KeyPair::from_pem(&pem).with_context(|| format!("reading {}", path.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
            write_private(&path, key.serialize_pem().as_bytes()).with_context(|| format!("writing {}", path.display()))?;
            key
        }
        Err(e) => return Err(anyhow::Error::new(e).context(format!("reading {}", path.display()))),
    };
    let cert = rcgen::CertificateParams::new(vec!["apctl".to_string()])?.self_signed(&key)?;
    let pin = format!("sha256//{}", base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(key.subject_public_key_info())));
    let private = rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], private)?;
    // The upload server speaks HTTP/1.1 only.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok((tokio_rustls::TlsAcceptor::from(Arc::new(config)), pin))
}

/// Reads a file only its owner should read (a key): one others may read too (copied or
/// restored under a loose umask) is made the owner's only again, with a warning.
pub(crate) fn read_private(path: &Path) -> std::io::Result<String> {
    use std::io::Read as _;
    use std::os::unix::fs::PermissionsExt as _;
    let mut f = std::fs::File::open(path)?;
    let mode = f.metadata()?.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        match f.set_permissions(std::fs::Permissions::from_mode(0o600)) {
            Ok(()) => tracing::warn!("{} could be read by others (mode {mode:o}): made readable by apctl's user only", path.display()),
            Err(e) => tracing::warn!("{} can be read by others (mode {mode:o}), and could not be changed: {e}", path.display()),
        }
    }
    let mut text = String::new();
    f.read_to_string(&mut text)?;
    Ok(text)
}

/// Writes a file only its owner may read, whole or not at all: to `<path>.new` (one left
/// by a write cut short is replaced), synced, then renamed into place. A key half written
/// would otherwise be unreadable at every later start.
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".new");
    let tmp = std::path::PathBuf::from(tmp);
    match std::fs::remove_file(&tmp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let written = (|| {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written?;
    // The rename itself, made durable.
    std::fs::File::open(path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new(".")))?.sync_all()
}

/// Connections handed out by [`split`]: a listener axum can serve.
pub struct Handed<Io> {
    rx: mpsc::Receiver<(Io, SocketAddr)>,
    local: SocketAddr,
}

impl<Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static> axum::serve::Listener for Handed<Io> {
    type Io = Io;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Io, SocketAddr) {
        match self.rx.recv().await {
            Some(c) => c,
            // The accepting task is gone: nothing more comes.
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        Ok(self.local)
    }
}

/// Accepts on `socket` (each connection set up with `tap`), handing a connection that opens
/// with a TLS handshake, once it is through, to the second listener; any other to the first.
pub fn split(mut socket: TcpListener, tls: tokio_rustls::TlsAcceptor, tap: fn(&mut TcpStream)) -> Result<(Handed<TcpStream>, Handed<TlsStream<TcpStream>>)> {
    let local = socket.local_addr()?;
    let (plain_tx, plain_rx) = mpsc::channel(64);
    let (tls_tx, tls_rx) = mpsc::channel(64);
    tokio::spawn(async move {
        loop {
            let (mut tcp, peer) = axum::serve::Listener::accept(&mut socket).await;
            tap(&mut tcp);
            let (plain_tx, tls_tx, tls) = (plain_tx.clone(), tls_tx.clone(), tls.clone());
            tokio::spawn(async move {
                let mut first = [0u8; 1];
                match tokio::time::timeout(FIRST_BYTE, tcp.peek(&mut first)).await {
                    // Closed, or failed, before a byte.
                    Ok(Ok(0) | Err(_)) => {}
                    // A TLS handshake record.
                    Ok(Ok(_)) if first[0] == 0x16 => match tokio::time::timeout(HANDSHAKE, tls.accept(tcp)).await {
                        Ok(Ok(s)) => {
                            let _ = tls_tx.send((s, peer)).await;
                        }
                        Ok(Err(e)) => tracing::debug!("a TLS handshake from {peer} failed: {e}"),
                        Err(_) => tracing::debug!("a TLS handshake from {peer} took too long"),
                    },
                    _ => {
                        let _ = plain_tx.send((tcp, peer)).await;
                    }
                }
            });
        }
    });
    Ok((Handed { rx: plain_rx, local }, Handed { rx: tls_rx, local }))
}

/// What the upload server works with.
#[derive(Clone)]
pub struct UploadState {
    pub live: SharedLive,
    pub engine: mpsc::Sender<Input>,
    pub dir: PathBuf,
}

/// The upload server: `POST /capture/{id}` with the capture's token as a bearer token and
/// its files as the multipart field `file` (as the firmware's curl sends them).
pub fn router(state: UploadState) -> Router {
    Router::new()
        .route(&format!("{}/{{id}}", packetcap::UPLOAD_PATH), axum::routing::post(upload))
        .layer(DefaultBodyLimit::max(UPLOAD_MAX))
        .with_state(state)
}

async fn upload(State(s): State<UploadState>, UrlPath(id): UrlPath<u64>, headers: HeaderMap, multipart: Multipart) -> (StatusCode, &'static str) {
    let token = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).unwrap_or("");
    let claimed = packetcap::claim(&mut s.live.write().unwrap().captures, id, token);
    let cap = match claimed {
        Ok(cap) => cap,
        Err(packetcap::Refused::Unknown) => {
            tracing::warn!("a capture upload for {id} was refused: no such capture under way, or another token");
            return (StatusCode::UNAUTHORIZED, "no such capture");
        }
        Err(packetcap::Refused::Busy) => return (StatusCode::CONFLICT, "an upload of it is under way"),
    };
    // However this ends (a request dropped with its connection too), one that did not come
    // whole leaves room for another, and no part of it on disk.
    let mut receiving = Receiving { live: s.live.clone(), id, dir: s.dir.clone(), whole: false };
    let result = tokio::time::timeout(UPLOAD_TIME, save(&s, id, cap, multipart)).await;
    receiving.whole = matches!(result, Ok(Ok(Some(_))));
    drop(receiving);
    match result {
        Ok(Ok(Some(ev))) => {
            let _ = s.engine.send(Input::Note(ev)).await;
            (StatusCode::OK, "ok")
        }
        Ok(Ok(None)) => (StatusCode::CONFLICT, "the capture is over"),
        Ok(Err(e)) => {
            tracing::warn!("capture {id}: its upload failed: {e:#}");
            (StatusCode::BAD_REQUEST, "upload failed")
        }
        Err(_) => {
            tracing::warn!("capture {id}: its upload took too long");
            (StatusCode::REQUEST_TIMEOUT, "too slow")
        }
    }
}

/// An upload [`packetcap::claim`]ed: unless it came whole (its capture marked done, the last
/// step), dropping it releases the claim and deletes what was written of it in `dir`.
struct Receiving {
    live: SharedLive,
    id: u64,
    dir: PathBuf,
    whole: bool,
}

impl Drop for Receiving {
    fn drop(&mut self) {
        if !self.whole {
            packetcap::release(&mut self.live.write().unwrap().captures, self.id);
            packetcap::remove_files(&self.dir, self.id);
        }
    }
}

/// A new file only apctl's user may read (the captures hold clients' traffic).
async fn create_private(path: &Path) -> std::io::Result<tokio::fs::File> {
    tokio::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path).await
}

/// Writes the upload's `file` field to disk (up to `cap` bytes), and what the capture is beside
/// it, then marks the capture done, the last step (what was written of one that fails on the
/// way is deleted with its claim, see [`Receiving`]): its event, or none if the capture ended
/// meanwhile.
async fn save(s: &UploadState, id: u64, cap: u64, mut multipart: Multipart) -> Result<Option<crate::engine::Event>> {
    tokio::fs::DirBuilder::new().recursive(true).mode(0o700).create(&s.dir).await?;
    let part = packetcap::partial(&s.dir, id);
    let result = async {
        let mut f = create_private(&part).await?;
        let (mut bytes, mut head) = (0u64, Vec::<u8>::new());
        while let Some(mut field) = multipart.next_field().await? {
            if field.name() != Some("file") {
                continue;
            }
            while let Some(chunk) = field.chunk().await? {
                if head.len() < 2 {
                    head.extend(chunk.iter().take(2 - head.len()));
                }
                bytes += chunk.len() as u64;
                anyhow::ensure!(bytes <= cap, "larger than its capture's size cap allows ({cap} bytes)");
                f.write_all(&chunk).await?;
            }
            f.sync_all().await?;
            return anyhow::Ok(Some((bytes, head == [0x1f, 0x8b])));
        }
        Ok(None)
    }
    .await;
    let Some((bytes, gzip)) = result? else { anyhow::bail!("no file field") };
    tokio::fs::rename(&part, packetcap::file(&s.dir, id)).await?;
    // What it is, for the next start (the list is in memory): written whole, then put in place.
    let ts = crate::clock::now_ts();
    let Some(done) = packetcap::finished(&s.live.read().unwrap().captures, id, ts, bytes, gzip) else { return Ok(None) };
    let temp = packetcap::sidecar_temp(&s.dir, id);
    let mut f = create_private(&temp).await?;
    f.write_all(&serde_json::to_vec(&done)?).await?;
    f.sync_all().await?;
    tokio::fs::rename(&temp, packetcap::sidecar(&s.dir, id)).await?;
    let Some((ev, c)) = packetcap::uploaded(&mut s.live.write().unwrap().captures, id, ts, bytes, gzip) else { return Ok(None) };
    tracing::info!("capture {id} from {}: {bytes} bytes", c.mac);
    Ok(Some(ev))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::tests::TestDir;
    use tokio::io::AsyncReadExt as _;

    /// As curl `--insecure`: any certificate.
    #[derive(Debug)]
    struct Insecure;

    impl rustls::client::danger::ServerCertVerifier for Insecure {
        fn verify_server_cert(
            &self, _: &rustls::pki_types::CertificateDer<'_>, _: &[rustls::pki_types::CertificateDer<'_>], _: &rustls::pki_types::ServerName<'_>, _: &[u8],
            _: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self, _: &[u8], _: &rustls::pki_types::CertificateDer<'_>, _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self, _: &[u8], _: &rustls::pki_types::CertificateDer<'_>, _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms.supported_schemes()
        }
    }

    /// Sends `request` and reads the whole answer.
    async fn exchange(mut s: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin, request: &[u8]) -> String {
        s.write_all(request).await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        String::from_utf8_lossy(&out).into_owned()
    }

    /// An upload as the firmware's curl sends it.
    fn upload(id: u64, token: &str, body: &[u8]) -> Vec<u8> {
        let mut form = b"--XyZ\r\nContent-Disposition: form-data; name=\"file\"; filename=\"pcap.tar.gz\"\r\nContent-Type: application/octet-stream\r\n\r\n".to_vec();
        form.extend_from_slice(body);
        form.extend_from_slice(b"\r\n--XyZ--\r\n");
        let mut req = format!(
            "POST /capture/{id} HTTP/1.1\r\nHost: unifi:8080\r\nAuthorization: Bearer {token}\r\nContent-Type: multipart/form-data; boundary=XyZ\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            form.len()
        )
        .into_bytes();
        req.extend(form);
        req
    }

    #[test]
    fn an_upload_dropped_halfway_frees_its_capture_for_another_and_leaves_nothing() {
        let dir = TestDir::new("capture-drop");
        let mac: inform::Mac = "02:00:00:00:00:01".parse().unwrap();
        let live: SharedLive = Default::default();
        let (id, token) = {
            let mut l = live.write().unwrap();
            packetcap::tests::heard(&mut l, mac, packetcap::tests::inform());
            let req = packetcap::Request { target: packetcap::Target::Uplink, duration: 10, max_kb: 1024 };
            let c = packetcap::start(&mut l, mac, 1000, &req, "https://unifi:8080", "pin").unwrap();
            (c.id, c.token)
        };
        let claim = || packetcap::claim(&mut live.write().unwrap().captures, id, &token);
        assert!(claim().is_ok());
        let written = [packetcap::partial(&dir, id), packetcap::file(&dir, id), packetcap::sidecar_temp(&dir, id), packetcap::sidecar(&dir, id)];
        for p in &written {
            std::fs::write(p, b"half").unwrap();
        }
        // As a request dropped with its connection, at any step.
        drop(Receiving { live: live.clone(), id, dir: dir.to_path_buf(), whole: false });
        assert!(written.iter().all(|p| !p.exists()), "nothing left");
        assert!(claim().is_ok(), "another may come");
        drop(Receiving { live: live.clone(), id, dir: dir.to_path_buf(), whole: true });
        assert_eq!(claim(), Err(packetcap::Refused::Busy), "a whole one keeps it (until marked done)");
    }

    #[tokio::test]
    async fn an_ap_uploads_its_capture_over_tls_on_the_inform_port_beside_plain_informs() {
        let dir = TestDir::new("capture-tls");
        let (acceptor, pin) = tls(&dir).unwrap();
        assert!(pin.starts_with("sha256//") && pin.len() == 8 + 44, "{pin}");
        assert_eq!(tls(&dir).unwrap().1, pin, "the key is kept");
        let mode = std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(dir.join(KEY_FILE)).unwrap().permissions());
        assert_eq!(mode & 0o777, 0o600);
        assert!(!dir.join(format!("{KEY_FILE}.new")).exists(), "written whole, then renamed");
        // One others may read is made apctl's only again.
        std::fs::set_permissions(dir.join(KEY_FILE), std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
        assert_eq!(tls(&dir).unwrap().1, pin);
        let mode = std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(dir.join(KEY_FILE)).unwrap().permissions());
        assert_eq!(mode & 0o777, 0o600);

        // An AP capturing.
        let mac: inform::Mac = "02:00:00:00:00:01".parse().unwrap();
        let live: SharedLive = Default::default();
        let token = {
            let mut l = live.write().unwrap();
            packetcap::tests::heard(&mut l, mac, packetcap::tests::inform());
            let req = packetcap::Request { target: packetcap::Target::Uplink, duration: 10, max_kb: 1024 };
            packetcap::start(&mut l, mac, 1000, &req, "https://unifi:8080", &pin).unwrap().token
        };
        let id = live.read().unwrap().captures.list[0].id;

        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let (plain, secure) = split(socket, acceptor, |_| {}).unwrap();
        let informs = Router::new().route("/inform", axum::routing::post(|axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<SocketAddr>| async move { format!("inform from {}", peer.ip()) }));
        tokio::spawn(crate::serving::serve(plain, informs, crate::serving::AP_HEADERS, std::future::pending()));
        let (engine, mut notes) = mpsc::channel(8);
        let captures = dir.join("captures");
        let app = router(UploadState { live: live.clone(), engine, dir: captures.clone() });
        tokio::spawn(crate::serving::serve(secure, app, crate::serving::AP_HEADERS, std::future::pending()));

        // Plain HTTP goes to the informs, as before.
        let answer = exchange(TcpStream::connect(addr).await.unwrap(), b"POST /inform HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
        assert!(answer.starts_with("HTTP/1.1 200") && answer.ends_with("inform from 127.0.0.1"), "{answer}");

        let connect = || async {
            let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(Insecure))
                .with_no_client_auth();
            let name = rustls::pki_types::ServerName::try_from("unifi").unwrap();
            tokio_rustls::TlsConnector::from(Arc::new(config)).connect(name, TcpStream::connect(addr).await.unwrap()).await.unwrap()
        };
        let gz = [0x1f, 0x8b, 8, 0, 1, 2, 3, 4];
        // Larger than its size cap allows: refused, and nothing kept.
        let big = vec![0u8; packetcap::upload_cap(1024) as usize + 1];
        let answer = exchange(connect().await, &upload(id, &token, &big)).await;
        assert!(answer.starts_with("HTTP/1.1 400"), "{answer}");
        assert!(std::fs::read_dir(&captures).unwrap().next().is_none(), "nothing kept");
        // Its description cannot be written (a folder in its way): refused, nothing kept, and
        // the capture not done.
        std::fs::create_dir(packetcap::sidecar_temp(&captures, id)).unwrap();
        let answer = exchange(connect().await, &upload(id, &token, &gz)).await;
        assert!(answer.starts_with("HTTP/1.1 400"), "{answer}");
        assert!(!packetcap::file(&captures, id).exists() && !packetcap::sidecar(&captures, id).exists());
        assert_ne!(live.read().unwrap().captures.list[0].state, packetcap::State::Done);
        std::fs::remove_dir(packetcap::sidecar_temp(&captures, id)).unwrap();
        // Another token: refused, and nothing kept.
        let answer = exchange(connect().await, &upload(id, &"0".repeat(32), &gz)).await;
        assert!(answer.starts_with("HTTP/1.1 401"), "{answer}");
        assert!(!packetcap::file(&captures, id).exists());
        // Its own: kept, and the capture done.
        let answer = exchange(connect().await, &upload(id, &token, &gz)).await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert_eq!(std::fs::read(packetcap::file(&captures, id)).unwrap(), gz);
        // Readable by apctl's user only: they hold clients' traffic.
        let mode = |p: &Path| std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(p).unwrap().permissions()) & 0o777;
        assert_eq!((mode(&captures), mode(&packetcap::file(&captures, id)), mode(&packetcap::sidecar(&captures, id))), (0o700, 0o600, 0o600));
        let c = live.read().unwrap().captures.list[0].clone();
        assert_eq!((c.state, c.bytes, c.gzip), (packetcap::State::Done, Some(gz.len() as u64), true));
        match notes.recv().await {
            Some(Input::Note(ev)) => assert_eq!(ev.kind, crate::engine::EventKind::ApCaptureDone),
            _ => panic!("no event"),
        }
        // Once: a second upload is refused.
        let answer = exchange(connect().await, &upload(id, &token, &gz)).await;
        assert!(answer.starts_with("HTTP/1.1 401"), "{answer}");
        // Kept across a restart.
        let kept = packetcap::load(&captures);
        assert_eq!((kept.list.len(), kept.list[0].state, kept.list[0].token.as_str()), (1, packetcap::State::Done, ""));
    }
}
