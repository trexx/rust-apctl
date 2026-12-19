//! Serving HTTP/1.1 on apctl's listeners (the web UI, the informs, the captures' uploads), as
//! `axum::serve` does, with a deadline for a request's headers.
//!
//! `axum::serve` gives hyper no timer, so a connection could wait forever for a request that
//! never comes, or comes a byte at a time, each holding a task and a socket. hyper's header
//! timeout runs from when a connection waits for a request, so it also closes one left idle
//! between requests. A request whose headers are in is the handler's to bound (an inform's
//! body has `BODY_TIMEOUT`, an upload `UPLOAD_TIME`); a WebSocket, once upgraded, is no
//! longer hyper's (the live socket and the terminal ping their pages).

use std::convert::Infallible;
use std::net::SocketAddr;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use hyper::body::Incoming;
use hyper_util::rt::{TokioIo, TokioTimer};
use tower::ServiceExt as _;

/// How long a connection to the informs' port (informs, and the captures' uploads) may take
/// to send a request's headers, or wait idle for its next request. An AP sends its request
/// at once; one it keeps open between informs is closed, and opened again at the next.
pub const AP_HEADERS: Duration = Duration::from_secs(30);

/// The same for the web UI: longer than a reverse proxy keeps an idle connection to apctl
/// (Traefik 90 s, nginx 60 s), so that it never sends a request on one apctl is closing.
pub const WEB_HEADERS: Duration = Duration::from_secs(120);

/// Serves `app` on `listener` until `shutdown` resolves (each request carrying its peer's
/// `ConnectInfo<SocketAddr>`), then waits for the requests under way to end. A connection
/// upgraded to a WebSocket is not waited for.
pub async fn serve<L>(mut listener: L, app: Router, headers: Duration, shutdown: impl Future<Output = ()>)
where
    L: axum::serve::Listener<Addr = SocketAddr>,
{
    // Each connection holds `closed` and watches `signal`: dropping `signal` asks them to end
    // after the request under way, and `closed` says when they all have (as `axum::serve`).
    let (signal, signalled) = tokio::sync::watch::channel(());
    let (closing, closed) = tokio::sync::watch::channel(());
    let mut shutdown = std::pin::pin!(shutdown);
    loop {
        let (io, peer) = tokio::select! {
            accepted = listener.accept() => accepted,
            () = &mut shutdown => break,
        };
        let app = app.clone();
        let service = hyper::service::service_fn(move |mut req: hyper::Request<Incoming>| {
            req.extensions_mut().insert(ConnectInfo(peer));
            let app = app.clone();
            async move { Ok::<_, Infallible>(app.oneshot(req.map(Body::new)).await.unwrap_or_else(|e| match e {})) }
        });
        let (mut signalled, closed) = (signalled.clone(), closed.clone());
        tokio::spawn(async move {
            let conn = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(headers)
                .serve_connection(TokioIo::new(io), service)
                .with_upgrades();
            let mut conn = std::pin::pin!(conn);
            let mut asked = false;
            loop {
                tokio::select! {
                    ended = conn.as_mut() => {
                        if let Err(e) = ended {
                            tracing::trace!("a connection from {peer} ended: {e}");
                        }
                        break;
                    }
                    // (Once asked, only the connection is waited for.)
                    _ = signalled.changed(), if !asked => {
                        asked = true;
                        conn.as_mut().graceful_shutdown();
                    }
                }
            }
            drop(closed);
        });
    }
    drop(signal);
    drop(closed);
    closing.closed().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    #[tokio::test]
    async fn a_connection_that_sends_no_request_in_time_is_closed_and_one_that_does_is_answered() {
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let app = Router::new().route("/", axum::routing::get(|ConnectInfo(peer): ConnectInfo<SocketAddr>| async move { format!("hello {}", peer.ip()) }));
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(serve(socket, app, Duration::from_millis(300), async {
            let _ = stopped.await;
        }));
        let read_all = |mut s: tokio::net::TcpStream| async move {
            let mut out = Vec::new();
            let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await.expect("closed by the server");
            String::from_utf8_lossy(&out).into_owned()
        };
        // Nothing sent: closed.
        let idle = tokio::net::TcpStream::connect(addr).await.unwrap();
        let started = std::time::Instant::now();
        assert_eq!(read_all(idle).await, "");
        assert!(started.elapsed() >= Duration::from_millis(300));
        // Headers begun and never ended: closed (hyper answers 408).
        let mut slow = tokio::net::TcpStream::connect(addr).await.unwrap();
        slow.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n").await.unwrap();
        assert!(!read_all(slow).await.contains("hello"));
        // A request: answered, with its peer.
        let mut ok = tokio::net::TcpStream::connect(addr).await.unwrap();
        ok.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").await.unwrap();
        let answer = read_all(ok).await;
        assert!(answer.starts_with("HTTP/1.1 200") && answer.ends_with("hello 127.0.0.1"), "{answer}");
        // Kept open after it, idle: closed too.
        let mut kept = tokio::net::TcpStream::connect(addr).await.unwrap();
        kept.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await.unwrap();
        assert!(read_all(kept).await.contains("hello 127.0.0.1"));
        stop.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), server).await.expect("stops").unwrap();
    }

    #[tokio::test]
    async fn a_shutdown_lets_the_request_under_way_finish_then_stops() {
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let app = Router::new().route(
            "/",
            axum::routing::get(|| async {
                tokio::time::sleep(Duration::from_millis(300)).await;
                "late"
            }),
        );
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(serve(socket, app, Duration::from_secs(5), async {
            let _ = stopped.await;
        }));
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        stop.send(()).unwrap();
        let mut out = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await.unwrap().unwrap();
        assert!(String::from_utf8_lossy(&out).ends_with("late"), "answered, then closed");
        tokio::time::timeout(Duration::from_secs(5), server).await.expect("stops").unwrap();
        assert!(tokio::net::TcpStream::connect(addr).await.is_err(), "no longer listening");
    }
}
