use axum::Router;
use axum::http::HeaderMap;
use axum::http::header::{CONNECTION, HeaderName, HeaderValue, UPGRADE};
use axum::routing::get;
use std::net::{IpAddr, SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::test_state;
use crate::auth::X_FORWARDED_FOR_HEADER;
use crate::auth::{BypassPath, sign_token};
use crate::proxy::{
    ForwardedProto, X_FORWARDED_PROTO_HEADER, append_forwarded_headers, build_upstream_uri,
    is_hop_by_hop_header, is_websocket_upgrade, join_paths, proxy_or_login,
    resolve_forwarded_proto,
};

#[test]
fn join_paths_empty_base() {
    assert_eq!(join_paths("", "/foo"), "/foo");
}

#[test]
fn join_paths_root_base() {
    assert_eq!(join_paths("/", "/foo"), "/foo");
}

#[test]
fn join_paths_base_with_root_path() {
    assert_eq!(join_paths("/api", "/"), "/api");
}

#[test]
fn join_paths_base_with_subpath() {
    assert_eq!(join_paths("/api", "/users"), "/api/users");
    assert_eq!(join_paths("/api/", "/users"), "/api/users");
    assert_eq!(join_paths("/api", "users"), "/api/users");
}

#[test]
fn is_hop_by_hop_header_detects_correctly() {
    let headers = HeaderMap::new();
    assert!(is_hop_by_hop_header(
        &headers,
        &HeaderName::from_static("connection")
    ));
    assert!(is_hop_by_hop_header(
        &headers,
        &HeaderName::from_static("transfer-encoding")
    ));
    assert!(is_hop_by_hop_header(
        &headers,
        &HeaderName::from_static("upgrade")
    ));
    assert!(!is_hop_by_hop_header(
        &headers,
        &HeaderName::from_static("content-type")
    ));
    assert!(!is_hop_by_hop_header(
        &headers,
        &HeaderName::from_static("authorization")
    ));
}

#[test]
fn is_hop_by_hop_header_detects_connection_nominated_headers() {
    let mut headers = HeaderMap::new();
    headers.append(
        CONNECTION,
        HeaderValue::from_static("keep-alive, X-Custom-Hop"),
    );
    headers.append(CONNECTION, HeaderValue::from_static("X-Second-Hop"));

    assert!(is_hop_by_hop_header(
        &headers,
        &HeaderName::from_static("x-custom-hop")
    ));
    assert!(is_hop_by_hop_header(
        &headers,
        &HeaderName::from_static("x-second-hop")
    ));
    assert!(!is_hop_by_hop_header(
        &headers,
        &HeaderName::from_static("content-type")
    ));
}

#[test]
fn is_websocket_upgrade_detects_correctly() {
    let mut headers = HeaderMap::new();
    headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
    headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
    assert!(is_websocket_upgrade(&headers));
}

#[test]
fn is_websocket_upgrade_rejects_missing_upgrade_header() {
    let mut headers = HeaderMap::new();
    headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
    assert!(!is_websocket_upgrade(&headers));
}

#[test]
fn is_websocket_upgrade_rejects_missing_connection_header() {
    let mut headers = HeaderMap::new();
    headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
    assert!(!is_websocket_upgrade(&headers));
}

#[test]
fn is_websocket_upgrade_rejects_non_websocket() {
    let mut headers = HeaderMap::new();
    headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
    headers.insert(UPGRADE, HeaderValue::from_static("h2c"));
    assert!(!is_websocket_upgrade(&headers));
}

#[test]
fn build_upstream_uri_basic() {
    let state = test_state(false);
    let uri = build_upstream_uri(&state, "/foo", None);
    assert_eq!(uri.to_string(), "http://localhost:3000/foo");
}

#[test]
fn build_upstream_uri_with_query() {
    let state = test_state(false);
    let uri = build_upstream_uri(&state, "/foo", Some("bar=1"));
    assert_eq!(uri.to_string(), "http://localhost:3000/foo?bar=1");
}

#[test]
fn append_forwarded_headers_sets_headers() {
    let mut headers = HeaderMap::new();
    let ip: IpAddr = "192.168.1.1".parse().unwrap();
    append_forwarded_headers(&mut headers, ip, ForwardedProto::Http);
    assert_eq!(
        headers
            .get(X_FORWARDED_FOR_HEADER)
            .unwrap()
            .to_str()
            .unwrap(),
        "192.168.1.1"
    );
    assert_eq!(
        headers
            .get(X_FORWARDED_PROTO_HEADER)
            .unwrap()
            .to_str()
            .unwrap(),
        "http"
    );
}

#[test]
fn append_forwarded_headers_appends_to_existing() {
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static(X_FORWARDED_FOR_HEADER),
        HeaderValue::from_static("10.0.0.1"),
    );
    let ip: IpAddr = "192.168.1.1".parse().unwrap();
    append_forwarded_headers(&mut headers, ip, ForwardedProto::Http);
    assert_eq!(
        headers
            .get(X_FORWARDED_FOR_HEADER)
            .unwrap()
            .to_str()
            .unwrap(),
        "10.0.0.1, 192.168.1.1"
    );
}

#[test]
fn append_forwarded_headers_preserves_proto_from_trusted_proxy() {
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static(X_FORWARDED_PROTO_HEADER),
        HeaderValue::from_static("https"),
    );
    let ip: IpAddr = "192.168.1.1".parse().unwrap();

    append_forwarded_headers(&mut headers, ip, ForwardedProto::Https);

    assert_eq!(headers.get(X_FORWARDED_PROTO_HEADER).unwrap(), "https");
}

#[test]
fn append_forwarded_headers_rejects_proto_from_untrusted_client() {
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static(X_FORWARDED_PROTO_HEADER),
        HeaderValue::from_static("https"),
    );
    let ip: IpAddr = "192.168.1.1".parse().unwrap();

    append_forwarded_headers(&mut headers, ip, ForwardedProto::Http);

    assert_eq!(headers.get(X_FORWARDED_PROTO_HEADER).unwrap(), "http");
}

#[test]
fn resolve_forwarded_proto_normalizes_trusted_websocket_schemes() {
    for (value, expected) in [
        ("wss", ForwardedProto::Https),
        ("WSS", ForwardedProto::Https),
        ("http, wss", ForwardedProto::Https),
        ("ws", ForwardedProto::Http),
        ("https, ws", ForwardedProto::Http),
    ] {
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static(X_FORWARDED_PROTO_HEADER),
            HeaderValue::from_static(value),
        );
        assert_eq!(resolve_forwarded_proto(&headers, true), expected);
        assert_eq!(
            resolve_forwarded_proto(&headers, false),
            ForwardedProto::Http
        );
    }
}

#[test]
fn resolve_forwarded_proto_reads_connection_nominated_source_header() {
    let mut headers = HeaderMap::new();
    headers.insert(
        CONNECTION,
        HeaderValue::from_static(X_FORWARDED_PROTO_HEADER),
    );
    headers.insert(
        HeaderName::from_static(X_FORWARDED_PROTO_HEADER),
        HeaderValue::from_static("https"),
    );

    assert_eq!(
        resolve_forwarded_proto(&headers, true),
        ForwardedProto::Https
    );
}

#[test]
fn resolve_forwarded_proto_uses_rightmost_trusted_value() {
    let mut headers = HeaderMap::new();
    headers.append(
        HeaderName::from_static(X_FORWARDED_PROTO_HEADER),
        HeaderValue::from_static("http, https"),
    );

    assert_eq!(
        resolve_forwarded_proto(&headers, true),
        ForwardedProto::Https
    );
}

#[test]
fn resolve_forwarded_proto_uses_rightmost_header_instance() {
    let mut headers = HeaderMap::new();
    headers.append(
        HeaderName::from_static(X_FORWARDED_PROTO_HEADER),
        HeaderValue::from_static("http"),
    );
    headers.append(
        HeaderName::from_static(X_FORWARDED_PROTO_HEADER),
        HeaderValue::from_static("https"),
    );

    assert_eq!(
        resolve_forwarded_proto(&headers, true),
        ForwardedProto::Https
    );
}

#[test]
fn resolve_forwarded_proto_rejects_unrecognized_rightmost_value() {
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static(X_FORWARDED_PROTO_HEADER),
        HeaderValue::from_static("https, ftp"),
    );

    assert_eq!(
        resolve_forwarded_proto(&headers, true),
        ForwardedProto::Http
    );
}

#[test]
fn resolve_forwarded_proto_ignores_untrusted_value() {
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static(X_FORWARDED_PROTO_HEADER),
        HeaderValue::from_static("https"),
    );

    assert_eq!(
        resolve_forwarded_proto(&headers, false),
        ForwardedProto::Http
    );
}

#[tokio::test]
async fn authenticated_websocket_relays_frames_and_close() {
    let (upstream_addr, upstream) = spawn_websocket_upstream().await;

    let mut state = test_state(false);
    state.upstream = format!("http://{upstream_addr}").parse().unwrap();
    state.upstream_authority = upstream_addr.to_string();
    state.preserve_host = true;
    let token = sign_token(&state.secret, crate::auth::now_unix() + 600);

    let app = Router::new()
        .route("/_gate/health", get(|| async { "ok" }))
        .fallback(proxy_or_login)
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let proxy = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    let exchange = websocket_client_exchange(proxy_addr, &token).await;

    proxy.abort();
    exchange.expect("WebSocket exchange should complete");
    upstream.await.unwrap();
}

async fn spawn_websocket_upstream() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let headers = read_http_headers(&mut stream).await;
        for expected in [
            "host: preview.example.com",
            "connection: upgrade",
            "upgrade: websocket",
            "x-hodor-auth: password",
            "x-forwarded-for: 127.0.0.1",
            "x-forwarded-proto: http",
            "sec-websocket-key: dghlihnhbxbszsbub25jzq==",
        ] {
            assert!(headers.contains(expected), "missing {expected}: {headers}");
        }
        stream.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n").await.unwrap();
        let mut frame = [0_u8; 8];
        stream.read_exact(&mut frame).await.unwrap();
        assert_eq!(frame, [0x81, 0x82, 1, 2, 3, 4, b'h' ^ 1, b'i' ^ 2]);
        stream.write_all(&[0x81, 2, b'h', b'i']).await.unwrap();
        stream.read_exact(&mut frame).await.unwrap();
        assert_eq!(frame, [0x88, 0x82, 1, 2, 3, 4, 0x03 ^ 1, 0xe8 ^ 2]);
        stream.write_all(&[0x88, 2, 0x03, 0xe8]).await.unwrap();
        stream.shutdown().await.unwrap();
    });
    (address, server)
}

async fn websocket_client_exchange(proxy_addr: SocketAddr, token: &str) -> Result<(), String> {
    let exchange = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut client = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        let request = format!("GET /socket HTTP/1.1\r\nHost: preview.example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nCookie: hodor={token}\r\n\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
        let response = read_http_headers(&mut client).await;
        assert!(response.starts_with("http/1.1 101 switching protocols"));
        assert!(response.contains("sec-websocket-accept: s3pplmbitxaq9kygzzhzrbk+xoo="));
        client.write_all(&[0x81, 0x82, 1, 2, 3, 4, b'h' ^ 1, b'i' ^ 2]).await.unwrap();
        let mut echoed = [0_u8; 4];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, [0x81, 2, b'h', b'i']);
        client.write_all(&[0x88, 0x82, 1, 2, 3, 4, 0x03 ^ 1, 0xe8 ^ 2]).await.unwrap();
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, [0x88, 2, 0x03, 0xe8]);
        assert_eq!(client.read(&mut echoed).await.unwrap(), 0);
    }).await;
    exchange.map_err(|_| "WebSocket exchange timed out".to_string())
}

#[tokio::test]
async fn proxy_times_out_waiting_for_upstream_response_headers() {
    let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream = tokio::spawn(async move {
        let (mut stream, _) = upstream_listener.accept().await.unwrap();
        let _headers = read_http_headers(&mut stream).await;
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    });

    let mut state = test_state(false);
    state.upstream = format!("http://{upstream_addr}").parse().unwrap();
    state.upstream_authority = upstream_addr.to_string();
    state.bypass_cidrs = vec!["127.0.0.0/8".parse().unwrap()];
    state.upstream_header_timeout = std::time::Duration::from_millis(50);

    let app = Router::new().fallback(proxy_or_login).with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let proxy = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    let mut client = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    client
        .write_all(b"GET /slow HTTP/1.1\r\nHost: gate.example.com\r\n\r\n")
        .await
        .unwrap();
    let response = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        read_http_headers(&mut client),
    )
    .await
    .expect("proxy should return before the stalled upstream responds");

    assert!(
        response.starts_with("http/1.1 502 bad gateway"),
        "{response}"
    );
    proxy.abort();
    upstream.abort();
}

async fn read_http_headers(stream: &mut tokio::net::TcpStream) -> String {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        let mut byte = [0_u8; 1];
        stream.read_exact(&mut byte).await.unwrap();
        bytes.push(byte[0]);
    }
    String::from_utf8(bytes).unwrap().to_ascii_lowercase()
}

// Serves one request and hands back the raw request headers the upstream saw.
async fn capture_upstream_headers(
    configure: impl FnOnce(&mut crate::state::AppState),
    request_line: &str,
) -> String {
    let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream = tokio::spawn(async move {
        let (mut stream, _) = upstream_listener.accept().await.unwrap();
        let headers = read_http_headers(&mut stream).await;
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        headers
    });

    let mut state = test_state(false);
    state.upstream = format!("http://{upstream_addr}").parse().unwrap();
    state.upstream_authority = upstream_addr.to_string();
    configure(&mut state);

    let app = Router::new().fallback(proxy_or_login).with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let proxy = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    let mut client = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    client.write_all(request_line.as_bytes()).await.unwrap();
    let observed = tokio::time::timeout(std::time::Duration::from_secs(5), upstream)
        .await
        .expect("upstream should be reached")
        .unwrap();
    proxy.abort();
    observed
}

#[tokio::test]
async fn public_path_reports_public_without_a_session() {
    let headers = capture_upstream_headers(
        |state| {
            state.bypass_paths = vec![BypassPath::parse("/oauth/token").unwrap()];
        },
        "GET /oauth/token HTTP/1.1\r\nHost: gate.example.com\r\n\r\n",
    )
    .await;

    assert!(headers.contains("x-hodor-auth: public"), "{headers}");
}

#[tokio::test]
async fn bypass_cidr_reports_bypass() {
    let headers = capture_upstream_headers(
        |state| {
            state.bypass_cidrs = vec!["127.0.0.0/8".parse().unwrap()];
        },
        "GET /dives HTTP/1.1\r\nHost: gate.example.com\r\n\r\n",
    )
    .await;

    assert!(headers.contains("x-hodor-auth: bypass"), "{headers}");
}

#[tokio::test]
async fn valid_session_reports_password_even_from_a_bypass_network() {
    let token = sign_token(&super::test_secret(), crate::auth::now_unix() + 600);
    let request =
        format!("GET /dives HTTP/1.1\r\nHost: gate.example.com\r\nCookie: hodor={token}\r\n\r\n");
    let headers = capture_upstream_headers(
        |state| {
            state.bypass_cidrs = vec!["127.0.0.0/8".parse().unwrap()];
        },
        &request,
    )
    .await;

    assert!(headers.contains("x-hodor-auth: password"), "{headers}");
}

#[tokio::test]
async fn client_supplied_auth_header_is_stripped_on_a_public_path() {
    let headers = capture_upstream_headers(
        |state| {
            state.bypass_paths = vec![BypassPath::parse("/oauth/token").unwrap()];
        },
        "GET /oauth/token HTTP/1.1\r\nHost: gate.example.com\r\nX-Hodor-Auth: password\r\nX-Hodor-User: root\r\n\r\n",
    )
    .await;

    assert!(headers.contains("x-hodor-auth: public"), "{headers}");
    assert!(!headers.contains("password"), "{headers}");
    assert!(!headers.contains("x-hodor-user"), "{headers}");
}

#[tokio::test]
async fn configured_header_replaces_all_client_values_for_each_auth_method() {
    let token = sign_token(&super::test_secret(), crate::auth::now_unix() + 600);
    for auth in ["password", "bypass", "public"] {
        let request = format!(
            "GET /api HTTP/1.1\r\nHost: gate.example.com\r\nAuthorization: client-one\r\nAuthorization: client-two\r\nConnection: Authorization\r\nX-Hodor-Auth: forged\r\nCookie: hodor={}\r\n\r\n",
            if auth == "password" { &token } else { "" }
        );
        let headers = capture_upstream_headers(
            |state| {
                state.upstream_header = Some(
                    crate::config::parse_upstream_header("Authorization: Bearer test:token")
                        .unwrap(),
                );
                if auth == "public" {
                    state.bypass_paths = vec![BypassPath::parse("/api").unwrap()];
                } else if auth == "bypass" {
                    state.bypass_cidrs = vec!["127.0.0.0/8".parse().unwrap()];
                }
            },
            &request,
        )
        .await;
        assert_eq!(headers.matches("authorization:").count(), 1);
        assert!(headers.contains("authorization: bearer test:token\r\n"));
        assert!(!headers.contains("client-one"));
        assert!(!headers.contains("client-two"));
        assert!(headers.contains(&format!("x-hodor-auth: {auth}\r\n")));
    }
}

#[tokio::test]
async fn unset_upstream_header_preserves_client_authorization() {
    let headers = capture_upstream_headers(
        |state| state.bypass_paths = vec![BypassPath::parse("/api").unwrap()],
        "GET /api HTTP/1.1\r\nHost: gate.example.com\r\nAuthorization: Bearer client-token\r\n\r\n",
    )
    .await;
    assert!(headers.contains("authorization: bearer client-token\r\n"));
}

#[tokio::test]
async fn unauthenticated_websocket_does_not_reach_upstream() {
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut state = test_state(false);
    state.upstream_authority = upstream.local_addr().unwrap().to_string();
    state.upstream = format!("http://{}", state.upstream_authority)
        .parse()
        .unwrap();
    let response = proxy_or_login(
        axum::extract::State(state),
        axum::extract::ConnectInfo("127.0.0.1:1234".parse().unwrap()),
        axum::http::Request::builder()
            .uri("/socket")
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "websocket")
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
    assert!(!response.headers().contains_key(UPGRADE));
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&body).contains("action=\"/_gate/login\""));
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(100), upstream.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn authenticated_websocket_upstream_failure_returns_bad_gateway() {
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut state = test_state(false);
    state.upstream_authority = upstream.local_addr().unwrap().to_string();
    state.upstream = format!("http://{}", state.upstream_authority)
        .parse()
        .unwrap();
    let token = sign_token(&state.secret, crate::auth::now_unix() + 600);
    let failure = tokio::spawn(async move {
        let (stream, _) = upstream.accept().await.unwrap();
        drop(stream);
    });
    let response = proxy_or_login(
        axum::extract::State(state),
        axum::extract::ConnectInfo("127.0.0.1:1234".parse().unwrap()),
        axum::http::Request::builder()
            .uri("/socket")
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "websocket")
            .header("cookie", format!("hodor={token}"))
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(response.status(), http::StatusCode::BAD_GATEWAY);
    assert!(!response.headers().contains_key(UPGRADE));
    failure.await.unwrap();
}
