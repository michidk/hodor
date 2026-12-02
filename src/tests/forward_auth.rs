use axum::body::Body;
use axum::http::header::{CACHE_CONTROL, COOKIE, LOCATION, SET_COOKIE};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::BodyExt;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use std::net::SocketAddr;
use tokio::task::JoinHandle;

use crate::auth::{RATE_LIMIT_ATTEMPTS, now_unix, sign_token};
use crate::config::load_config_with_env;
use crate::state::{AppState, build_app_state};

fn configuration() -> Vec<(&'static str, &'static str)> {
    vec![
        ("PASSWORD", "test-password"),
        ("SECRET", "test-signing-key"),
        ("FORWARD_AUTH_URL", "https://auth.example.com"),
        (
            "ALLOWED_REDIRECT_ORIGINS",
            "https://app.example.com,https://tools.example.com",
        ),
        ("COOKIE_DOMAIN", "example.com"),
        ("SECURE_COOKIE", "true"),
        ("TRUST_PROXY", "true"),
        ("TRUSTED_PROXY_CIDRS", "127.0.0.1/32"),
    ]
}

fn state() -> AppState {
    build_app_state(load_config_with_env(configuration()).unwrap())
}

struct Gate {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Gate {
    async fn start(state: AppState) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(
                listener,
                crate::app(state).into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        Self { addr, task }
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Reply {
        let mut builder = Request::builder()
            .method(method)
            .uri(format!("http://{}{path}", self.addr));
        for (key, value) in headers {
            builder = builder.header(*key, *value);
        }
        let request = builder.body(Body::from(body.to_string())).unwrap();
        let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
        let (parts, body) = client.request(request).await.unwrap().into_parts();
        Reply {
            status: parts.status,
            headers: parts.headers,
            body: String::from_utf8(body.collect().await.unwrap().to_bytes().to_vec()).unwrap(),
        }
    }

    async fn check(&self, path: &str, cookie: &str) -> Reply {
        self.request(
            Method::GET,
            path,
            &[
                ("x-forwarded-proto", "https"),
                ("x-forwarded-host", "app.example.com"),
                ("x-forwarded-uri", "/private?tab=1&next=%2F"),
                ("cookie", cookie),
                ("x-hodor-auth", "public"),
            ],
            "",
        )
        .await
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test]
async fn missing_session_has_ingress_specific_denial_and_encoded_return_url() {
    let gate = Gate::start(state()).await;
    for (path, status) in [
        ("/_gate/auth", StatusCode::UNAUTHORIZED),
        ("/_gate/forward-auth", StatusCode::FOUND),
    ] {
        let response = gate.check(path, "").await;
        assert_eq!(response.status, status);
        assert_eq!(
            response.headers[LOCATION],
            "https://auth.example.com/_gate/login?redirect=https%3A%2F%2Fapp.example.com%2Fprivate%3Ftab%3D1%26next%3D%252F"
        );
        assert_eq!(response.headers[CACHE_CONTROL], "no-store");
        assert!(!response.headers.contains_key("x-hodor-auth"));
        assert!(!response.headers.contains_key(SET_COOKIE));
    }
}

#[tokio::test]
async fn login_cookie_authenticates_multiple_applications_and_logout_clears_its_domain() {
    let gate = Gate::start(state()).await;
    let login = gate
        .request(
            Method::POST,
            "/_gate/login",
            &[],
            "password=test-password&redirect=https%3A%2F%2Fapp.example.com%2Fprivate%3Ftab%3D1",
        )
        .await;
    assert_eq!(login.status, StatusCode::SEE_OTHER);
    assert_eq!(login.headers[CACHE_CONTROL], "no-store");
    assert_eq!(
        login.headers[LOCATION],
        "https://app.example.com/private?tab=1"
    );
    let set_cookie = login.headers[SET_COOKIE].to_str().unwrap();
    for attribute in [
        "Secure",
        "HttpOnly",
        "SameSite=Lax",
        "Domain=example.com",
        "Path=/",
    ] {
        assert!(set_cookie.contains(attribute));
    }
    let cookie = set_cookie.split(';').next().unwrap();
    for host in ["app.example.com", "tools.example.com"] {
        let auth = gate
            .request(
                Method::GET,
                "/_gate/auth",
                &[
                    ("x-forwarded-proto", "https"),
                    ("x-forwarded-host", host),
                    ("x-forwarded-uri", "/"),
                    (COOKIE.as_str(), cookie),
                    ("x-hodor-auth", "bypass"),
                ],
                "",
            )
            .await;
        assert_eq!(auth.status, StatusCode::OK);
        assert_eq!(auth.headers["x-hodor-auth"], "password");
        assert_eq!(auth.headers[CACHE_CONTROL], "no-store");
        assert!(auth.body.is_empty());
    }
    let forward = gate.check("/_gate/forward-auth", cookie).await;
    assert_eq!(forward.status, StatusCode::OK);
    assert_eq!(forward.headers["x-hodor-auth"], "password");
    let logout = gate.request(Method::GET, "/_gate/logout", &[], "").await;
    let cleared = logout.headers[SET_COOKIE].to_str().unwrap();
    assert!(cleared.contains("Max-Age=0"));
    assert!(cleared.contains("Domain=example.com"));
    assert!(cleared.contains("Secure"));
    assert_eq!(
        gate.check("/_gate/auth", "hodor=").await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn forged_and_expired_sessions_are_denied() {
    let gate = Gate::start(state()).await;
    let expired = sign_token(b"test-signing-key", now_unix() - 10);
    let forged = sign_token(b"other-signing-key", now_unix() + 1000);
    for token in [expired, forged, "invalid".into()] {
        let response = gate.check("/_gate/auth", &format!("hodor={token}")).await;
        assert_eq!(response.status, StatusCode::UNAUTHORIZED);
        assert!(!response.headers.contains_key("x-hodor-auth"));
    }
}

#[tokio::test]
async fn untrusted_peers_cannot_authorize_even_with_valid_sessions() {
    let mut state = state();
    state.trusted_proxy_cidrs = vec!["192.0.2.0/24".parse().unwrap()];
    let cookie = format!("hodor={}", sign_token(&state.secret, now_unix() + 1000));
    let gate = Gate::start(state).await;
    let response = gate.check("/_gate/auth", &cookie).await;
    assert_eq!(response.status, StatusCode::FORBIDDEN);
    assert_eq!(response.headers[CACHE_CONTROL], "no-store");
    assert!(!response.headers.contains_key(LOCATION));
}

#[tokio::test]
async fn forwarded_metadata_must_be_unambiguous_and_allowlisted() {
    let gate = Gate::start(state()).await;
    let baseline = [
        ("x-forwarded-proto", "https"),
        ("x-forwarded-host", "app.example.com"),
        ("x-forwarded-uri", "/private"),
    ];
    for (name, value) in [
        ("x-forwarded-proto", "http"),
        ("x-forwarded-proto", "https,http"),
        ("x-forwarded-host", "evil.example.com"),
        ("x-forwarded-host", "app.example.com.evil.test"),
        ("x-forwarded-host", "app.example.com@evil.test"),
        ("x-forwarded-host", "app.example.com/evil"),
        ("x-forwarded-host", "app.example.com,evil.test"),
        ("x-forwarded-host", "app.example.com:444"),
        ("x-forwarded-uri", "//evil.test/path"),
        ("x-forwarded-uri", "https://evil.test"),
        ("x-forwarded-uri", "/\\evil.test"),
        ("x-forwarded-uri", "/a#fragment"),
    ] {
        let mut headers = baseline;
        for pair in &mut headers {
            if pair.0 == name {
                pair.1 = value;
            }
        }
        let response = gate.request(Method::GET, "/_gate/auth", &headers, "").await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST, "{name}: {value}");
        assert!(!response.headers.contains_key(LOCATION));
    }
    for index in 0..baseline.len() {
        let mut headers = baseline.to_vec();
        headers.remove(index);
        assert_eq!(
            gate.request(Method::GET, "/_gate/auth", &headers, "")
                .await
                .status,
            StatusCode::BAD_REQUEST
        );
        headers = baseline.to_vec();
        headers.push(baseline[index]);
        assert_eq!(
            gate.request(Method::GET, "/_gate/auth", &headers, "")
                .await
                .status,
            StatusCode::BAD_REQUEST
        );
    }
}

#[tokio::test]
async fn login_get_and_failed_post_preserve_the_validated_return_destination() {
    let gate = Gate::start(state()).await;
    let query = "redirect=https%3A%2F%2Fapp.example.com%2Fprivate%3Fa%3D1%26b%3D2";
    let page = gate
        .request(Method::GET, &format!("/_gate/login?{query}"), &[], "")
        .await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(
        page.body
            .contains("value=\"https:&#x2f;&#x2f;app.example.com&#x2f;private?a=1&amp;b=2\"")
    );
    assert!(!page.body.contains("redirect.value ="));
    let failed = gate
        .request(
            Method::POST,
            "/_gate/login",
            &[],
            &format!("password=wrong&{query}"),
        )
        .await;
    assert_eq!(failed.status, StatusCode::UNAUTHORIZED);
    assert!(failed.body.contains("Wrong password."));
    assert_eq!(failed.headers[CACHE_CONTROL], "no-store");
    assert!(
        failed
            .body
            .contains("value=\"https:&#x2f;&#x2f;app.example.com&#x2f;private?a=1&amp;b=2\"")
    );
    assert!(!failed.headers.contains_key(SET_COOKIE));
}

#[tokio::test]
async fn login_rejects_hostile_return_destinations_on_get_and_post() {
    for destination in [
        "https://evil.test/",
        "https://app.example.com.evil.test/",
        "//evil.test/",
        "https://app.example.com@evil.test/",
        "https://app.example.com\\@evil.test/",
        "/\\evil.test/",
        "/\r\nLocation: https://evil.test",
        "javascript:alert(1)",
        "https://app.example.com:444/",
        "https://@app.example.com/",
        "https://%61pp.example.com/",
        "https:///app.example.com/",
        "https://app.example.com:/",
        "http://app.example.com/",
    ] {
        let gate = Gate::start(state()).await;
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("redirect", destination)
            .finish();
        let page = gate
            .request(Method::GET, &format!("/_gate/login?{query}"), &[], "")
            .await;
        assert!(
            page.body.contains("name=\"redirect\" value=\"&#x2f;\""),
            "{destination}"
        );
        let response = gate
            .request(
                Method::POST,
                "/_gate/login",
                &[],
                &format!("password=test-password&{query}"),
            )
            .await;
        assert_eq!(response.status, StatusCode::SEE_OTHER);
        assert_eq!(response.headers[LOCATION], "/", "{destination}");
    }
}

#[tokio::test]
async fn auth_mode_fallback_never_proxies_and_login_retains_rate_limiting() {
    let state = state();
    for _ in 0..RATE_LIMIT_ATTEMPTS {
        crate::auth::check_login_attempt(&state, "127.0.0.1".parse().unwrap());
    }
    let gate = Gate::start(state).await;
    let root = gate.request(Method::GET, "/", &[], "").await;
    assert_eq!(root.status, StatusCode::OK);
    assert!(root.body.contains("action=\"/_gate/login\""));
    let limited = gate
        .request(Method::POST, "/_gate/login", &[], "password=test-password")
        .await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(limited.headers.contains_key("retry-after"));
    let health = gate.request(Method::GET, "/_gate/health", &[], "").await;
    assert_eq!(health.status, StatusCode::OK);
}

#[test]
fn invalid_forward_auth_configuration_fails_closed() {
    for (key, value) in [
        ("FORWARD_AUTH_URL", "http://auth.example.com"),
        ("FORWARD_AUTH_URL", "https://auth.example.com/login"),
        ("FORWARD_AUTH_URL", "https://auth.example.com/a/.."),
        ("FORWARD_AUTH_URL", "https://auth.example.com/%2e/"),
        ("FORWARD_AUTH_URL", "https://user@auth.example.com"),
        ("FORWARD_AUTH_URL", "https://auth.example.com?x=1"),
        ("FORWARD_AUTH_URL", "https://auth.example.com#fragment"),
        ("FORWARD_AUTH_URL", "https://auth.example.com:bad"),
        ("TRUST_PROXY", "false"),
        ("TRUSTED_PROXY_CIDRS", ""),
        ("SECURE_COOKIE", "false"),
        ("COOKIE_DOMAIN", "other.example.com"),
        ("COOKIE_DOMAIN", ""),
        ("SECRET", ""),
        ("ALLOWED_REDIRECT_ORIGINS", ""),
        ("ALLOWED_REDIRECT_ORIGINS", "https://app.example.com/path"),
        ("ALLOWED_REDIRECT_ORIGINS", "https://evil.test"),
        ("BYPASS_PATHS", "/public/*"),
        ("BYPASS_CIDRS", "127.0.0.0/8"),
    ] {
        let mut pairs = configuration();
        pairs.push((key, value));
        assert!(load_config_with_env(pairs).is_err(), "{key}={value}");
    }
    for key in [
        "SECRET",
        "COOKIE_DOMAIN",
        "TRUSTED_PROXY_CIDRS",
        "ALLOWED_REDIRECT_ORIGINS",
    ] {
        let pairs = configuration().into_iter().filter(|(name, _)| *name != key);
        assert!(load_config_with_env(pairs).is_err(), "missing {key}");
    }
}

#[tokio::test]
async fn original_uri_may_contain_commas() {
    let state = state();
    let cookie = format!("hodor={}", sign_token(&state.secret, now_unix() + 1000));
    let gate = Gate::start(state).await;
    for path in ["/items/a,b", "/search?q=a,b"] {
        let mut headers = vec![
            ("x-forwarded-proto", "https"),
            ("x-forwarded-host", "app.example.com"),
            ("x-forwarded-uri", path),
        ];
        let anonymous = gate
            .request(Method::GET, "/_gate/forward-auth", &headers, "")
            .await;
        assert_eq!(anonymous.status, StatusCode::FOUND);
        assert!(
            anonymous.headers[LOCATION]
                .to_str()
                .unwrap()
                .contains("a%2Cb")
        );
        headers.push(("cookie", &cookie));
        assert_eq!(
            gate.request(Method::GET, "/_gate/auth", &headers, "")
                .await
                .status,
            StatusCode::OK
        );
    }
}

#[tokio::test]
async fn https_default_port_has_the_same_origin() {
    let mut pairs = configuration();
    pairs.push(("FORWARD_AUTH_URL", "https://auth.example.com:443/"));
    let state = build_app_state(load_config_with_env(pairs).unwrap());
    let cookie = format!("hodor={}", sign_token(&state.secret, now_unix() + 1000));
    let gate = Gate::start(state).await;
    let headers = [
        ("x-forwarded-proto", "https"),
        ("x-forwarded-host", "APP.example.com:443"),
        ("x-forwarded-uri", "/private"),
        ("cookie", cookie.as_str()),
    ];
    assert_eq!(
        gate.request(Method::GET, "/_gate/auth", &headers, "")
            .await
            .status,
        StatusCode::OK
    );
    let login = gate
        .request(
            Method::POST,
            "/_gate/login",
            &[],
            "password=test-password&redirect=https%3A%2F%2Fapp.example.com%3A443%2Fprivate",
        )
        .await;
    assert_eq!(
        login.headers[LOCATION],
        "https://app.example.com:443/private"
    );
}

#[tokio::test]
async fn encoded_unicode_and_reserved_password_characters_log_in() {
    let mut state = state();
    state.password = "s+é&=%".as_bytes().to_vec();
    let gate = Gate::start(state).await;
    let response = gate.request(
        Method::POST,
        "/_gate/login",
        &[],
        "password=s%2B%C3%A9%26%3D%25&redirect=https%3A%2F%2Fapp.example.com%2Fsearch%3Fq%3Da%2Bb%26next%3D%252F",
    ).await;
    assert_eq!(response.status, StatusCode::SEE_OTHER);
    assert_eq!(
        response.headers[LOCATION],
        "https://app.example.com/search?q=a+b&next=%2F"
    );
    let cookie = response.headers[SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    assert_eq!(
        gate.check("/_gate/auth", cookie).await.status,
        StatusCode::OK
    );
}
