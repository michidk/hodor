use axum::body::Body;
use axum::http::Uri;
use axum::http::header::{HeaderName, HeaderValue};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use ipnet::IpNet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::auth::{BypassPath, LoginGuard, load_secret};
use crate::config::{Config, parse_upstream_header};
use crate::templates::{
    load_error_template, load_template, validate_error_template, validate_template,
};

#[derive(Clone)]
pub(crate) struct AppState {
    pub(crate) password: Vec<u8>,
    pub(crate) forward_auth: Option<crate::forward_auth::ForwardAuth>,
    pub(crate) title: String,
    pub(crate) custom_css: String,
    pub(crate) disable_default_css: bool,
    pub(crate) template_source: String,
    pub(crate) error_template_source: String,
    pub(crate) secret: Vec<u8>,
    pub(crate) upstream: Uri,
    pub(crate) upstream_header: Option<(HeaderName, HeaderValue)>,
    pub(crate) upstream_scheme: String,
    pub(crate) upstream_authority: String,
    pub(crate) upstream_base_path: String,
    pub(crate) session_ttl: Duration,
    pub(crate) upstream_header_timeout: Duration,
    pub(crate) secure_cookie: bool,
    pub(crate) trust_proxy: bool,
    pub(crate) trusted_proxy_cidrs: Vec<IpNet>,
    pub(crate) bypass_cidrs: Vec<IpNet>,
    pub(crate) bypass_paths: Vec<BypassPath>,
    pub(crate) preserve_host: bool,
    pub(crate) cookie_domain: Option<String>,
    pub(crate) login_guard: Arc<Mutex<LoginGuard>>,
    pub(crate) client: Client<HttpConnector, Body>,
}

pub(crate) fn build_app_state(config: Config) -> AppState {
    let forward_auth = crate::forward_auth::ForwardAuth::from_config(&config)
        .expect("forward auth configuration must be valid");
    let upstream_url = if forward_auth.is_some() {
        "/"
    } else {
        &config.upstream
    };
    let upstream: Uri = upstream_url.parse().expect("UPSTREAM must be a valid URI");
    let upstream_scheme = upstream.scheme_str().unwrap_or_default().to_string();
    let upstream_authority = upstream
        .authority()
        .map(|authority| authority.to_string())
        .unwrap_or_default();
    assert!(
        forward_auth.is_some() || (!upstream_scheme.is_empty() && !upstream_authority.is_empty()),
        "UPSTREAM must include a scheme and authority"
    );
    let upstream_base_path = upstream.path().trim_end_matches('/').to_string();
    let custom_css = config.custom_css.unwrap_or_default();
    let template_source = load_template(config.template.as_deref());
    validate_template(
        &template_source,
        &config.title,
        &custom_css,
        config.disable_default_css,
    )
    .expect("template must parse and render");
    let error_template_source = load_error_template(config.error_template.as_deref());
    validate_error_template(
        &error_template_source,
        &config.title,
        &custom_css,
        config.disable_default_css,
    )
    .expect("error template must parse and render");
    let secret = load_secret(config.secret.as_deref());

    let mut connector = HttpConnector::new();
    connector.set_connect_timeout(Some(Duration::from_secs(config.upstream_connect_timeout)));
    let client = Client::builder(TokioExecutor::new()).build(connector);
    AppState {
        forward_auth,
        password: config.password.into_bytes(),
        title: config.title,
        custom_css,
        disable_default_css: config.disable_default_css,
        template_source,
        error_template_source,
        secret,
        upstream,
        upstream_header: config.upstream_header.as_deref().map(|header| {
            parse_upstream_header(header)
                .expect("upstream header must be validated during config loading")
        }),
        upstream_scheme,
        upstream_authority,
        upstream_base_path,
        session_ttl: Duration::from_secs(config.session_ttl),
        upstream_header_timeout: Duration::from_secs(config.upstream_header_timeout),
        secure_cookie: config.secure_cookie,
        trust_proxy: config.trust_proxy,
        trusted_proxy_cidrs: parse_cidrs(config.trusted_proxy_cidrs),
        bypass_cidrs: parse_cidrs(config.bypass_cidrs),
        bypass_paths: parse_bypass_paths(config.bypass_paths),
        preserve_host: config.preserve_host,
        cookie_domain: config.cookie_domain,
        login_guard: Arc::new(Mutex::new(LoginGuard::new(Instant::now()))),
        client,
    }
}

fn parse_bypass_paths(paths: Vec<String>) -> Vec<BypassPath> {
    paths
        .into_iter()
        .map(|path| {
            BypassPath::parse(&path).expect("bypass paths must be validated during config loading")
        })
        .collect()
}

fn parse_cidrs(cidrs: Vec<String>) -> Vec<IpNet> {
    cidrs
        .into_iter()
        .map(|cidr| {
            cidr.parse()
                .expect("CIDRs must be validated during config loading")
        })
        .collect()
}
