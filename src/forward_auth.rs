mod redirect;

use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::header::{CACHE_CONTROL, HeaderValue, LOCATION};
use axum::http::{HeaderMap, Request, Response, StatusCode};
use axum::response::{IntoResponse, Redirect};
use std::net::SocketAddr;

use crate::auth::{is_authenticated, is_trusted_proxy};
use crate::config::Config;
use crate::state::AppState;

use redirect::parse_destination;
pub(crate) use redirect::sanitize_return;

#[derive(Clone)]
pub(crate) struct ForwardAuth {
    login_origin: String,
    allowed_origins: Vec<String>,
}

impl ForwardAuth {
    pub(crate) fn from_config(config: &Config) -> Result<Option<Self>, String> {
        let Some(url) = config.forward_auth_url.as_deref() else {
            if !config.allowed_redirect_origins.is_empty() {
                return Err("ALLOWED_REDIRECT_ORIGINS requires FORWARD_AUTH_URL".into());
            }
            return Ok(None);
        };
        validate_requirements(config)?;
        let domain = config.cookie_domain.as_deref().unwrap_or_default();
        let login_origin = configured_origin(url, domain)?;
        let allowed_origins = config
            .allowed_redirect_origins
            .iter()
            .map(|url| configured_origin(url, domain))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Some(Self {
            login_origin,
            allowed_origins,
        }))
    }

    fn allows(&self, destination: &str) -> bool {
        parse_destination(destination).is_some_and(|url| {
            self.allowed_origins
                .contains(&url.origin().ascii_serialization())
        })
    }
}

fn validate_requirements(config: &Config) -> Result<(), String> {
    if !config.trust_proxy || config.trusted_proxy_cidrs.is_empty() {
        return Err(
            "FORWARD_AUTH_URL requires TRUST_PROXY=true and explicit TRUSTED_PROXY_CIDRS".into(),
        );
    }
    if !config.secure_cookie || config.cookie_domain.is_none() || config.secret.is_none() {
        return Err(
            "FORWARD_AUTH_URL requires SECURE_COOKIE=true, COOKIE_DOMAIN and SECRET".into(),
        );
    }
    if config.allowed_redirect_origins.is_empty() {
        return Err("FORWARD_AUTH_URL requires ALLOWED_REDIRECT_ORIGINS".into());
    }
    if !config.bypass_cidrs.is_empty() || !config.bypass_paths.is_empty() {
        return Err("forward auth does not support BYPASS_CIDRS or BYPASS_PATHS; configure public routes at the ingress".into());
    }
    Ok(())
}

fn configured_origin(url: &str, domain: &str) -> Result<String, String> {
    let invalid = || {
        "forward-auth origins must be HTTPS origins within COOKIE_DOMAIN, without paths, queries, fragments or credentials".to_string()
    };
    let parsed = parse_destination(url).ok_or_else(invalid)?;
    let uri: http::Uri = url.parse().map_err(|_| invalid())?;
    if uri.path() != "/" || uri.query().is_some() {
        return Err(invalid());
    }
    let host = parsed.domain().ok_or_else(invalid)?;
    let domain = domain
        .strip_prefix('.')
        .unwrap_or(domain)
        .to_ascii_lowercase();
    if parsed.scheme() != "https"
        || domain.is_empty()
        || !(host == domain || host.ends_with(&format!(".{domain}")))
    {
        return Err(invalid());
    }
    Ok(parsed.origin().ascii_serialization())
}

pub(crate) async fn check(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request<Body>,
) -> Response<Body> {
    auth_response(&state, peer, &request, false)
}

pub(crate) async fn forward(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request<Body>,
) -> Response<Body> {
    auth_response(&state, peer, &request, true)
}

fn auth_response(
    state: &AppState,
    peer: SocketAddr,
    request: &Request<Body>,
    redirect_to_login: bool,
) -> Response<Body> {
    let mut response = evaluate(state, peer, request, redirect_to_login);
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn evaluate(
    state: &AppState,
    peer: SocketAddr,
    request: &Request<Body>,
    redirect_to_login: bool,
) -> Response<Body> {
    let Some(config) = &state.forward_auth else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !is_trusted_proxy(peer.ip(), state.trust_proxy, &state.trusted_proxy_cidrs) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(destination) =
        forwarded_destination(request.headers()).filter(|url| config.allows(url))
    else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if is_authenticated(request.headers(), &state.secret) {
        return (StatusCode::OK, [("x-hodor-auth", "password")]).into_response();
    }
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("redirect", &destination)
        .finish();
    let login = format!("{}/_gate/login?{query}", config.login_origin);
    if redirect_to_login {
        let mut response = Redirect::to(&login).into_response();
        *response.status_mut() = StatusCode::FOUND;
        response
    } else {
        (StatusCode::UNAUTHORIZED, [(LOCATION, login)]).into_response()
    }
}

fn forwarded_destination(headers: &HeaderMap) -> Option<String> {
    let proto = single_header(headers, "x-forwarded-proto")?;
    let host = single_header(headers, "x-forwarded-host")?;
    let path = single_header(headers, "x-forwarded-uri")?;
    if proto != "https" || !path.starts_with('/') || path.starts_with("//") {
        return None;
    }
    // Validate the authority separately so a slash in X-Forwarded-Host cannot
    // turn attacker-controlled header text into an allowed origin's path.
    host.parse::<http::uri::Authority>().ok()?;
    Some(format!("{proto}://{host}{path}"))
}

fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    Some(value)
}
