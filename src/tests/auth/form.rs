use axum::body::Body;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use hyper::body::{Bytes, Frame};
use std::convert::Infallible;
use std::pin::Pin;
use std::task::{Context, Poll};

use crate::auth::{
    BodyError, LOGIN_BODY_TIMEOUT, MAX_LOGIN_BODY_SIZE, collect_body, decode_form_component,
    form_value, parse_form_body, sanitize_redirect,
};

#[test]
fn sanitize_redirect_allows_relative_paths() {
    assert_eq!(sanitize_redirect("/"), "/");
    assert_eq!(sanitize_redirect("/dashboard"), "/dashboard");
    assert_eq!(sanitize_redirect("/a/b?q=1"), "/a/b?q=1");
}

#[test]
fn sanitize_redirect_blocks_open_redirects() {
    assert_eq!(sanitize_redirect("//evil.com"), "/");
    assert_eq!(sanitize_redirect("https://evil.com"), "/");
    assert_eq!(sanitize_redirect("javascript:alert(1)"), "/");
    assert_eq!(sanitize_redirect(""), "/");
    assert_eq!(sanitize_redirect("relative"), "/");
}

#[test]
fn parse_form_body_basic() {
    let body = Bytes::from("password=hunter2&redirect=%2Fdashboard");
    let form = parse_form_body(&body);
    assert_eq!(form_value(&form, "password"), Some("hunter2"));
    assert_eq!(form_value(&form, "redirect"), Some("/dashboard"));
}

#[test]
fn parse_form_body_empty() {
    let body = Bytes::from("");
    let form = parse_form_body(&body);
    assert!(form.is_empty());
}

#[tokio::test]
async fn collect_body_rejects_oversized_login_form() {
    let body = Body::from(vec![b'x'; MAX_LOGIN_BODY_SIZE + 1]);

    let error = collect_body(body)
        .await
        .expect_err("oversized login form should be rejected");

    assert_eq!(error, BodyError::TooLarge);
    assert_eq!(
        error.into_response().status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
}

#[tokio::test]
async fn collect_body_accepts_login_form_at_limit() {
    let body = Body::from(vec![b'x'; MAX_LOGIN_BODY_SIZE]);

    let collected = collect_body(body)
        .await
        .expect("login form at size limit should be accepted");

    assert_eq!(collected.len(), MAX_LOGIN_BODY_SIZE);
}

struct StalledBody;

impl hyper::body::Body for StalledBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Poll::Pending
    }
}

#[tokio::test(start_paused = true)]
async fn collect_body_times_out_stalled_login_form() {
    let started_at = tokio::time::Instant::now();

    let error = collect_body(Body::new(StalledBody))
        .await
        .expect_err("stalled login form should time out");

    assert_eq!(error, BodyError::Timeout);
    assert_eq!(started_at.elapsed(), LOGIN_BODY_TIMEOUT);
    assert_eq!(error.into_response().status(), StatusCode::REQUEST_TIMEOUT);
}

#[test]
fn form_value_missing_key() {
    let body = Bytes::from("a=1");
    let form = parse_form_body(&body);
    assert_eq!(form_value(&form, "b"), None);
}

#[test]
fn decode_form_component_plain() {
    assert_eq!(decode_form_component("hello"), "hello");
}

#[test]
fn decode_form_component_plus_to_space() {
    assert_eq!(decode_form_component("hello+world"), "hello world");
}

#[test]
fn decode_form_component_percent_encoding() {
    assert_eq!(decode_form_component("%2Fdashboard"), "/dashboard");
    assert_eq!(decode_form_component("100%25"), "100%");
}

#[test]
fn decode_form_component_mixed() {
    assert_eq!(decode_form_component("a+b%3Dc"), "a b=c");
}

#[test]
fn decode_form_component_incomplete_percent() {
    assert_eq!(decode_form_component("100%"), "100%");
    assert_eq!(decode_form_component("100%2"), "100%2");
}

#[test]
fn malformed_percent_encoding_next_to_unicode_does_not_panic() {
    assert_eq!(decode_form_component("%é"), "%é");
    assert_eq!(decode_form_component("%aé"), "%aé");
}

#[test]
fn local_redirect_rejects_browser_backslashes_and_control_characters() {
    for value in [
        "/\\evil.test",
        "/\r\nLocation: https://evil.test",
        "/\t/evil.test",
    ] {
        assert_eq!(sanitize_redirect(value), "/");
    }
}
