use crate::auth::sanitize_redirect;
use crate::state::AppState;

pub(crate) fn sanitize_return(state: &AppState, destination: &str) -> String {
    if state
        .forward_auth
        .as_ref()
        .is_some_and(|config| config.allows(destination))
    {
        destination.to_string()
    } else {
        sanitize_redirect(destination)
    }
}

pub(super) fn parse_destination(destination: &str) -> Option<url::Url> {
    if !destination
        .bytes()
        .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'\\' | b'#'))
    {
        return None;
    }
    let uri: http::Uri = destination.parse().ok()?;
    let authority = uri.authority()?;
    if authority.as_str().contains('@') || authority.as_str().ends_with(':') {
        return None;
    }
    let parsed = url::Url::parse(destination).ok()?;
    // Reject authority spellings the browser would reinterpret, while allowing
    // URL's standard case and default-port normalization for origin comparison.
    if !matches!(parsed.scheme(), "http" | "https")
        || !uri.host()?.eq_ignore_ascii_case(parsed.domain()?)
    {
        return None;
    }
    Some(parsed)
}
