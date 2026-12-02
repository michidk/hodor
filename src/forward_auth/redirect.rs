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

pub(super) fn origin(destination: &str) -> Option<String> {
    if !valid_destination(destination) {
        return None;
    }
    let uri: http::Uri = destination.parse().ok()?;
    let scheme = uri.scheme_str()?;
    let authority = uri.authority()?;
    let host = authority.host();
    if !matches!(scheme, "http" | "https")
        || authority.as_str().contains('@')
        || host.split('.').any(|label| {
            label.is_empty()
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
        || (authority.as_str().contains(':') && authority.port_u16().is_none())
    {
        return None;
    }
    Some(format!(
        "{scheme}://{}",
        authority.as_str().to_ascii_lowercase()
    ))
}

pub(super) fn valid_destination(destination: &str) -> bool {
    !destination.is_empty()
        && destination
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'\\' | b'#'))
        && http::HeaderValue::from_str(destination).is_ok()
}

pub(crate) fn encode_component(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.push('%');
            encoded.push(char::from(b"0123456789ABCDEF"[(byte >> 4) as usize]));
            encoded.push(char::from(b"0123456789ABCDEF"[(byte & 15) as usize]));
        }
    }
    encoded
}
