# Forward authentication

Run one Hodor deployment behind an ingress to protect several applications under a trusted shared cookie domain. The user requested implementation and a PR after the optional forward-auth design was proposed.

## Approach

Keep proxy mode as the default. Setting `FORWARD_AUTH_URL` to the public Hodor origin selects authentication-only mode, without `UPSTREAM`. Reuse the password, session signing, cookie domain, login throttling, and templates. This avoids proxying application traffic through Hodor. Cross-domain token exchange and per-application permissions are out of scope.

## Contract

- `/_gate/auth` returns 200 with `X-Hodor-Auth: password` for a valid session, otherwise 401. ingress-nginx configures its own sign-in redirect.
- `/_gate/forward-auth` returns the same success response, otherwise a 302 to the configured login origin with an encoded return URL for Traefik.
- Both endpoints require a TCP peer in explicitly configured `TRUSTED_PROXY_CIDRS`, `TRUST_PROXY=true`, and valid single-valued `X-Forwarded-Proto`, `X-Forwarded-Host`, and `X-Forwarded-Uri`. The reconstructed origin must match `ALLOWED_REDIRECT_ORIGINS` exactly. Auth responses are not cacheable.
- Auth-only mode requires a shared cookie domain, a stable signing secret, and an explicit application-origin allowlist. Reject bypass configuration in this mode: different applications must not accidentally inherit public routes or network bypasses. Operators configure public routes at the ingress instead.
- Login GET renders a form with a validated return URL; failed login preserves it. Login POST independently validates the destination. Existing local redirects remain available. Reject ambiguous browser URLs and header injection. Shared cookies require mutually trusted subdomains; unrelated domains are not supported.
- The auth-only fallback renders the login page and never contacts an upstream. Existing proxy behavior, cookie attributes, login limits and session format remain intact.

## Verification

Exercise HTTP login/check/logout behavior, untrusted peers, malformed and repeated forwarded headers, hostile redirects, missing/expired/forged cookies, login throttling, invalid configuration, and unchanged proxy tests. Run formatting, tests and Clippy. Include deployment and both ingress integration examples.
