# Central authentication with an ingress

Deploy Hodor once to protect applications on trusted subdomains such as
`app.example.com` and `tools.example.com`. The ingress asks Hodor to check the
session, then sends authenticated traffic directly to the application. Hodor
handles login and session verification; the ingress handles HTTP and WebSockets.

This mode uses the same shared password for every protected application. It does
not implement per-application permissions or sign-in across unrelated domains.
All hosts receiving the shared cookie must be trusted: a compromised sibling
application can receive the cookie and impersonate its holder elsewhere.

## Configuration

Setting `FORWARD_AUTH_URL` enables authentication-only mode. Leave `UPSTREAM`
unset; proxy-related settings have no effect in this mode.

```text
FORWARD_AUTH_URL=https://auth.example.com
ALLOWED_REDIRECT_ORIGINS=https://app.example.com,https://tools.example.com
COOKIE_DOMAIN=example.com
SECURE_COOKIE=true
TRUST_PROXY=true
TRUSTED_PROXY_CIDRS=10.42.1.0/24
```

Supply `PASSWORD` and a stable, nonempty `SECRET` from a Kubernetes Secret. The
CIDR above is illustrative: replace it with the addresses Hodor actually sees
for your ingress controller. Restrict connectivity to Hodor with a NetworkPolicy
so other pods cannot impersonate the ingress. Do not trust the entire cluster
network unless every workload in it is trusted.

Both the login origin and allowed application origins must use HTTPS and belong
to `COOKIE_DOMAIN`. Origins are exact scheme/host/port entries, without paths,
queries, fragments, credentials or wildcards. Hostnames are case-insensitive;
explicit ports must match. A trailing slash on configured origins is accepted.
The cookie domain must also be a domain browsers permit cookies for, not a public
suffix such as `com` or `co.uk`.

Configure the ingress to expose `auth.example.com` directly to Hodor without
forward-auth middleware. Otherwise login itself will enter an authentication
loop. Expose all application routes through the ingress, with no public route
that reaches the application without authentication. Protect the login host and
application hosts with TLS. Prefer exposing only `/`, `/_gate/login`,
`/_gate/logout` and `/_gate/health` on the public login host; auth checks use the
internal Service.

`BYPASS_PATHS` and `BYPASS_CIDRS` are rejected in authentication-only mode. Put
public routes on separate ingress routes without authentication. This prevents a
public path intended for one app from silently opening the same path on another.

## Kubernetes deployment

This example assumes an existing namespace `auth` and Secret `hodor` with keys
`password` and `secret`. Build an image containing forward-auth support and
replace `YOUR_IMAGE_DIGEST` before applying; an older release will not support
these settings. Replace the CIDR with your ingress network.

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: hodor
  namespace: auth
spec:
  replicas: 1
  selector:
    matchLabels:
      app: hodor
  template:
    metadata:
      labels:
        app: hodor
    spec:
      containers:
        - name: hodor
          image: ghcr.io/michidk/hodor@sha256:YOUR_IMAGE_DIGEST
          ports:
            - name: http
              containerPort: 8080
          env:
            - name: PASSWORD
              valueFrom:
                secretKeyRef:
                  name: hodor
                  key: password
            - name: SECRET
              valueFrom:
                secretKeyRef:
                  name: hodor
                  key: secret
            - name: FORWARD_AUTH_URL
              value: https://auth.example.com
            - name: ALLOWED_REDIRECT_ORIGINS
              value: https://app.example.com,https://tools.example.com
            - name: COOKIE_DOMAIN
              value: example.com
            - name: SECURE_COOKIE
              value: "true"
            - name: TRUST_PROXY
              value: "true"
            - name: TRUSTED_PROXY_CIDRS
              value: 10.42.1.0/24
          readinessProbe:
            httpGet:
              path: /_gate/health
              port: http
          livenessProbe:
            httpGet:
              path: /_gate/health
              port: http
          resources:
            requests:
              cpu: 10m
              memory: 32Mi
            limits:
              memory: 128Mi
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            runAsNonRoot: true
            capabilities:
              drop: [ALL]
---
apiVersion: v1
kind: Service
metadata:
  name: hodor
  namespace: auth
spec:
  selector:
    app: hodor
  ports:
    - name: http
      port: 8080
      targetPort: http
```

Sessions work across replicas when they share `SECRET`. Login rate limits and
lockouts are in memory **per replica**; multiple replicas do not provide a
cluster-wide brute-force limit. Start with one replica, or enforce an aggregate
login rate limit at the ingress. Logout clears the domain cookie in the browser;
a copied token remains valid until expiry, as in proxy mode.

## Traefik ForwardAuth

Create this middleware in each application route's namespace. The example uses
`apps`; Traefik must be able to reach the Hodor Service in `auth`.

```yaml
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: hodor
  namespace: apps
spec:
  forwardAuth:
    address: http://hodor.auth.svc.cluster.local:8080/_gate/forward-auth
    trustForwardHeader: false
    authRequestHeaders:
      - Cookie
    authResponseHeadersRegex: "(?i)^X-Hodor-"
```

Attach it to every protected HTTPS route, for example on a Kubernetes Ingress:

```yaml
metadata:
  annotations:
    traefik.ingress.kubernetes.io/router.middlewares: apps-hodor@kubernetescrd
```

`trustForwardHeader: false` makes Traefik generate forwarding metadata instead of
accepting client-supplied values. Keep Traefik's entrypoint forwarded-header trust
restricted too; never enable insecure trust for arbitrary clients. Traefik
provides `X-Forwarded-Proto`, `X-Forwarded-Host`, and `X-Forwarded-Uri` separately
from the selected request headers. Cookies are the only original request headers
Hodor needs to check a session; request bodies are not forwarded.

The response-header regex removes client-provided `X-Hodor-*` headers and copies
Hodor's `X-Hodor-Auth: password` on success. Hodor cannot strip headers from the
application request itself in forward-auth mode, so ingress configuration is
part of this trust boundary. Do not forward client-supplied identity headers to
applications that trust them.

For an unauthenticated request, Hodor returns a 302 to the central login page.
After login it redirects to the original path and query on the allowed app
origin. URL fragments are not sent to the server and cannot be preserved by this
flow. API clients should use the status-only endpoint if a login redirect is not
appropriate. An unauthenticated POST cannot be replayed after login; sign in
before submitting application data.

## ingress-nginx external auth

For an existing ingress-nginx installation, use the status-only endpoint. Provide
original request metadata explicitly through an auth-header ConfigMap:

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: hodor-auth-headers
  namespace: apps
data:
  X-Forwarded-Proto: "$scheme"
  X-Forwarded-Host: "$http_host"
  X-Forwarded-Uri: "$request_uri"
```

Add these annotations to the protected application Ingress:

```yaml
metadata:
  annotations:
    nginx.ingress.kubernetes.io/auth-url: "http://hodor.auth.svc.cluster.local:8080/_gate/auth"
    nginx.ingress.kubernetes.io/auth-method: "GET"
    nginx.ingress.kubernetes.io/auth-signin: "https://auth.example.com/_gate/login?redirect=https://$http_host$escaped_request_uri"
    nginx.ingress.kubernetes.io/auth-proxy-set-headers: "apps/hodor-auth-headers"
    nginx.ingress.kubernetes.io/auth-response-headers: "X-Hodor-Auth"
```

The ingress must terminate HTTPS so `$scheme` is `https`. Restrict accepted hosts
to the application's configured hostname. The auth subrequest must include the
browser's `Cookie` header (ingress-nginx forwards request headers by default).
Do not enable `auth-cache-key` or cache auth responses: a cached success could
outlive a session or authorize a different browser. `X-Hodor-Auth` is overwritten
from the successful auth response. Strip other `X-Hodor-*` client headers at the
ingress if your applications consume them; Hodor currently emits only
`X-Hodor-Auth`.

## Endpoint contract

| Endpoint | Valid session | Missing, invalid or expired session |
| --- | --- | --- |
| `GET /_gate/auth` | 200, empty body, `X-Hodor-Auth: password` | 401 and central login `Location`; ingress-nginx uses `auth-signin` |
| `GET /_gate/forward-auth` | 200, empty body, `X-Hodor-Auth: password` | 302 to central login with encoded return destination |

Both require a trusted TCP peer and exactly one value for each of
`X-Forwarded-Proto`, `X-Forwarded-Host` and `X-Forwarded-Uri`. The reconstructed
origin must be allowed, even if a valid cookie is present. Untrusted peers get
403; missing, ambiguous or disallowed metadata gets 400. Checks return
`Cache-Control: no-store`, never contact an application, and never accept a
client-supplied `X-Hodor-Auth` as proof of authentication. In default proxy mode
these endpoints return 404.

`GET /_gate/login?redirect=...` renders the login form. Hodor independently
validates the return destination on both GET and POST. Failed login retains the
validated destination; unsupported destinations fall back to `/` on the login
host. Custom templates must use the escaped `redirect` variable in the hidden
form input and must not overwrite it with the login host's current URL.
