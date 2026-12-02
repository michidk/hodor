# Forward authentication implementation plan

**Goal:** Add optional central authentication for ingress-protected applications.
**Spec:** ../specs/2026-12-02-forward-auth-design.md
**Architecture:** A focused forward-auth module validates configuration and request metadata. Existing auth handlers retain password verification and throttling; templates gain a server-validated return destination.

## Tasks

- [x] Add failing configuration and HTTP tests for mode selection, ingress trust, sessions and redirect validation.
- [x] Implement `ForwardAuth` configuration and endpoint handlers in `src/forward_auth.rs`, wire mode-specific routes in `src/main.rs`, and allow upstream omission only in auth mode.
- [x] Carry validated return URLs through login GET, POST and error rendering, preserving the existing proxy template behavior.
- [x] Add Kubernetes, Traefik and ingress-nginx instructions; document cookie scope, trust boundaries, bypass policy and replica rate-limit limits.
- [x] Run tests, formatting and Clippy, obtain a fresh security review, and prepare the feature branch for publication.

## Review focus

Reject untrusted peers even with valid cookies; reject repeated/malformed metadata; never trust a form destination without validation; do not cache auth decisions; do not use bypass rules belonging to one app for another. Auth-only fallback must never proxy to a placeholder upstream.

## Review evidence

Independent review found that commas in original request URIs were incorrectly rejected. A failing HTTP regression test reproduced the issue; single-value header validation now permits comma characters in URIs while origin and scheme validation still reject ambiguous host/protocol values.

Validation: 144 tests passed; formatting, Clippy for all targets/features with warnings denied, and the debug build passed. Docker was unavailable, so no container or Kubernetes integration run was performed.
