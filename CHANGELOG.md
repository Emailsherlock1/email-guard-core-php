# Changelog

## [0.9.0] - 2026-12-25

### Added

- Three signals (email-guard-spec 1.8.0, section 6.5): `blocked_domain` (the
  response's `domain.blocked`), `free_email` and `parked`. `Result` gains
  `blockedDomain`, `blockedDomainLabel`, `freeEmail` and `parked`; `Signal` and
  `Reason` gain the three names. `free_email: null`, which the API sends for a
  domain it has not classified yet, reads as false. (EM-5815)
- `EmailGuard::DEFAULT_BLOCK_ON`, the default `block_on` for integrations that
  define a config tree of their own.

### Changed

- The default `block_on` is `['invalid', 'disposable', 'blocked_domain']`. A
  domain on the API's curated blocklist comes back as `unknown` with no reason,
  so until 0.8.0 the default policy let a confirmed phishing domain through.
  **If you set `block_on` yourself, add `blocked_domain`**: your list replaces
  the default.
- An entry of `Signal::FIELDS` may name a nested field (`domain.blocked`), and
  its detail field may be null.
- SPEC_VERSION is now 1.8.0; the vectors gain `blocked-domain.json`,
  `free-email.json` and `parked.json`.

## [0.8.0] - 2026-12-22

### Fixed

- A server-signalled degrade is now honored (email-guard-spec 1.7.0, section
  5.2). When the account's monthly guard quota is used up, the Verify API
  answers HTTP 200 with `degraded: true` and `decision.reasons:
  ["quota_exhausted"]`. Until 0.7.0 this library read that as an ordinary
  `unknown`: `degraded` stayed false, no reason was set, and a config with
  `unknown` in `block_on` denied every signup until the quota reset. Now the
  result is verdict `unknown`, `degraded: true`, the reasons come from
  `decision.reasons`, no signal is set, and `fail_open` alone decides the
  action, as with an outage. No other field of a degraded body is read. The
  next check calls the API again; there is no pause. (EM-1248)

### Added

- `Reason::QUOTA_EXHAUSTED`.

### Changed

- `api_unavailable` now marks a degraded check caused by a transport failure
  only. A server-signalled degrade carries the reasons the server sent, not
  `api_unavailable`, so to count every degraded check read
  `Result::$degraded`.
- SPEC_VERSION is now 1.7.0; `fail-open.json` gains `fo-013` … `fo-021`.

## [0.7.0] - 2026-12-21

### Added

- `GuardReporter` takes an optional `propertyKey` and sends it as
  `property_key` on every event (email-guard-spec 1.6.0, section 11.2), so the
  dashboard can split decisions per site or form. Without it (or with a blank
  value) the field is left out and events aggregate on the account, as before.
  It is the last constructor argument, so existing positional calls keep
  working. (EM-1263)

### Changed

- SPEC_VERSION is now 1.6.0. No conformance vector changed.

## [0.6.0] - 2026-12-21

### Added

- `spam_trap` signal (email-guard-spec 1.5.0, section 6.5). The Verify API has
  been reporting `spam_trap` / `spam_trap_type` for a while, but this library
  read only `relay`, so `review_on: ['spam_trap']` in a config was silently
  inert rather than merely unconfigured, and no decision could ever carry
  `spam_trap` in its `reasons`. `Result` gains `spamTrap` and `spamTrapType`
  (`known_trap_domain` from a curated registry, `reputation_heuristic`
  inferred), and `Reason::SPAM_TRAP` names the reason.
- `Signal`, the signal vocabulary. `Signal::names()` returns the signal names
  this version implements, which is the only way to tell a typo in `block_on` /
  `review_on` from a signal your installed version predates: the spec makes
  both inert, so neither raises anything.

### Changed

- `EmailGuard` reads, lists and resolves signals off `Signal::FIELDS` instead of
  naming `relay` in four places. Adding the next signal is a row there plus its
  two `Result` fields.
- A signal's detail field is now kept only when its own signal is true. Before,
  a response carrying `relay_provider` with `relay: false` surfaced the provider
  anyway, against what `Result` documented ("null otherwise"). No known API
  response does that, so this aligns the code with its docblock rather than
  changing a behavior anyone relies on.
- SPEC_VERSION is now 1.5.0; conformance vectors gain `spam-trap.json`
  (`trap-001` … `trap-012`), including the cases where two signals are active
  at once: one action, one reason each, appended in spec-table order.
  Verdict-only configs and every existing vector are unaffected.

## [0.5.0] - 2026-12-21

### Changed

- The default `base_url` is `https://api.hostsherlock.com`. Until 0.4.2 it was
  `https://api.emailsherlock.com`, the API's previous host name, which keeps
  working until a date announced separately. `EmailGuard` and `GuardReporter`
  read one constant, `EmailGuard::DEFAULT_BASE_URL`. An explicit `base_url`
  in your config is unaffected.

## [0.4.2] - 2026-11-26

### Fixed

- `SyntaxChecker` rejects a line feed at the end of the local part or of a
  domain label (`jane\n@example.com`, `jane@example\n.com`). The patterns
  anchored with a bare `$`, which PCRE also matches before a final `\n`, so
  each part checked on its own let it through; they now carry the `D`
  modifier. Implements email-guard-spec 1.4.0 (vectors `syntax-025` to
  `syntax-028`), `SPEC_VERSION` is `1.4.0`.

## [0.4.1] - 2026-11-13

### Changed

- README links point at hostsherlock.com (the product site moved; the API host
  `api.emailsherlock.com` is unchanged).

## [0.4.0] - 2026-06-30

### Added

- Granular degraded reasons (email-guard-spec 1.3.0, section 5.2). A failed API
  escalation still reports `api_unavailable`, but `EmailGuard` now appends the
  attributed cause: `api_timeout` (curl error 28 / connect-timeout),
  `api_unreachable` (DNS / TLS / connection), `api_http_5xx` / `api_http_4xx`
  (non-2xx status), or `api_bad_response` (a 2xx answer with a non-JSON body).
  The new reasons flow through telemetry (`reasons[]`) unchanged, so the guard
  dashboard can tell a latency problem apart from an API-health problem.
- `TransportException` now carries a `$kind` (and `$statusCode` for HTTP
  failures). `CurlTransport` classifies curl error 28 as a timeout and every
  other `curl_exec` failure as a connection error; `Psr18Transport` reports
  client exceptions as connection failures (PSR-18 cannot tell a timeout apart).

### Changed

- SPEC_VERSION is now 1.3.0; conformance vectors updated (`fail-open.json`
  `fo-007` … `fo-012`). `fail_open` behavior is unchanged: a degraded check
  still allows (or denies, with `fail_open: false`) exactly as before, and an
  unattributed failure still reports `api_unavailable` alone.

## [0.3.0] - 2026-06-19

### Added

- `relay` signal (email-guard-spec 1.2.0, section 6.5). Extracts `relay` /
  `relay_provider` from the Verify API response and exposes them on `Result`
  (`$relay`, `$relayProvider`). An integrator can deny or review relay /
  forwarding / alias-masking addresses (SimpleLogin, Apple Hide My Email,
  Cloudflare Email Routing, …) via `block_on: ['relay']` / `review_on: ['relay']`.
  Inert by default: a relay address is deliverable and reaches a real person,
  just masked, so it passes unless opted in. When active, the reason `relay`
  (`Reason::RELAY`) is appended so telemetry can attribute the decision.

### Changed

- SPEC_VERSION is now 1.2.0; conformance vectors include `relay.json`.

## [0.2.0] - 2026-06-13

### Added

- `GuardReporter`: decision-telemetry emitter (email-guard-spec section 11).
  Records one event per `check()` decision and ships them batched to
  `POST /v1/guard/events`. Key-gated (no key, no telemetry), fail-silent,
  domain only (never the address). `EmailGuard` takes an optional reporter
  and auto-records after each check; the caller decides when to `flush()`.
- `GuardDecisionSource` (local|remote) constants.

### Changed

- SPEC_VERSION is now 1.1.0 (the lib implements the telemetry contract).


## [0.1.2] - 2026-06-13

### Changed

- The bundled snapshot now embeds a pinned release of
  [email-guard-data](https://github.com/Emailsherlock1/email-guard-data)
  (v2026.06.13, exported from the EmailSherlock live list) instead of the
  raw upstream list. One source, consumed by every core library.
- `bin/build-snapshot.php` validates the artifact against the
  email-guard-disposable/1 format before embedding.


## [0.1.1] - 2026-06-13

### Fixed

- A broken or missing bundled snapshot no longer throws out of `check()`:
  the disposable check is skipped with an E_USER_WARNING and the remaining
  checks keep working. The guard never takes a form down.
- An empty-string `api_key` (typical for unset env vars resolved through
  config layers) is treated as null instead of triggering doomed API calls.


## [0.1.0] - 2026-06-13

First release. Implements email-guard-spec 1.0.0.

### Added

- Local checks: syntax profile, reserved-TLD list, bundled disposable
  snapshot (73k+ domains, exact matching).
- Decision model: `block_on` / `review_on` / `fail_open`, degraded results
  bypass policy lists per spec.
- Verify API escalation via `CurlTransport` (default) or any PSR-18 client
  via `Psr18Transport`.
- Full conformance suite: all spec vectors green, `api_called` asserted.
