# email-guard-core (PHP)

Reference implementation of [email-guard-spec](https://github.com/Emailsherlock1/email-guard-spec):
a guard for the email field of your signup form, checkout, or any form where
a fake address costs real money.

Without an API key it blocks what it can prove locally: broken syntax,
reserved TLDs (`deleted+user274@deleted.invalid` is syntactically fine and
still junk), and 73k+ known disposable domains from the bundled snapshot.
Zero network calls, zero latency. An [EmailSherlock API key](https://www.hostsherlock.com/api/docs)
adds the data unlock: live MX, SMTP probe, a fresh disposable list, role and
catch-all detection.

No framework dependency. The Symfony bundle and the WordPress plugin build
on this library; use it directly anywhere PHP 8.1+ runs.

## Install

```bash
composer require emailsherlock/email-guard-core
```

## Use

```php
use Emailsherlock\EmailGuard\EmailGuard;

$guard = new EmailGuard();              // local checks only
$result = $guard->check($email);

if ($result->isDenied()) {
    // reject the form field
}
```

With an API key and a policy:

```php
$guard = new EmailGuard([
    'api_key'   => getenv('EMAILSHERLOCK_API_KEY'),
    'block_on'  => ['invalid', 'disposable', 'blocked_domain'],   // default
    'review_on' => ['catch_all'],               // hold for confirmation
]);

$result = $guard->check($email);

match ($result->action) {
    Action::Allow  => $this->accept(),
    Action::Deny   => $this->reject($result->reasons),
    Action::Review => $this->requireEmailConfirmation(),
};
```

## What you get back

Every check returns a `Result` with four spec-defined fields:

| Field | Type | Meaning |
|---|---|---|
| `verdict` | `Verdict` | `valid`, `invalid`, `disposable`, `role`, `catch_all`, `unknown` |
| `action` | `Action` | `allow`, `deny`, `review`, resolved from your policy |
| `reasons` | `string[]` | machine-readable codes, e.g. `reserved_tld`, `mailbox_not_found` |
| `degraded` | `bool` | true when the API was wanted but unreachable, or answered that it did not check |

Plus `apiCalled`, `apiResponse` (the raw Verify API payload, informational) and
the signal fields below.

## Configuration

| Key | Default | Notes |
|---|---|---|
| `api_key` | `null` | null disables the remote check entirely |
| `block_on` | `['invalid', 'disposable', 'blocked_domain']` | verdicts and signals that deny |
| `review_on` | `[]` | verdicts and signals that flag for a second gate |
| `fail_open` | `true` | an API outage lets addresses through, never blocks them |
| `timeout_ms` | `800` | total budget for the API call |
| `base_url` | `https://api.hostsherlock.com` | override for testing |

Since 0.5.0 the default `base_url` is `https://api.hostsherlock.com`. Earlier
versions call `https://api.emailsherlock.com`, the API's previous host name. It
keeps working until a date we announce separately, so upgrade before then.

Policy is yours: the guard reports verdicts, your `block_on` decides what a
deny is. The defaults block provable junk and let everything debatable
(role addresses, catch-all domains, unknowns) through.

**Fail-open is the default on purpose.** A blocked legitimate customer costs
more than a leaked junk signup. If the API is unreachable, the local checks
keep working and the rest passes with `degraded: true`. Set
`'fail_open' => false` if your form prefers to reject on outage.

The same holds when your account's monthly guard quota is used up. The API
then answers with `degraded: true`, and the guard treats it like an outage:
verdict `unknown`, `fail_open` decides, and `block_on` / `review_on` do not
apply. The reasons carry `quota_exhausted` instead of `api_unavailable`. The
next check calls the API again, so checks resume when the quota resets.

## Signals

A signal is a property the API reports alongside the verdict rather than
instead of it, so an address can be `valid` and still carry one. Signals come
only from the remote check. `blocked_domain` is in the default `block_on`; every
other signal stays inert until you name it in `block_on` or `review_on`.

| Signal | `Result` fields | What it says |
|---|---|---|
| `relay` | `relay`, `relayProvider` | the address is a masked forwarder (Apple Hide My Email, SimpleLogin, Cloudflare Email Routing, …). It reaches a real person, just not under this address. |
| `spam_trap` | `spamTrap`, `spamTrapType` | the mail host is a known or suspected spam trap. It may well accept your mail, and that is the problem: sending to a trap is what costs you sender reputation. |
| `blocked_domain` | `blockedDomain`, `blockedDomainLabel` | the domain is on our curated blocklist of malicious or impersonation domains. |
| `free_email` | `freeEmail` | the domain is a freemail provider (gmail.com, web.de, …). False also while the API has not classified the domain. |
| `parked` | `parked` | the domain is parked or for sale, which rarely runs a real mailbox. |

```php
$guard = new EmailGuard([
    'api_key'   => $key,
    'review_on' => ['spam_trap'],   // hold it, do not hard-block it
    'block_on'  => ['invalid', 'disposable', 'blocked_domain', 'relay'],
]);
```

Your own `block_on` replaces the default list, so keep `blocked_domain` in it
unless you want blocklisted domains to pass. For such a domain the API usually
answers `unknown` with no reason, which a list without the signal lets through.

When a listed signal fires, its name lands in `reasons` next to the verdict's
own reason, so a decision stays attributable in your logs and in the dashboard.
List a signal in both `block_on` and `review_on` and it denies: deny beats
review, for signals as for verdicts.

Three things worth knowing before you pick a list:

- `spamTrapType` says how the host was identified. `known_trap_domain` comes
  from a curated registry; `reputation_heuristic` is inferred and can be wrong
  about a real mailbox. That is why `review_on` is the safer home for
  `spam_trap`, and `block_on` a deliberate trade.
- `free_email` says nothing bad about an address: most private people use one.
  List it on a form that expects business addresses, such as a B2B lead form,
  with a guard of its own for that form.
- An unrecognized token in `block_on` / `review_on` does nothing at all: no
  error, no warning. That keeps a newer config working against an older
  install, but it also means a typo is invisible. `Signal::names()` returns the
  signal names this version implements, so you can check rather than assume.

## Custom HTTP client

The default transport uses ext-curl. To route the API call through your own
PSR-18 client:

```php
use Emailsherlock\EmailGuard\Http\Psr18Transport;

$guard = new EmailGuard(
    ['api_key' => $key],
    new Psr18Transport($psr18Client, $requestFactory, $streamFactory),
);
```

PSR-18 carries no per-request timeout, so configure the budget on the client
itself.

## Decision telemetry (optional)

With an API key you can report decisions back so the account owner sees what
the guard blocks (email-guard-spec section 11). Pass a `GuardReporter` to the
guard; it records one event per check, and you flush the batch after the
response is sent (the Symfony bundle wires this to `kernel.terminate`):

```php
use Emailsherlock\EmailGuard\GuardReporter;

$reporter = new GuardReporter(apiKey: $key, integration: 'my-app');
$guard = new EmailGuard(['api_key' => $key], reporter: $reporter);

$guard->check($email);   // records automatically
// ... after the response:
$reporter->flush();      // batched POST /v1/guard/events
```

Running the guard on more than one site or form? Create a property for each in
your dashboard and pass its key, and the dashboard splits decisions by it:

```php
$reporter = new GuardReporter(apiKey: $key, integration: 'my-app', propertyKey: 'egp_...');
```

Without `propertyKey`, or with a key your account does not own, events count
for the account as a whole.

Key-gated (no key, no telemetry), fail-silent (a reporting failure never
breaks or slows the host), and it sends the domain only, never the address.

## Conformance

The test suite runs every vector from
[email-guard-spec](https://github.com/Emailsherlock1/email-guard-spec)
(vendored under `tests/vectors/`, synced via `tests/update-vectors.sh`).
The same vectors run against every Email-Guard core library, so `.invalid`
gets blocked bit-identically in PHP and in every other language.

```bash
composer test
```

## Data

`data/disposable-snapshot.json.gz` is embedded from a pinned release of
[email-guard-data](https://github.com/Emailsherlock1/email-guard-data),
refreshed per core-lib release (`php bin/build-snapshot.php`). Matching is
exact, same as the API's live list: the local check never blocks an address
the API would let pass.

## License

MIT, see [LICENSE](LICENSE).
