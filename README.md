# ExpiryElf

Website uptime, SSL certificate and domain expiry monitoring with email
alerts — built for indie developers and small site owners who don't want
a site to go down, or a certificate/domain to lapse, without warning.

ExpiryElf is a serverless MVP running on AWS. It is currently in
validation: the core register → check → alert loop works end to end, and
the hosted version is being hardened before a public launch.

## Features

- **Uptime checks** — HTTP(S) checks for your sites, with a down alert
  only after 2 consecutive failures (no flapping spam), and a recovery
  email when the site comes back.
- **SSL expiry warnings** — email reminders 30, 14, 7 and 1 day before a
  certificate expires.
- **Domain expiry warnings** — registration expiry tracked via RDAP,
  with the same 30/14/7/1-day warning thresholds.
- **Free SSL/domain lookup tool** — a public one-off check page
  (`frontend/check.html`) that reports a site's certificate and domain
  expiry without signing up.
- **Anti-abuse by design** — see the SSRF section below. Only monitor
  sites you own or are authorized to monitor; signup requires an
  ownership attestation.

Planned tiers: free (3 monitors, 5-minute checks) and paid
(50 monitors, 1-minute checks).

## Architecture

Everything is pay-per-use AWS serverless — no always-on server, idle
cost is effectively zero:

```
Browser ──> CloudFront ──> S3 (static landing / terms / privacy / check tool)
   │
   └──> API Gateway (HTTP API) ──> Lambda (api) ──> DynamoDB
EventBridge Scheduler (rate 1 minute) ──> Lambda (worker)
                                              ├─> checks monitored URLs (SSRF-guarded)
                                              ├─> RDAP lookups (daily per monitor)
                                              └─> SES alert emails
```

- **Lambda, batched** — the worker runs once per minute and checks all
  due monitors concurrently, so invocation count stays flat regardless
  of monitor count.
- **DynamoDB single-table** design with a `DUE` GSI for the scheduler
  query and TTL on check history.
- **SES** for transactional alert email.
- **No third-party Python dependencies** — the backend is pure stdlib;
  boto3 (bundled with Lambda) is used only on AWS.

## SSRF protection

A public "check this URL" service is an SSRF cannon if built naively.
`backend/sitepulse/ssrf.py` enforces, on signup **and on every check and
every redirect hop**:

- http/https only; no embedded credentials; ports 80/443 only.
- The hostname is resolved first and **every** resolved IP must be
  globally routable (`ipaddress.is_global`) — private, loopback,
  link-local (including the cloud metadata address 169.254.169.254),
  CGNAT, multicast, reserved and documentation ranges are rejected.
  A mixed public+private DNS answer poisons the whole URL.
- Internal hostnames (`*.local`, `*.internal`, `localhost`, …) rejected.
- **IP pinning** — the checker connects to the validated IP directly and
  uses the hostname only for the Host header and TLS SNI/certificate
  verification, closing the DNS-rebinding TOCTOU gap.
- Redirects are followed manually (max 5), each hop fully re-validated.
- 10-second timeout; response body capped at 64 KB and discarded.
- Per-user monitor limits and check intervals by tier; duplicate URLs
  rejected; exponential backoff while a site is down.

## Alert logic

- Down alert after **2 consecutive failures**; one email on up→down,
  one on down→up; no repeats while down.
- SSL/domain expiry warnings once per threshold (**30/14/7/1 days**)
  per expiry date; a renewal resets the thresholds.
- While down, the check interval backs off exponentially
  (base → 2× → 4× … capped at 60 minutes).
- Domain/RDAP data refreshed at most daily per monitor.

## Local development

No dependencies beyond Python 3. From the repository root:

```bash
python3 backend/local_server.py        # http://127.0.0.1:8000
```

In another terminal, run one check cycle (alert emails print to stdout
in local mode):

```bash
python3 -c "import sys; sys.path.insert(0,'backend'); from sitepulse.worker import run_once; print(run_once())"
```

Local data lives in `sitepulse-local.json` (git-ignored).

## Tests

Stdlib `unittest`, no network access required:

```bash
python3 -m unittest discover -s tests -v
```

39 tests cover the SSRF guard, the checker (including redirect-to-
metadata blocking), the alert state machine, the API, and the public
check endpoint's rate limiting.

## Deployment

The stack is defined as an AWS SAM template in `infra/template.yaml`
(API Gateway HTTP API, two Lambdas, DynamoDB, S3 + CloudFront,
EventBridge Scheduler, SES sending permissions).

```bash
cd infra
sam build
sam deploy --guided   # parameter FromEmail: a verified SES sender identity
```

Then upload the frontend to the created bucket and invalidate
CloudFront:

```bash
aws s3 sync ../frontend s3://<SiteBucketName> --delete
aws cloudfront create-invalidation --distribution-id <id> --paths '/*'
```

Notes for a real deployment:

- SES starts in a sandbox (verified recipients only). Verify your
  sending domain (DKIM/SPF/DMARC) and request production access before
  onboarding real users.
- Route `/api/*` to the HTTP API origin (e.g. a CloudFront behavior) so
  the frontend's relative API calls work same-origin over HTTPS.
- Set a billing budget alert; at MVP scale the running cost is cents
  per month.

## Project layout

```
backend/sitepulse/ssrf.py     SSRF guard (validation + IP pinning inputs)
backend/sitepulse/checker.py  HTTP check, SSL expiry, RDAP domain expiry
backend/sitepulse/alerts.py   alert state machine, tiers, email templates
backend/sitepulse/store.py    LocalStore (JSON) + DynamoStore (single-table)
backend/sitepulse/api.py      JSON API (Lambda + local share the logic)
backend/sitepulse/worker.py   per-minute scheduler worker + SES sending
backend/local_server.py       local dev server (frontend + API)
frontend/                     landing page, check tool, terms, privacy
infra/template.yaml           SAM / CloudFormation stack
tests/                        unittest suite (no network)
```

## Status & roadmap

- ✅ MVP live and validating: signup, scheduled checks, down/recovery
  and expiry alert emails working end to end.
- 🔜 Custom domain + HTTPS everywhere, SES production access.
- 🔜 Magic-link auth and mailbox-ownership verification.
- 🔜 Paid tier checkout.

## License

[MIT](LICENSE)
