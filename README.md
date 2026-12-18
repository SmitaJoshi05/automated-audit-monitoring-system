# AIMMS — Automated Audit and Monitoring System

**Security event monitoring, heuristic intrusion detection, risk scoring and simulated incident response.**

AIMMS is a modular cybersecurity project that brings SSH authentication events and network packet metadata into a shared MySQL database. Independent analysis workers detect suspicious activity, build source-IP behavioral profiles, calculate time-sensitive risk scores and evaluate whether a temporary mitigation would be appropriate.

**Status:** Authorized-lab / portfolio project. The functional pipeline has passed automated tests, including integration with MySQL 8.4. Firewall enforcement is intentionally disabled: mitigation decisions are previews, not actual network blocks. This is not a production IDS/IPS or a compliance-audit platform.

[Architecture](#system-architecture) · [Quick start](#quick-start) · [API](#api-reference) · [Detection and risk scoring](#detection-and-risk-scoring) · [Testing](#testing-and-validation) · [Security](#security-considerations)

## Problem statement and motivation

Authentication failures and network activity are often monitored separately. Individual events may be benign, but correlated activity can help identify sources deserving investigation. AIMMS demonstrates how to collect and validate telemetry, correlate it over fixed time windows, rank evidence by risk, and design a response workflow that avoids automatically blocking legitimate systems.

The objective is to explore security monitoring, defensive automation, backend security and reproducibility in a controlled lab, using transparent heuristics rather than an opaque machine-learning model.

## Implemented features

- **Host monitoring:** Parse failed SSH password attempts from an authorized authentication log, retry delivery and restart a failed log reader.
- **Network monitoring:** Extract IPv4/IPv6 TCP and UDP metadata using Scapy, with interface and destination-port filters, bounded batching and no retained packet payload.
- **Traffic aggregation:** Store per-source minute summaries for packet count, known bytes and distinct destination ports.
- **Intrusion detection:** Identify high-frequency failed logins and vertical port-scan patterns.
- **Behavioral profiling:** Learn source-IP activity baselines and detect login spikes, port spikes and unfamiliar login hours.
- **Risk scoring:** Correlate evidence, cap related contributions and expire old risk.
- **Simulated response:** Preview temporary IPv4 mitigation, protect trusted IPs and manage preview expiry/cancellation without issuing firewall commands.
- **Secured REST API:** Separate ingestion, analyst and administrator roles, input validation, request bounds and parameterized database interactions.
- **Persistence and recovery:** UUID-based ingestion deduplication, transactional analysis checkpoints, schema initialization and serialized worker cycles.
- **Reproducible testing:** Locked dependencies, automated regression tests and a disposable MySQL integration job.

## Technology stack

| Layer | Technology |
| --- | --- |
| API, workers and log agent | JavaScript, Node.js 24, Express, Axios |
| Packet metadata and aggregation | Python 3.12, Scapy, Requests |
| Database | MySQL 8.x, mysql2, mysql-connector-python |
| Configuration | dotenv, python-dotenv |
| Local operation | Linux, Bash, GNU tail |
| Testing and CI | Node.js test runner, Python unittest, GitHub Actions |

## System architecture

```mermaid
flowchart TD
    subgraph Sources["Authorized telemetry sources"]
        SSH["SSH authentication log"] --> Agent["Node.js log agent"]
        Net["TCP / UDP traffic"] --> Sensor["Scapy sensor"]
    end
    Agent -->|"POST /event"| API["Express REST API: role checks and validation"]
    Sensor -->|"POST /api/network-event"| API
    API -->|"Validated events"| DB[("MySQL")]
    DB -->|"Authentication and network events"| Rules["Rule engine"]
    DB -->|"Activity windows and prior profiles"| Profile["Behavioral profiler"]
    DB -->|"Network events"| Agg["Python traffic aggregator"]
    Rules -->|"Incidents"| DB
    Profile -->|"Profiles and anomalies"| DB
    Agg -->|"Traffic summaries"| DB
    DB -->|"Recent incidents and anomalies"| Risk["Weighted risk scorer"]
    Risk -->|"Risk snapshots"| DB
    DB -->|"Risk and active previews"| Mitigation["Mitigation policy and lifecycle"]
    Mitigation -->|"Dry-run preview state only"| DB
    DB -->|"Read models"| API
    Analyst["Analyst / administrator"] <-->|"Authenticated reads and admin actions"| API
```

Workers communicate through MySQL, not direct calls between detectors and the risk scorer. They can be started together with the foreground supervisor. The aggregator and SSH agent require explicit opt-in in that supervisor; the packet sensor is started independently. Traffic summaries are queryable via the API but are not a direct input to the risk formula.

## Project structure

```text
automated-audit-monitoring-system/
├── agent/                  # SSH log monitor and delivery
├── sniffer/                # Scapy metadata sensor and batch queue
├── aggregation/            # Python traffic aggregation worker
├── backend/                # Express server, ingestion and incident routes
├── detection/              # Rule engine
├── behavioral-profiling/   # Activity profiles, anomalies and routes
├── risk-scoring/           # Evidence scoring and risk routes
├── mitigation/             # Dry-run policy, lifecycle and routes
├── database/               # Connection pool and MySQL schema v1
├── config/                 # Scoped Node.js and Python configuration
├── security/               # API authentication, validation and collector settings
├── workers/                # Shared analysis windows and polling
├── scripts/                # Configuration check and database initializer
├── integration/            # Supervisor and isolated integration tests
├── tests/                  # Node.js and Python regression tests
├── docs/                   # Setup, testing and phase-specific notes
├── .github/workflows/      # Automated regression and integration CI
├── .env.example            # Non-secret configuration template
├── .nvmrc                  # Node.js version
├── .python-version         # Python version
├── package.json
├── package-lock.json
├── requirements.txt
├── SECURITY.md
└── README.md
```

### Module responsibilities

| Module | Entry point | Output |
| --- | --- | --- |
| Authentication collector | `agent/log_monitor.js` | Validated failed-login events |
| Network collector | `sniffer/sniffer.py` | TCP/UDP metadata batches |
| API | `backend/server.js` | Authorized ingestion, reads and manual analysis cycles |
| Rule engine | `detection/rule_engine.js` | Deduplicated incidents |
| Profiler | `behavioral-profiling/behavioralProfiler.js` | Profiles and anomalies |
| Aggregator | `aggregation/aggregator.py` | Per-source traffic summaries |
| Risk scorer | `risk-scoring/riskScorer.js` | Current per-source risk snapshots |
| Mitigation | `mitigation/mitigationEngine.js`, `mitigation/policy.js` | Simulated mitigation states |
| Shared storage and windows | `database/db.js`, `workers/windows.js` | Transactions, worker coordination and checkpoints |

## Quick start

### Prerequisites

- An authorized Linux host or isolated VM; Git, Bash 4.3+, GNU tail, curl and OpenSSL.
- Node.js 24.x with npm and Python 3.12 with venv/pip.
- MySQL 8.x (8.4 used for hosted integration validation).
- Only for optional live telemetry: authorized SSH log read access, or Scapy capture permissions and Linux packet-capture dependencies such as libpcap.
- A synchronized system clock. Do not run the API or entire supervisor as root.

### 1. Install dependencies

During review, switch to the hardening branch. Once the changes are merged, use the reviewed default branch instead.

```bash
git clone https://github.com/SmitaJoshi05/automated-audit-monitoring-system.git
cd automated-audit-monitoring-system
git switch refactor/aimms-security-hardening

npm ci --ignore-scripts
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip check
```

### 2. Configure the environment

```bash
umask 077
cp -n .env.example .env
chmod 600 .env
```

Edit the private file. Generate three distinct role tokens using `openssl rand -hex 32` separately for each role. Store the outputs privately and replace the database password placeholder with a newly provisioned or rotated password. Never commit credentials, reuse historical passwords or place tokens in URLs.

Example configuration (placeholders are deliberately invalid until replaced):

```dotenv
AIMMS_AGENT_TOKEN=replace_with_random_agent_token
AIMMS_ANALYST_TOKEN=replace_with_random_analyst_token
AIMMS_ADMIN_TOKEN=replace_with_random_admin_token
AIMMS_BIND_HOST=127.0.0.1
AIMMS_PORT=3000
AIMMS_API_BASE=http://127.0.0.1:3000
DB_HOST=127.0.0.1
DB_PORT=3306
DB_NAME=aimms_lab
DB_USER=aimms_app
DB_PASSWORD=replace_with_rotated_password
AIMMS_MITIGATION_MODE=dry-run
AIMMS_BLOCK_THRESHOLD=90
AIMMS_TEMP_BAN_SECONDS=300
AIMMS_START_COLLECTORS=0
```

| Configuration | Purpose / default |
| --- | --- |
| `AIMMS_ENV_FILE` | Optional private environment file; root `.env` is default. Exported variables take precedence. |
| `AIMMS_AGENT_TOKEN`, `AIMMS_ANALYST_TOKEN`, `AIMMS_ADMIN_TOKEN` | Independent role credentials |
| `AIMMS_BIND_HOST`, `AIMMS_PORT`, `AIMMS_API_BASE` | Loopback API address and collector URL; remote collectors require HTTPS |
| `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD` | Restricted MySQL connection settings |
| `DB_SSL_CA` | Trusted CA required for remote MySQL, with certificate identity verification |
| `DB_SERVER_PUBLIC_KEY` | Trusted RSA public authentication key for Node.js MySQL on loopback when not using verified TLS; not a private key |
| `DB_INIT_USER`, `DB_INIT_PASSWORD`, `AIMMS_CONFIRM_EMPTY_DATABASE` | One-time initializer identity, password and explicit target confirmation; supplied separately |
| `AIMMS_AUTH_LOG` | SSH log path, default `/var/log/auth.log` |
| `AIMMS_IGNORED_IPS`, `AIMMS_MONITORED_PORTS`, `AIMMS_CAPTURE_INTERFACE` | Optional source exclusions, destination-port list and authorized interface; empty ports means all TCP/UDP ports |
| `AIMMS_MITIGATION_MODE`, `AIMMS_BLOCK_THRESHOLD`, `AIMMS_TEMP_BAN_SECONDS` | Dry-run only; minimum score 90, preview duration 1–300 seconds |
| `AIMMS_PROTECTED_IPS` | Additional trusted IP addresses/CIDRs, such as gateways and management hosts |
| `AIMMS_START_COLLECTORS`, `AIMMS_PYTHON` | Opt-in SSH/aggregation workers and Python executable |
| `AIMMS_AGENT_ENV_FILE`, `AIMMS_AGGREGATOR_ENV_FILE` | Optional private files for scoped collector settings |

See [the complete setup guide](docs/setup.md) for TLS, RSA key pinning, scopes and service isolation. RSA authentication key pinning does not encrypt SQL traffic; use verified TLS when encryption is required.

### 3. Initialize a new database

AIMMS ships [schema version 1](database/schema.sql). Have a DBA create a **new empty** database and separate initializer/runtime accounts as described in the [database setup guide](docs/setup.md#3-initialize-a-new-empty-database). The runtime account needs scoped SELECT, INSERT and UPDATE permissions, never root. Use the same database name in your private configuration.

For a freshly provisioned `aimms_lab`:

```bash
(
  export DB_INIT_USER=aimms_initializer
  read -r -s -p "Initializer DB password: " DB_INIT_PASSWORD
  printf '\n'
  export DB_INIT_PASSWORD
  export AIMMS_CONFIRM_EMPTY_DATABASE=aimms_lab
  npm run db:init
)
npm run config:check
```

The initializer verifies the selected database, acquires an advisory lock, refuses non-empty databases and records the schema version. It does not create/drop databases or users. Do not point it at a legacy deployment: migration requires a separate backup and reviewed schema transformation. MySQL DDL is not fully transactional, so failed initialization may leave partial tables in the new database.

### 4. Run the monitoring pipeline

```bash
npm run start:all
```

This starts the API, rule engine, profiler, scorer and dry-run mitigation worker. Ctrl+C stops the supervisor's children. To run the API only, use `npm start` instead.

Optional authorized collection: either configure `AIMMS_START_COLLECTORS=1` before starting the supervisor (SSH agent and aggregator), or launch these components separately using their scoped environments:

```bash
node agent/log_monitor.js
python -m aggregation.aggregator
# On an explicitly authorized sensor host with capture permissions:
python -m sniffer.sniffer
```

Run each in a separate terminal as appropriate. Do not launch duplicate instances of the API or collectors. Scapy does not start automatically.

With defaults, check the API's public liveness endpoint:

```bash
curl --fail http://127.0.0.1:3000/
```

## API reference

The API uses JSON for ingestion and protected routes. Except for the liveness route, requests require an `Authorization: Bearer` header containing the configured role token. The API listens on loopback by default and does not provide a built-in TLS reverse proxy.

| Role | Allowed operations |
| --- | --- |
| Agent | Ingest authentication and network events only |
| Analyst | Read API resources |
| Administrator | Read API resources and trigger administrative cycles/cancel previews |
| No token | GET / only |

### Endpoints

| Method | Path | Role | Purpose |
| --- | --- | --- | --- |
| GET | `/` | Public | Liveness text |
| POST | `/event` | Agent | Submit one failed-login event |
| POST | `/api/network-event` | Agent | Submit a batch of 1–200 network events |
| GET | `/api/network-events/recent` | Analyst / Admin | Latest 100 network events |
| GET | `/api/traffic-summary` | Analyst / Admin | Latest 200 traffic summaries |
| GET | `/api/incidents?limit=50` | Analyst / Admin | Detected incidents |
| POST | `/api/incidents/run-rules` | Admin | Run rule cycle |
| GET | `/api/profiles` | Analyst / Admin | Source-IP profiles |
| GET | `/api/profiles/:ip` | Analyst / Admin | Profile for one source IP |
| GET | `/api/anomalies?type=LOGIN_SPIKE&limit=50` | Analyst / Admin | Filter anomalies |
| POST | `/api/profiler/run` | Admin | Run profiler cycle |
| GET | `/api/risk-scores?level=HIGH` | Analyst / Admin | Filter risk snapshots |
| GET | `/api/risk-scores/:ip` | Analyst / Admin | Score, weights and thresholds for one IP |
| GET | `/api/risk-scores/summary/counts` | Analyst / Admin | Counts by risk level |
| POST | `/api/risk-scores/recalculate` | Admin | Recalculate risk |
| GET | `/api/mitigations/config` | Analyst / Admin | Current dry-run policy |
| GET | `/api/mitigations/previews` | Analyst / Admin | Persisted simulated states |
| POST | `/api/mitigations/run` | Admin | Evaluate mitigation previews |
| POST | `/api/mitigations/unblock/:ip` | Admin | Cancel an active simulation only |
| GET | `/api/mitigations?limit=50` | Analyst / Admin | Historical mitigation ledger |
| GET | `/api/mitigations/active` | Analyst / Admin | Unverified historical ledger view, not actual firewall state |

Query parameters are optional. Where supported, `limit` is an integer from 1 to 200 (default 50); anomaly types are LOGIN_SPIKE, PORT_SPIKE or ODD_HOUR; risk levels are LOW, MEDIUM, HIGH or CRITICAL. The historical mitigation ledger accepts a filter `action` of BLOCK, UNBLOCK or WHITELIST_SKIP. The active ledger response carries `X-AIMMS-Firewall-State: unverified-ledger`.

### Example payloads

For `POST /event`, a synthetic lab fixture (not a captured log):

```json
{
  "event_type": "failed_login",
  "source_ip": "192.0.2.10",
  "username": "lab-user",
  "message": "SSH authentication failed"
}
```

For `POST /api/network-event`:

```json
{
  "events": [
    {
      "source_ip": "192.0.2.10",
      "dest_ip": "192.0.2.20",
      "port": 443,
      "protocol": "TCP",
      "packet_length": 40,
      "connection_attempt": true
    }
  ]
}
```

For reliable ingestion, send a unique UUID as `event_id` and a UTC `timestamp` (YYYY-MM-DD HH:mm:ss or ISO-formatted UTC seconds). Both are optional: the server supplies defaults when absent, but retried events without a stable UUID can be duplicated. Explicit timestamps must be no older than 24 hours or more than 60 seconds in the future. Packet length (1–65535) and connection-attempt metadata are optional; missing values are unknown, not zero. A rejected batch is not partially inserted.

Read results with an analyst token, entered privately (default lab URL):

```bash
read -r -s -p "Analyst token: " TOKEN
printf '\n'
printf 'Authorization: Bearer %s\n' "$TOKEN" |
  curl --fail --silent --show-error --header @- 'http://127.0.0.1:3000/api/risk-scores'
unset TOKEN
```

Common statuses: 200 for successful reads/actions; 201 for accepted ingestion (including duplicate UUIDs); 400 invalid input; 401 missing/invalid token; 403 insufficient permission; 404 absent resource/preview; 409 worker busy; 413 oversized JSON; 429 rate limit; 500 sanitized server/database failure.

## Detection and risk scoring

### Analysis windows

Rules, profiling and traffic aggregation use fixed UTC minute windows with a 30-second settling delay. Workers process up to ten windows per cycle and advance checkpoints only with committed work. Incidents and anomalies use stable source/type/window keys. A fresh worker starts at the latest settled window, not at the beginning of stored history.

### Rule-based detection

| Rule | Threshold within one minute |
| --- | --- |
| BRUTE_FORCE | At least five failed SSH logins from one source IP |
| PORT_SCAN | At least ten distinct destination ports from one source to one destination IP |

Port scanning counts TCP SYN without ACK and UDP datagrams; TCP responses and unknown attempt state do not count. One source-level incident is recorded per rule/window even if multiple destinations qualify. These rules are heuristics, not proof of an attack.

### Behavioral profiling

A source IP's active windows form separate failed-login and network-port baselines. After three accepted observations per metric, the baseline uses an exponential moving average:

`new average = previous average + 0.2 × (observation − previous average)`

Initial observations use fallback baselines of two failed logins and five distinct destination ports, respectively, and mature baselines have a floor of one. A spike is strictly greater than three times its baseline. Spike and high-frequency rule-level observations do not update the numeric baseline. Odd-hour anomalies flag unfamiliar UTC failed-login hours once the login baseline is mature.

The algorithm is statistical and rule-based; it does not train a machine learning model or identify individual users behind shared IP addresses.

### Weighted evidence

| Evidence | Weight |
| --- | ---: |
| BRUTE_FORCE | 20 |
| PORT_SCAN | 20 |
| LOGIN_SPIKE | 25 |
| PORT_SPIKE | 25 |
| ODD_HOUR | 15 |

For each source IP, the scorer examines the last ten minutes of incident/anomaly evidence. Correlated login evidence shares the maximum contribution per minute; network evidence is treated similarly. Login and network families are each capped at 60 points, odd-hour evidence at 15, for a total of **0–135 points** (not a percentage or a calibrated probability).

For example, one window with BRUTE_FORCE and LOGIN_SPIKE contributes 25 login points, not 45. If PORT_SCAN also appears in that window, the total is 45 points (MEDIUM). Evidence aging out causes recalculation, including resetting previously nonzero scores to zero.

| Risk level | Score |
| --- | ---: |
| LOW | 0–29 |
| MEDIUM | 30–59 |
| HIGH | 60–89 |
| CRITICAL | 90–135 |

Scores are persisted snapshots; consumers should inspect `last_calculated` for freshness.

## Mitigation workflow

1. Identify sources with a score at or above the configured threshold (default 90).
2. Require evidence no older than five minutes and a score calculated within the last minute; future timestamps are rejected.
3. Reject unsupported IPv6 mitigation addresses and protected IPv4 addresses, including loopback, local interfaces, reserved ranges in the policy and configured management CIDRs.
4. Persist an ACTIVE dry-run preview with a bounded expiry (default 300 seconds). No operating-system command is executed.
5. Transition to EXPIRED at expiry, or CANCELLED when the source becomes ineligible or an administrator cancels it.
6. Do not extend an active preview or reactivate against the same evidence. Enforce a minimum 60-second cooldown and require strictly newer evidence.

The historical `mitigations` ledger is separate from `mitigation_previews`. The latter stores the latest state per IP, not a complete transition history. This version does not install, remove or verify UFW rules. Live enforcement and real firewall rollback are future work.

## Testing and validation

Run the offline suite with the Python virtual environment activated:

```bash
npm run test:all
bash -n integration/start-all.sh
```

Individual suites: `npm run test:security`, `npm run test:functional`, `npm run test:setup`, `npm run test:python`.

The [CI workflow](.github/workflows/ci.yml) also starts an isolated MySQL 8.4 service and runs `npm run test:integration`. That scenario exercises schema initialization, authenticated ingestion, replay deduplication, rule/profiler cycles, Python aggregation, risk expiration, simulated mitigation and transaction recovery. The integration test requires explicit opt-in and a new empty disposable loopback database. See [the testing guide](docs/testing.md) before running it manually.

### Verified test results

Recorded [Phase 5 GitHub Actions run](https://github.com/SmitaJoshi05/automated-audit-monitoring-system/actions/runs/50375738375), on commit [63d6f58](https://github.com/SmitaJoshi05/automated-audit-monitoring-system/commit/63d6f58b3f17b1e3f4e96b30fe08a5f5117e041a):

| Suite | Result |
| --- | --- |
| Node.js regression | 38 passed |
| Python regression | 13 passed (including in-memory Scapy packet tests) |
| Disposable MySQL end-to-end scenario | 1 passed |
| Total hosted tests | **52 passed, 0 failed** |

The local execution environment passed 38 Node.js and 10 Python regression tests; three Scapy tests were skipped locally due to denied interface discovery, then passed in hosted CI. At the Phase 5 audit, npm audit and pip-audit reported zero known vulnerabilities in the checked dependency sets; pip check and Bash syntax validation passed. Dependency audit results are time-bound, not security guarantees.

Automated tests use synthetic addresses/events, in-memory packets and simulated mitigation. No live packet capture, external attack tools, production telemetry or real firewall changes are involved.

## Automated security maintenance

The review branch includes [dependency update configuration](.github/dependabot.yml) and an [automated security workflow](.github/workflows/security.yml) for npm and Python dependency audits and CodeQL analysis of JavaScript and Python. Scheduled checks and Dependabot version updates are intended for the default branch after merge. A successful workflow is not proof that all security alerts are resolved. See the [maintenance and release plan](docs/github-maintenance.md) for repository settings, alert triage and release criteria.

## Security considerations

- Use role-specific bearer tokens with distinct high-entropy values. Tokens are compared through SHA-256 digests and timing-safe comparisons; this is not a multi-user identity or token-rotation service.
- API inputs are validated, queries use bound values, request bodies are limited to 256 KB, and in-process request quotas limit abuse. These are defense-in-depth controls, not a guarantee against all attacks.
- Scope collectors and workers to the minimum necessary OS, API and DB privileges. Use separate private environment files and identities outside the shared local developer supervisor.
- Remote MySQL requires verified TLS; remote API collection requires an independently configured HTTPS reverse proxy. Do not expose the loopback API directly to the internet.
- Packet payloads are not retained by the sensor; IP addresses and authentication metadata remain sensitive. Keep records/logs restricted and define retention before real deployment.
- Historical revisions contained exposed database credentials. Treat them as compromised, revoke/rotate them with the database administrator, update authorized deployments and review access logs. Removing a credential from the current code does not remove it from Git history.
- The mitigation system is dry-run only. Do not treat historical ledger entries as proof of current firewall state.
- Report vulnerabilities privately using [SECURITY.md](SECURITY.md).

## Known limitations

- Actual live SSH log collection, live packet capture and capture throughput have not been end-to-end validated; the test suite exercises the parser, metadata objects and synthetic ingestion.
- Delivery queues and SSH tail offsets are not durable. Late events can be stored after their minute is processed without triggering retroactive analysis.
- Thresholds are heuristics; NAT/shared IPs, cold starts, legitimate high-volume activity and non-vertical scans can produce missed detections or false positives. No benchmarked detection accuracy is claimed.
- No real firewall enforcement, rule reconciliation, live rollback or IPv6 mitigation; no complete preview transition audit trail.
- No validated migration from a populated legacy schema, production least-privilege deployment, high-availability setup, large-scale load benchmark or production-grade retention policy.
- Static role tokens and process-local limits are appropriate only for the intended lab use; distributed quotas, per-identity authentication and rotation require further design.

## Future enhancements

These are **proposed**, not implemented:

- Durable collector queues, persistent log checkpoints and late-event replay.
- Detection evaluation with labeled datasets, measured precision/recall, and calibrated thresholds.
- More detection rules and source/destination-aware profiles.
- A separately privileged firewall adapter with explicit rule ownership, allowlisting, reconciliation, verified rollback and isolated lab testing.
- A complete mitigation audit trail, scoped operational identities and retention controls.
- Reviewed legacy migrations, operational metrics and a read-only analyst dashboard.

## Documentation

- [Installation and configuration](docs/setup.md)
- [Testing and validation](docs/testing.md)
- [Security hardening (Phase 2)](docs/security-hardening.md)
- [Functional design (Phase 3)](docs/phase3-functional-improvements.md)
- [Security policy](SECURITY.md)
- [GitHub maintenance and release plan](docs/github-maintenance.md)
- [Final verification and merge review](docs/final-review.md)

## Author and contributors

Originally developed by **Smita Joshi** ([SmitaJoshi05](https://github.com/SmitaJoshi05)), who maintains this standalone repository. The existing Git history is preserved.

Historical commit authors visible on the original default branch include [SmitaJoshi05](https://github.com/SmitaJoshi05), [SomeName0](https://github.com/SomeName0) (commit author name: Upanshu Pandey), [covid19gst](https://github.com/covid19gst) and [upanshuu13](https://github.com/upanshuu13). See the [original commit history](https://github.com/SmitaJoshi05/automated-audit-monitoring-system/commits/e0206ab052e162415fcdc34c3b48bfd037a3e87b/) for attribution. These are recorded identities, not asserted component ownership or distinct real-world persons.

## License

No license has been declared in this repository. Public visibility does not itself grant an open-source license. Licensing is pending confirmation of ownership and relevant contributor permissions.
