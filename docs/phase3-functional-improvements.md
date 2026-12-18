# Phase 3: Functional pipeline improvements

This is the historical Phase 3 design record. See [testing and validation](testing.md) for the subsequent Phase 5 hosted MySQL and Scapy-object test results, and [setup](setup.md) for current commands.

## Database compatibility

The current branch requires the new MySQL 8 schema at `database/schema.sql`. Use the guarded initializer against a **new empty database** as described in the [setup guide](setup.md). Do not execute this against an existing AIMMS deployment: CREATE TABLE IF NOT EXISTS does not migrate older tables. Back up any old database and design a reviewed migration from its actual DDL before transferring records. No live database or existing records have been changed. API startup now checks that the expected columns exist; it does not verify every constraint or grant.

The original `packets` table is no longer used by aggregation; the actual API inserts into `network_events`. New tables are `worker_checkpoints` and `mitigation_previews`. The original mitigation ledger remains a separate, unverified historical view.

## Telemetry

Collectors assign UUIDs and observation timestamps to new events. Retries reuse these identifiers and the database's unique event_id keys prevent duplicate insertion. Legacy clients without event IDs remain accepted, but their retries are not idempotent. Duplicate IDs use first-write-wins; HTTP 201 means accepted, not necessarily newly inserted. Invalid payloads are not retried endlessly.

The SSH agent preserves complete lines, uses bounded retry/backoff and restarts the tail reader if it exits. It timestamps at observation rather than parsing historical syslog timestamps. Network capture supports IPv4 and IPv6 TCP/UDP metadata, optional interface and destination-port filters, packet length and connection-attempt metadata, and a bounded queue with a sender thread. Empty port filters capture all TCP/UDP destination ports on the chosen authorized interface. No payload content is retained. Use only on an authorized network. Aggregation counts bytes only when packet length is supplied; known_byte_packets indicates coverage.

Both collectors still use in-memory delivery state; crashes, shutdown deadlines, permanent API errors, queue overflow or exhausted retry budgets may cause loss. The SSH monitor does not have persistent offsets. Capture/transport throughput and live packet parsing have not been validated in this environment.

## Analysis windows

Detection, profiling and aggregation use fixed UTC minute windows, with a 30-second settling delay. A worker starts at the most recent settled minute on a fresh checkpoint and resumes from its saved checkpoint thereafter, processing at most ten windows per invocation. Checkpoint updates and derived rows are transactional. MySQL advisory locks serialize Node worker cycles across processes; the Python aggregator uses a locked checkpoint row. Events delivered after their window has been processed are retained but not retroactively analyzed. There is no claim of exactly-once collection or full historical backfill.

- Brute-force rule: at least five failed SSH logins per source IP per minute.
- Vertical port-scan rule: at least ten distinct destination ports from a source to a single destination per minute, counting TCP SYN without ACK and UDP datagrams; legacy events with unknown attempt state are excluded. Multiple qualifying destinations produce one source-level incident for that window. This is a heuristic, not definitive intrusion identification.
- Profiles are source-IP-based, learned from active windows only. A 0.2 exponential moving average updates lower-risk observations. Initial thresholds use fallback values; observations matching high-risk rules or spikes do not train the averages. Odd-hour detection uses prior low-volume failed-login hours and flags unfamiliar hours after baseline maturity. It is not a model of legitimate user behavior, and shared/NAT addresses and cold starts are limitations.
- Risk uses a ten-minute evidence lookback. Related brute-force/login-spike and port-scan/port-spike evidence share one maximum contribution per family per minute. Each family is capped at 60 points and odd-hour evidence at 15, yielding a bounded 0–135 heuristic (not a percentage). Thresholds remain 30/60/90. Previously nonzero IPs are recalculated and reset when evidence ages out. If the scorer is offline, stored API results remain snapshots; clients should inspect last_calculated.

## Mitigation lifecycle

The worker only simulates decisions; no operating-system firewall command is present. Candidates require a critical score, recent evidence and a recently calculated score, and must pass the protected-address policy. A simulated record has ACTIVE, EXPIRED or CANCELLED state, an expiry, and its triggering evidence time. No extension while active, a minimum 60-second cooldown, and strictly newer evidence prevent repeat activation on the same evidence. Risk falling or stale score cancels an active preview. The admin unblock endpoint cancels only an active simulation; it never deletes UFW rules. The latest simulation per IP is persisted (not a complete historical transition log).

- GET /api/traffic-summary: read stored minute summaries.
- POST /api/incidents/run-rules: authorized manual rule cycle.
- GET /api/mitigations/previews: list simulated state.
- POST /api/mitigations/unblock/:ip: cancel active simulation (404 when absent).
- POST /api/mitigations/run: returns simulation transitions; 409 on concurrent cycle.

Live UFW ownership, privileged adapter permissions, firewall reconciliation, actual rollback and real-host integration are intentionally deferred. No existing firewall rule has been changed.

## Running and tests

A provisioned database, private collector configuration and installed dependencies are prerequisites. See the [setup guide](setup.md) for installation, scoped configuration and migration guidance. The foreground supervisor `bash integration/start-all.sh` starts the API and Node workers; Ctrl+C stops its own children. Set AIMMS_START_COLLECTORS=1 to include the SSH agent and aggregator when authorized and configured. Launch Scapy separately on the authorized capture host. The supervisor does not request sudo or start capture automatically.

`npm test` runs Node security and functional regression tests; `npm run test:python` runs isolated standard-library Python tests. They exercise fixtures, mocked database calls, local HTTP and deterministic clock values, not a real MySQL instance, Scapy capture or real firewall. Packet metadata extraction uses mock packet layers in this test environment; real Scapy import was blocked by unavailable network-interface permissions. The MySQL schema and real SQL execution still require a clean database validation in Phase 5.
