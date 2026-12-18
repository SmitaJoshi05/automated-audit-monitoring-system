# Testing and validation (Phase 5)

AIMMS is tested as an authorized lab project, not as a production IDS or firewall.

## Offline suite

After following [setup](setup.md), activate the Python environment and run:

```bash
npm run test:all
bash -n integration/start-all.sh
```

Node tests use deterministic fixtures, HTTP on ephemeral loopback ports, in-memory mocks for MySQL, generated per-test role tokens, and simulated mitigation. Python tests exercise bounded delivery, configuration, packet metadata and transaction handling. Actual Scapy objects are constructed and serialized in memory, never sent. On restricted sandboxes Scapy's interface discovery may raise PermissionError: only those three actual-packet tests skip; the mock packet tests still run. CI sets AIMMS_REQUIRE_SCAPY_TESTS=1 to require those tests to run.

## Disposable MySQL integration

The second CI job provisions a new MySQL 8.4 service with a disposable database and a job-scoped fixture account. The job copies only the server RSA public authentication key from its disposable service and pins it for mysql2; it does not enable insecure on-demand key retrieval. It initializes the actual tracked schema; checks initialization refuses a populated database; tests ingestion retries, authentication, invalid batches, benign response traffic, rule/anomaly deduplication, Python aggregation, risk expiration, preview expiration, transaction rollback and lock release. It never runs a real packet capture, scanner or firewall command. The test account has database-scoped DDL privileges for initialization and is **not** evidence of production least-privilege validation.

Manual execution is only for a **new empty disposable** database on 127.0.0.1, named aimms_test, with no project .env present. Provision it yourself and provide scoped credentials using the shell; do not use a real database or existing project credentials. Set DB_HOST, DB_PORT, DB_NAME, DB_USER, DB_PASSWORD, DB_INIT_USER, DB_INIT_PASSWORD, DB_SERVER_PUBLIC_KEY (trusted server RSA public key, if no verified TLS), AIMMS_MYSQL_TEST=1, AIMMS_CONFIRM_EMPTY_DATABASE=aimms_test and AIMMS_MITIGATION_MODE=dry-run. Run:

```bash
npm run test:integration
```

The test leaves its fixtures in the disposable database intentionally; it will refuse to initialize again. The CI service is automatically discarded. No test drops databases or tables. The legacy integration entry point now runs the safe Node regression suite instead of the disabled live-attack script (the original remains in history).

## Local validation record

- Node 24.24.0: 38 tests passed, no failures.
- Python 3.12.16: 13 discovered, 10 passed, three Scapy-object tests skipped because the execution sandbox denies interface discovery.
- npm audit: no known vulnerabilities reported across the installed dependency tree.
- pip-audit: no known vulnerabilities reported for all eight pinned Python dependencies, using the requirements file with dependency resolution disabled (all transitive requirements are pinned).
- pip check: dependency consistency passed.
- Bash syntax check passed.
- MySQL service unavailable in the local environment; use the CI run for hosted integration status. Do not infer results from the presence of a workflow.

Dependency audits are time-bound database lookups, not guarantees of security. These tests do not establish detection accuracy against a representative real-world dataset, live packet collection or firewall effectiveness. Live firewall operations remain disabled. Legacy database migration and production privileges are not validated.

## Hosted validation record

The [Phase 5 workflow run](https://github.com/SmitaJoshi05/automated-audit-monitoring-system/actions/runs/50375738375) on commit 63d6f58 completed successfully. Job logs recorded 38 Node.js regression tests, 13 Python regression tests (no skips) and one disposable MySQL integration scenario: 52 tests passed, none failed. The preceding MySQL integration attempt exposed mysql2's refusal to retrieve an untrusted authentication key; the follow-up pinned the disposable server RSA public key without enabling insecure key retrieval. The corrected hosted job passed.

These are test results for the recorded revision and environment. See the pull request and newer GitHub Actions runs for subsequent results.
