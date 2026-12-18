# Installation and setup (development / authorized lab)

AIMMS is an experimental security monitoring system. Firewall mitigation remains simulated. Do not deploy on a production network or capture traffic without permission.

## Requirements

- Linux host or isolated VM; Bash 4.3+, GNU tail, curl, Git, and a secure clock synchronized to UTC.
- Node.js 24.x and npm; tested with Node 24.24.0 and npm 11.21.3.
- Python 3.12.x with venv and pip; tested with Python 3.12.16.
- MySQL 8.x (schema initialization and the integrated pipeline were validated with MySQL 8.4 in hosted Phase 5 CI).
- For optional real log collection: authorized read access to the selected SSH authentication log. For network collection: Scapy's packet-capture dependencies (libpcap on Linux) and appropriate capture permissions on the chosen authorized interface. Never run the API or entire supervisor as root.

## 1. Clone and install

Until the draft PR is reviewed and merged, use its branch:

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

Node's lockfile and the pinned Python requirements (including transitive Requests dependencies) are tracked. The exact package artifacts and supported operating systems can differ; this is not a hash-locked Python wheel archive.

## 2. Configure a private environment file

```bash
umask 077
cp -n .env.example .env
chmod 600 .env
```

Edit `.env` privately. Replace all placeholders. Generate three independent tokens by running `openssl rand -hex 32` separately for each role (agent, analyst, administrator). Do not put tokens in command history, URLs, public issues, logs or Git. Use a distinct rotated MySQL password.

Node and Python load only service-relevant keys from the private file, without executing it as shell code. Exported variables take precedence. Set AIMMS_ENV_FILE to an absolute path or a path relative to the repository root to select a different file. File permissions must be private on Unix. Keep values literal; do not depend on variable interpolation, escaping differences or shell expressions. Default dotenv location is the repository root, regardless of working directory.

| Variable | Purpose / default |
| --- | --- |
| DB_HOST, DB_PORT, DB_NAME | MySQL host, port (3306), database name |
| DB_USER, DB_PASSWORD | Restricted runtime DB account; root and example passwords rejected |
| DB_SSL_CA | CA file required for a non-loopback DB host; hostname verification enabled |
| DB_SERVER_PUBLIC_KEY | Optional Node.js trusted MySQL RSA public key for loopback authentication; obtain it securely from the server administrator |
| AIMMS_AGENT_TOKEN | Ingestion role |
| AIMMS_ANALYST_TOKEN | Read-only API role |
| AIMMS_ADMIN_TOKEN | Administrative API role |
| AIMMS_BIND_HOST, AIMMS_PORT | Loopback only (127.0.0.1 or ::1), port 3000 |
| AIMMS_API_BASE | Collector base URL; HTTPS required for remote collectors |
| AIMMS_AUTH_LOG | SSH log path, default /var/log/auth.log |
| AIMMS_IGNORED_IPS | Comma-separated excluded source addresses |
| AIMMS_MONITORED_PORTS | Comma-separated ports; empty means all TCP/UDP destination ports |
| AIMMS_CAPTURE_INTERFACE | Authorized sensor interface |
| AIMMS_MITIGATION_MODE | dry-run only |
| AIMMS_BLOCK_THRESHOLD | Minimum 90 points |
| AIMMS_TEMP_BAN_SECONDS | 1–300 seconds |
| AIMMS_PROTECTED_IPS | Additional protected addresses/CIDRs |
| AIMMS_START_COLLECTORS | 0 by default; 1 opts into local SSH agent and aggregator |
| AIMMS_PYTHON | Python executable; defaults to repository .venv/bin/python if available |
| AIMMS_AGENT_ENV_FILE, AIMMS_AGGREGATOR_ENV_FILE | Optional role-specific private files used by supervisor |

If you change the API port/bind address, change AIMMS_API_BASE accordingly. Remote collectors need an independently configured trusted TLS reverse proxy. No TLS proxy is provisioned here.

For a multi-service deployment, run services under separate non-root OS accounts using private role-specific config files, not the shared developer supervisor. Give the collector only its agent token and URL; the aggregator only its database credentials. Environment files are access controls only if OS permissions actually isolate service identities. Do not export privileged credentials into a parent process supervising untrusted children.

## 3. Initialize a NEW empty database

Do not run the following against a populated or legacy database. The script refuses any non-empty schema and requires the exact database name as confirmation. A privileged DBA should create a new database and two distinct users (initializer and runtime) using secure interactive authentication. Example database name: `aimms_lab`. Adapt account host restrictions and privileges to the actual deployment. Never use root for normal runtime.

For a local lab, an administrator may provision the following using MySQL 8's random-password mechanism. Save the generated credentials privately; do not publish the SQL output.

```sql
CREATE DATABASE aimms_lab CHARACTER SET utf8mb4;
CREATE USER 'aimms_initializer'@'localhost' IDENTIFIED BY RANDOM PASSWORD;
GRANT SELECT, INSERT, UPDATE, CREATE, INDEX ON aimms_lab.* TO 'aimms_initializer'@'localhost';
CREATE USER 'aimms_app'@'localhost' IDENTIFIED BY RANDOM PASSWORD;
GRANT SELECT, INSERT, UPDATE ON aimms_lab.* TO 'aimms_app'@'localhost';
```

Use `DB_NAME=aimms_lab`, `DB_USER=aimms_app`, and the restricted account password in the private runtime file. Give the initializer credentials only to the one-time initialization process; do not put them in the runtime dotenv file.

```bash
(
  export DB_INIT_USER=aimms_initializer
  read -r -s -p "Initializer DB password: " DB_INIT_PASSWORD
  printf '\n'
  export DB_INIT_PASSWORD
  export AIMMS_CONFIRM_EMPTY_DATABASE=aimms_lab
  npm run db:init
)
```

The initializer verifies the selected database, acquires a named lock, checks that no tables or views exist, applies the local schema, and verifies version 1. The operator must independently ensure no other schema-changing process is running. MySQL DDL is not fully transactional; a failed initialization may leave a partial schema in the new empty database. Do not rerun over partial tables or drop a database automatically. Inspect with the DBA and use a new empty schema if needed. The script never creates or drops databases or users.

After successful initialization, the DBA may revoke/delete the temporary initializer account; runtime requires only scoped SELECT, INSERT, UPDATE. For a separate aggregation account, restrict it to SELECT on network_events and worker_checkpoints, INSERT/UPDATE on traffic_summary and worker_checkpoints. A remote database connection requires certificate identity verification configured through DB_SSL_CA. Recent mysql2 versions reject unauthenticated RSA key retrieval during full MySQL authentication. For local connections without TLS, provide the server public authentication key via DB_SERVER_PUBLIC_KEY, obtained out of band from the DBA (not the private key). This pins password encryption only; it does not encrypt SQL traffic. Prefer verified TLS for encrypted connections. The Python connector is configured independently with DB_SSL_CA.

### Legacy database / migrations

No legacy DDL or live data has been provided, so a safe in-place data migration cannot be generated. Make an authorized verified backup, capture actual table/index metadata and grants, deploy version 1 into a new empty schema, review transformations for missing event IDs and window fields, test copy/validation against the backup, and only then switch the application. Preserve original data and historical mitigation records. Do not apply schema.sql directly to a populated database or remove historical tables to force compatibility.

The API refuses to start without the version marker and required columns. A future migration should add a sequential versioned SQL file, verify preconditions, backup and test rollback. Version 1 initialization and actual SQL behavior are exercised by the disposable MySQL CI job; check the recorded run for actual results.

## 4. Check configuration and run

```bash
npm run config:check
npm run start:all
```

The configuration check is offline: it validates required values and the dry-run policy, not database availability. The supervisor verifies the running API, starts Node workers and exits if a child exits. Ctrl+C stops its own children. Worker logs are written to a private logs directory. No capture is started by default.

For a separately authorized local lab, set AIMMS_START_COLLECTORS=1 if you want the supervisor to start the SSH log monitor and aggregator. Or launch separately from the repo:

```bash
npm start
# Separate terminals with correctly scoped configuration:
node agent/log_monitor.js
.venv/bin/python -m aggregation.aggregator
# Only on the authorized capture host with required capture permissions:
.venv/bin/python -m sniffer.sniffer
```

Start the remaining Node workers via the supervisor, not both npm start and the supervisor on the same port. The sensor never needs an admin API token. Live firewall commands and actual blocking are disabled.

## 5. Test without touching a database or firewall

```bash
source .venv/bin/activate
npm run test:all
bash -n integration/start-all.sh
```

This runs security, functional and setup tests using mock DB operations, local HTTP, synthetic packets and deterministic clocks. It does not execute real DDL, open a live capture socket, run external attack utilities or modify firewall rules. The CI workflow repeats these tests and includes a separate disposable MySQL integration job. CI execution is distinct from the verified local test run. See [testing and validation](testing.md) for scope, commands and limitations.

See [Phase 3 functional improvements](phase3-functional-improvements.md) for algorithms and limitations, and [security hardening](security-hardening.md) for the preceding security review.
