# Phase 2 security hardening (review branch)

Updated behavior after Phase 3 is documented in [Phase 3 functional improvements](phase3-functional-improvements.md). Current install and configuration instructions are in the [setup guide](setup.md). The original phase description below records the Phase 2 state.

## Setup changes

Create a private, permission-restricted root `.env` from `.env.example`. Generate three independent role tokens (for example, run `openssl rand -hex 32` independently three times and store the outputs privately). Never commit the resulting file or tokens. Example values deliberately do not work. Rotate the previously committed MySQL password before use; historical copies remain in Git history.

Node modules load the root `.env`; Python collectors and aggregation read exported environment variables. Supply variables through your private service environment or your local shell, not command-line arguments or committed scripts. Use a separate minimally privileged database account with only the grants needed by the corresponding component. No database grant or credential rotation is performed by this branch. Remote databases require a trusted CA via `DB_SSL_CA`; deploy only through a trusted TLS reverse proxy for remote API collectors. Default API binding is loopback. No TLS proxy configuration is provided.

| Role | Allowed API operations |
| --- | --- |
| Agent | POST /event and POST /api/network-event |
| Analyst | GET /api/* |
| Admin | GET /api/* and administrative POST routes |
| Unauthenticated | GET / (liveness only) |

Send the appropriate token in an Authorization: Bearer header. Never put it in URL query strings. Configure trusted reverse-proxy access and separate TLS certificates if using multiple machines. The in-process rate limits are conservative initial defaults, not a distributed quota system; high-volume ingestion needs tuning and reliable buffering in Phase 3.

## Firewall safety gate

This branch intentionally implements mitigation decisions as a dry-run only. It **does not execute firewall commands or create real block/unblock ledger entries**. The admin mitigation endpoint returns preview decisions; manual unblock returns HTTP 409. The historical active-block endpoint reports a database ledger view, explicitly marked unverified, not actual UFW status. Existing host rules are not modified, including rules left by earlier versions.

Permanent bans and live mode are rejected. Preview policy protects loopback, local interfaces, link-local and other reserved addresses, and configured management IPs/CIDRs. IPv6 mitigation is not supported at this stage. Validate management routes and trusted infrastructure before enabling any future active enforcement. Phase 3 must provide durable ownership, rollback, state reconciliation, fresh evidence and cross-process serialization before live UFW is restored. Do not grant sudo privileges to the API or run it as root.

## Testing

Use Node.js 24 (version tested: 24.24.0). Install with `npm ci --ignore-scripts` then run `npm run test:security`. Tests start a loopback HTTP server using a fake database and synthetic addresses; no real DB, Scapy capture, attack utilities, or firewall operations are required. The legacy live integration script is disabled pending replacement. Python files were syntax checked, not integration tested. Run `npm audit` against current advisory data independently.

## Remaining work

- Rotate/revoke exposed credentials and inspect database grants outside the repository.
- Provision schema/migrations; verify native prepared statements, connection readiness, TLS and real database interactions.
- Validate collector reliability, delivery retries, time windows, detection accuracy, and risk expiration.
- Complete atomic mitigation ownership, safe rollback and reconciliation; restore live enforcement only in a dedicated authorized lab.
- Complete dependency verification for Python, operational and integration testing.
- Add CI, professional README, licensing and security reporting guidance in later phases.

This is an intermediate security hardening revision, not a production-ready or end-to-end validated release.
