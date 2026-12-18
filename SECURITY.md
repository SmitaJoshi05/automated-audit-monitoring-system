# Security policy

AIMMS is a lab/portfolio project, not a production security control. The current review branch uses simulated firewall mitigation only. Live network capture must be explicitly authorized.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting feature if it is enabled for this repository, or contact a maintainer privately. Do not include live credentials, personal telemetry, database dumps, exploit payloads or sensitive network information in public issues. Provide a minimal synthetic reproduction, affected revision, impact and suggested mitigation.

No formal support or response-time SLA is promised. The current review branch is under active development; older revisions may retain known vulnerabilities. Do not treat a successful dependency scan as a security guarantee.

## Secrets and operational safety

- Rotate/revoke the credentials exposed in historical revisions; removing them from source does not invalidate them.
- Use private role-scoped tokens, restricted DB grants and authenticated encrypted transport for remote services.
- Use a new isolated database for validation. Never execute test attacks or firewall operations on unrelated systems.
- Avoid running the API as root; no live firewall enforcement is presently implemented.

Refer to [setup](docs/setup.md) and [known limitations](docs/phase3-functional-improvements.md).
