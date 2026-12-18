# GitHub maintenance and release plan

AIMMS is a public, authorized-lab security monitoring project. This plan applies to the reviewed branch and becomes the default-branch maintenance process only after the draft pull request is approved and merged.

## Repository presentation

Recommended description after merge:

> Cybersecurity monitoring lab with SSH and network telemetry, rule-based intrusion detection, behavioral profiling, weighted risk scoring, and simulated incident response.

The existing 12 topics are accurate and relevant: anomaly-detection, cybersecurity, incident-response, intrusion-detection, mysql, network-security, nodejs, python, risk-scoring, scapy, security-automation, security-monitoring. Keep them; optionally add expressjs, devsecops, security-testing and github-actions. Avoid claims of AI, production IPS or active UFW enforcement.

## Automated checks

- Existing isolated CI: Node.js and Python regression suites plus disposable MySQL integration. No live capture, external attack tools or actual firewall rules.
- Security workflow: on pull requests to main, main pushes, weekly Monday 04:26 UTC, or manual dispatch. npm audit reports all findings and fails on moderate or higher; pip-audit checks the eight pinned Python dependencies and fails for known vulnerabilities or strict audit collection errors. These are advisory lookups, not exhaustive security guarantees.
- CodeQL advanced setup: separate JavaScript/TypeScript and Python analyses, with build mode none and default security queries. Only the CodeQL job receives security-events write access to upload results. All third-party action references use immutable commit SHAs. A successful scan means analysis completed, not that there are no alerts; inspect and triage alerts before release.
- Dependabot: weekly version-update checks for npm, pip and GitHub Actions, limited to two open version-update PRs per ecosystem. Review the diffs, lockfiles and tests; do not automatically merge proposed updates. Version-update configuration activates on the default branch after merge. Security updates/alerts have separate repository settings.

No deployment workflow is configured: a public lab demonstration is not an authorization to deploy network monitoring or firewall changes.

## Repository administrator checklist

The GitHub connector does not expose administrative setting mutations. Verify the following in repository Settings / Security and quality (labels may change):

1. Enable the dependency graph, Dependabot alerts and Dependabot security updates if disabled.
2. Confirm secret scanning and push protection are enabled. Inspect historical alerts privately. Existing exposed database credentials must be revoked or rotated independently; supported secret patterns are not exhaustive.
3. Use the supplied CodeQL advanced workflow rather than enabling overlapping default CodeQL setup. Once on main, inspect code scanning results and review genuine findings. A passing workflow alone does not guarantee a clean alert list.
4. Enable private vulnerability reporting if available. Review the reporting process in SECURITY.md; avoid publishing sensitive telemetry.
5. After the first reviewed merge and successful main CI, create a ruleset targeting main: require a pull request and the regression, mysql-integration, dependency audit and both CodeQL job checks (use their exact names shown in GitHub). Block force pushes and deletion. Review the effect before enforcement; keep merge commits permitted to preserve history. If there is an independent collaborator, consider requiring their approval. Do not require self-approval from a sole maintainer or a check that has not run.
6. Keep Actions permissions read-only by default, except narrowly scoped job-specific permissions. Do not add production credentials to CI.

## Licensing

No license has been declared. Public visibility alone is not a permission to redistribute code. A permissive MIT license is a reasonable option for a portfolio project if all necessary rights and contributor permissions are confirmed. Apache-2.0 is another permissive option with an explicit patent grant and additional notice obligations. Decide deliberately; do not add a license in the absence of confirmed rights. This plan does not change repository licensing or visibility.

## First release

The package version is already 0.1.0. After final review, credential rotation as applicable, approved merge, passing default-branch tests and security alert triage, create an annotated tag **v0.1.0** on the reviewed merge commit and publish a GitHub pre-release as a lab prototype. Use generated release notes only after checking their accuracy; summarize:

- authenticated ingestion and monitoring pipeline;
- heuristic detection and risk scoring;
- simulated mitigation and safety limits;
- installation and verified CI results;
- known limitations, no live enforcement or production readiness.

Do not tag an unreviewed branch or publish a release until approval. Use patch versions for compatible fixes (0.1.1), minor versions for significant feature changes (0.2.0), and reserve 1.0.0 for a deliberately defined stable interface after appropriate validation. Do not promise a release date or support SLA.

See [setup](setup.md), [testing](testing.md) and [security policy](../SECURITY.md).
