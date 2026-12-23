# Application Security Engineering Lab

Part of the [Engineering Portfolio](https://github.com/shai-ar/engineering-portfolio). Explore the [engineering lessons](https://github.com/shai-ar/engineering-portfolio/tree/main/lessons) and [related learning material](https://github.com/shai-ar/engineering-portfolio/blob/main/docs/document-security.md). This repository retains its specialist reference implementation and tests; the portfolio provides the shared learning path.

[![CI](https://github.com/shai-ar/appsec-engineering-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/shai-ar/appsec-engineering-lab/actions/workflows/ci.yml)

Synthetic document-service reference controls: tenant and owner authorization, HTML output encoding and HTTPS origin allowlisting. Educational reference implementation.

## Approach
Pure functions isolate security invariants for reproducible negative testing. Deny object access unless tenant and owner match; encode untrusted text at the HTML boundary; parse URLs and compare exact origins. Identity must be authenticated upstream.

## Reproduce
Run `python -m unittest discover -v` from the root with Python 3.11+. CI runs regression tests and Bandit medium/high severity static analysis. No third-party runtime dependencies.

## Alternatives and limitations
Centralized ABAC/RBAC can support complex authorization; template autoescaping can replace manual encoding. Network egress enforcement and DNS/IP validation are needed for SSRF protection; this predicate alone is insufficient. No HTTP service, DAST or production deployment is claimed. A separate workflow scans tracked files for potential secrets.

## Verification
[Source](appsec.py), [negative tests](test_appsec.py), [CI](.github/workflows/ci.yml). Tests cover cross-tenant access, owner mismatch, script encoding, deceptive hostnames, userinfo and nonstandard ports. See Actions for actual scan results. OWASP ASVS is a reference, not a certification.

## Threat-driven security reference

[PR #9](https://github.com/shai-ar/appsec-engineering-lab/pull/9) merged at [`048ef28`](https://github.com/shai-ar/appsec-engineering-lab/commit/048ef28dbb89db1d421c491bca157f6b1a3df802); [10 passing regression tests and Bandit](https://github.com/shai-ar/appsec-engineering-lab/actions/runs/50550744270) on that main revision. Run `python -m unittest -v test_threat_boundaries` to reproduce fail-closed authorization, bounded HTML text, strict HTTPS origins, injected DNS candidate validation and redirect rechecks. [Threat model, controls and residual risks](docs/threat-boundaries.md) · [Tests](test_threat_boundaries.py). The resolver is synthetic and no HTTP transport is implemented; address pinning, certificate verification and network egress enforcement remain external.

## Rights and responsible contributions

[Rights notice](NOTICE.md) · [Security policy](SECURITY.md) · [Contribution policy](CONTRIBUTING.md).
