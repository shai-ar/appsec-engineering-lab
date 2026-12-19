# Threat-driven document service regression

Run `python -m unittest -v test_threat_boundaries` (Python 3.11+) or the full discovery suite. This closes concrete test gaps tracked by issue #3, not a production security assessment.

| Threat | Control | Negative evidence |
|---|---|---|
| Object access with malformed identity | Exact, bounded trusted identifiers and record shape | Wrong types, missing owner/tenant |
| Excess privilege | Explicit documents:read scope plus tenant and owner | Missing/malformed scope, other tenant |
| HTML injection and oversized text | Bounded string and HTML text encoding | Markup/quotes, invalid and oversized inputs |
| Ambiguous URL parsing | Bounded ASCII URL and exact canonical HTTPS authority | Userinfo, controls, backslashes, fragments, ambiguous port |
| Internal network access via DNS | Reject entire resolved candidate set if any address is nonpublic or malformed | Mixed answers, loopback, link-local, multicast, mapped IPv6 |
| Redirect bypass | Revalidate URL and all DNS answers every hop | Alternate authority, scheme, private resolution |

The resolver is injected and does not perform DNS in tests. Synthetic public addresses are illustrative; no requests are sent. A transport must connect only to a validated address, preserve the original TLS SNI and verify the certificate for the approved hostname, disable automatic redirects, and apply bounded redirect counts, deadlines, and network egress controls. This module does not enforce socket binding, prevent every DNS race or provide a live HTTP adapter. Rechecking on each hop is necessary but insufficient for SSRF protection. HTML encoding is text-context-specific; use template autoescaping and appropriate encoders for other contexts. Authentication and principal construction remain upstream responsibilities.

Alternatives: centralized authorization policies, vetted URL parser and outbound proxy enforcing DNS pinning and egress policy. Rollback: revert this reference increment; do not broaden production policies.
