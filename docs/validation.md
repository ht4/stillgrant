# Validation status — 0.1.0

Executed in Linux/Python 3.13 during initial implementation:
- 41 pytest cases passed, including stale/future/missing data, role mismatches, pagination fixtures, session fixtures, integrity tampering, redaction and historical Apple release ordering.
- Controlled benchmark: 24/24 expected classifications; 5/5 residual grants detected; 0/1 negative cases flagged; 18/18 unknown cases preserved. Small synthetic case matrix, not field accuracy.
- Synthetic before/after: 4 FAIL to PASS, 1 UNKNOWN remains (device retirement), 7 to 11 PASS out of 12. CLI comparison and manifest reproduction executed successfully.
- JavaScript syntax checked with Node. Chromium offline DOM smoke test uses fixture transport and verifies navigation, search/status filters, evidence view, narrow viewport and absence of JS errors. HTTP and CSP delivery were not exercised because browser loopback navigation is blocked by the execution environment.

Not executed here: GitHub REST, Keycloak REST, SOFA live feed, real macOS, CI workflows, Pages deployment, official PatternFly package, independent security audit. Container outbound DNS is unavailable. The historical Apple reference is manually transcribed and used in one regression test; no current patch intelligence or corporate telemetry is shipped. No dependency/security scanner was executed. The default console uses local CSS, not installed PatternFly. All live integrations remain provisional until run in an authorized lab.

## 0.2.0 laboratory observations

Subsequent maintainer executions validated macOS runner collection and SOFA retrieval (run 46795800878), the Keycloak account/session experiment (run 46797441269), and a local GitHub REST deploy-key registration experiment. The original limitations above describe the initial release, not the current live observations. See the README for report links and boundaries. These independent observations are not a combined identity correlation experiment. No production environment, SSH authentication or offline token revocation was assessed.
