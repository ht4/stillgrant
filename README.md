# Stillgrant

**Revoked doesn't always mean inaccessible.**

Open-source operational security verification for distributed engineering teams.

Stillgrant reconciles expected employee access against observed repository permissions and identity sessions, checks selected macOS security settings, and verifies remediation against a fresh observation. It is a read-only research tool, not an IAM, MDM, EDR or compliance certification product.

Inspired by the public [STRIDE findings](https://stride.asymmetric.re/first-findings) and [operational controls](https://stride.asymmetric.re/framework/operational). Independent project; no affiliation or endorsement.

## Quickstart

Python 3.11+; no runtime dependencies. From the repository root:

```sh
python -m stillgrant demo --out private/demo
python -m stillgrant verify private/demo/after
python -m stillgrant publish private/demo/before --out web/data/report.json --public-lab
python -m http.server 8000 --bind 127.0.0.1 --directory web
```

Open http://127.0.0.1:8000. Select **Synthetic scenario** in the verification run selector for the generated demo; it exercises the same engine as live collections. The default view is the published macOS report. Never publish production evidence. The public export removes subject and resource identifiers and omits raw evidence; use only authorized lab data even then.

For real observations, see [live runbook](docs/live.md). A GitHub Actions macOS workflow collects real runner posture and uploads redacted runner artifacts (only use ephemeral runner data). It does not represent a managed corporate endpoint. External services need your own authorized credentials.

## Laboratory results

| Experiment | Observed result | Evidence |
| --- | --- | --- |
| macOS runner + SOFA | 5 checks, 1 pass, 4 policy deviations; installed 15.8.2 vs feed 15.8.3 | [Report](research/macos/run-46795800878.json) · [CI run](https://github.com/ht4/stillgrant/actions/runs/46795800878) |
| Keycloak 26.8.2 | Departed account disabled; online sessions 1 → 0; active control preserved | [Report](research/keycloak/run-46797441269.json) · [CI run](https://github.com/ht4/stillgrant/actions/runs/46797441269) |
| GitHub deploy keys | Retired registration present → absent; retained read-only key preserved | [Report](research/github/deploy-keys.json) |

These are three independent authorized laboratory experiments, not a single cross-system employee lifecycle test. No production effectiveness, complete STRIDE compliance, or token invalidation is claimed. The macOS results are point-in-time observations on an ephemeral runner, not vulnerabilities attributed to GitHub. The GitHub experiment measures registration, not SSH authentication. The live reports are historical snapshots, not a live monitoring service.

## Scope

- GitHub: observed collaborator permissions for explicit private repositories, including inherited permissions returned by the API.
- Keycloak: account status and online sessions for explicitly mapped user IDs.
- macOS: selected read-only checks for Gatekeeper, SIP, FileVault and application firewall, plus same-major patch comparison against SOFA.
- Offboarding: expected zero repository grants, disabled identity, zero observed online sessions, device retirement marked unknown without evidence.
- Verification: PASS / FAIL / UNKNOWN; unknown never counts as pass. Compare fresh snapshots, not ticket status.

Repository deploy-key registration is evaluated separately from human collaborator permissions. No claims about offline tokens, SSH authentication, public repository access, device wipe, hardware MFA, MDM or EDR. See [limitations and threat model](docs/design.md).

## Development

```sh
python -m pip install pytest
python -m pytest -q
python -m stillgrant benchmark --out research/results.json
```

The benchmark evaluates labeled controlled cases; it does not estimate real-world accuracy or time savings. The UI uses an enterprise console layout with a graphite/amber theme; optional PatternFly CSS installation (not tested here) is documented in `docs/design.md`.
