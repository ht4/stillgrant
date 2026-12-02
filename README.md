# Stillgrant

**Revoked doesn't always mean inaccessible.**

Stillgrant is an open-source, read-only tool for operational security verification. It compares expected security policies with observed endpoint settings, identity state and repository credentials, and checks whether corrective actions are reflected in fresh evidence.

**[Open the verification console](https://ht4.github.io/stillgrant/)** · [Lab results](https://ht4.github.io/stillgrant/#research)

## What it does

- **Endpoint posture:** evaluates selected macOS security settings and compares installed versions with the public SOFA feed.
- **Identity verification:** checks account status and observed online sessions against lifecycle policy.
- **Access verification:** reconciles scoped repository permissions and checks for residual deploy-key registrations.
- **Remediation verification:** compares observations before and after a correction. Missing evidence remains `UNKNOWN`, not `PASS`.

The Python engine collects and evaluates evidence; the browser console displays redacted, recorded reports without access to the underlying systems.

## Laboratory results

| Experiment | Observed result | Evidence |
| --- | --- | --- |
| macOS + SOFA | 5 checks: 1 pass, 4 policy deviations; macOS 15.8.2 vs feed reference 15.8.3 | [Report](research/macos/run-46795800878.json) · [CI run](https://github.com/ht4/stillgrant/actions/runs/46795800878) |
| Keycloak | Departed account disabled; online sessions 1 → 0; active account preserved | [Report](research/keycloak/run-46797441269.json) · [CI run](https://github.com/ht4/stillgrant/actions/runs/46797441269) |
| GitHub deploy keys | Retired registration present → absent; retained read-only key preserved | [Report](research/github/deploy-keys.json) |

Three independent experiments on real, controlled laboratory systems. The macOS findings are policy deviations on an ephemeral runner, not confirmed vulnerabilities. The identity and credential experiments do not establish cross-system offboarding, revocation of all issued tokens, or SSH authentication denial.

## Scope and design

Inspired by the public [STRIDE findings](https://stride.asymmetric.re/first-findings) and [operational controls](https://stride.asymmetric.re/framework/operational). Stillgrant is an independent project, not affiliated with or endorsed by Asymmetric Research or the Solana Foundation.

The public console is a static viewer of historical observations, not a live monitoring or administration service. It does not establish corporate compliance. Only redacted, authorized laboratory reports are published.

Python · GitHub Actions · HTML/CSS/JavaScript · Apache-2.0

[Design and threat model](docs/design.md) · [Validation](docs/validation.md) · [Reproduce the experiments](docs/live.md) · [Security policy](SECURITY.md)
