# Authorized lab runbook

1. Create two **private** test repositories under an organization/account you control. Add a consenting test collaborator to one. Use a fine-grained GitHub token restricted to those repositories and read-only permissions required by the [collaborators endpoint](https://docs.github.com/en/rest/collaborators/collaborators#list-repository-collaborators). The authenticated account must have administrator visibility; a 403/404, incomplete result or custom role is UNKNOWN. Never use production credentials.
2. Create a disposable Keycloak realm with two test users. Record their immutable IDs from the admin console. Obtain an access token for a service account with only necessary user-view permissions (see [Admin REST API](https://www.keycloak.org/docs-api/latest/rest-api/index.html)). Set `KEYCLOAK_URL`, `KEYCLOAK_REALM`, `KEYCLOAK_TOKEN` and `GITHUB_TOKEN` via your shell or secret manager, not in policy or command history. Tokens are read from environment. Only HTTPS or loopback HTTP is allowed. The tool performs GET requests only.
3. Copy `examples/policy.json` to `private/policy.json`; replace repository paths and mappings with your actual lab identifiers. Mark a consenting test account departed and set allowed grants to `{}`. Keep the same policy for both observations. No personal information is required.
4. Run `python -m stillgrant collect --policy private/policy.json --out private/before`. On macOS the command also collects selected settings and retrieves the live SOFA feed; on other OSes endpoint checks are UNKNOWN. Run `python -m stillgrant verify private/before`.
5. Manually remove the test repository collaborator, disable the Keycloak account and terminate online sessions in the admin interfaces. Check inherited team permissions as applicable. Do not close a finding until new evidence confirms the scoped change. Do not change real users.
6. Run `python -m stillgrant collect --policy private/policy.json --out private/after` and `python -m stillgrant compare private/before private/after --out private/comparison.json`. A FAIL to UNKNOWN transition is unverified, not resolved.
7. Review private results; only if data is explicitly approved for publication, use `python -m stillgrant publish private/after --public-lab --out web/data/report.json`. Even redacted summaries can reveal topology or timing; never publish a production bundle.

## macOS without hardware

Push repository to GitHub. In Actions, select macOS posture → Run workflow. Download the `runner-report` artifact. The workflow collects only the ephemeral runner and public SOFA feed; no employee accounts or secrets are used. An unavailable feed or unsupported command remains UNKNOWN. This is genuine lab telemetry when the workflow executes, not proof of corporate MDM, EDR or disk encryption coverage.

## GitHub Pages

From a clean committed main branch, publish only the `web/` directory using `git subtree push --prefix web origin gh-pages`. In repository Settings → Pages, select Deploy from a branch → gh-pages / root. If the branch already exists, update it via your normal reviewed deployment process. Do not deploy private evidence. For local viewing use the HTTP server command in README; opening index.html directly is not supported.
