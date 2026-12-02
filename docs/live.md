# Authorized lab runbook

1. Create two **private** test repositories under an organization/account you control. Add a consenting test collaborator to one. Use a fine-grained GitHub token restricted to those repositories and read-only permissions required by the [collaborators endpoint](https://docs.github.com/en/rest/collaborators/collaborators#list-repository-collaborators). The authenticated account must have administrator visibility; a 403/404, incomplete result or custom role is UNKNOWN. Never use production credentials.
2. Create a disposable Keycloak realm with two test users. Record their immutable IDs from the admin console. Obtain an access token for a service account with only necessary user-view permissions (see [Admin REST API](https://www.keycloak.org/docs-api/latest/rest-api/index.html)). Set `KEYCLOAK_URL`, `KEYCLOAK_REALM`, `KEYCLOAK_TOKEN` and `GITHUB_TOKEN` via your shell or secret manager, not in policy or command history. Tokens are read from environment. Only HTTPS or loopback HTTP is allowed. The tool performs GET requests only.
3. Copy `examples/policy.json` to `private/policy.json`; replace repository paths and mappings with your actual lab identifiers. Mark a consenting test account departed and set allowed grants to `{}`. Keep the same policy for both observations. No personal information is required.
4. Run `python -m stillgrant collect --policy private/policy.json --out private/before`. On macOS the command also collects selected settings and retrieves the live SOFA feed; on other OSes endpoint checks are UNKNOWN. Run `python -m stillgrant verify private/before`.
5. Manually remove the test repository collaborator, disable the Keycloak account and terminate online sessions in the admin interfaces. Check inherited team permissions as applicable. Do not close a finding until new evidence confirms the scoped change. Do not change real users.
6. Run `python -m stillgrant collect --policy private/policy.json --out private/after` and `python -m stillgrant compare private/before private/after --out private/comparison.json`. A FAIL to UNKNOWN transition is unverified, not resolved.
7. Review private results; only if data is explicitly approved for publication, use `python -m stillgrant publish private/after --public-lab --out web/data/report.json`. Even redacted summaries can reveal topology or timing; never publish a production bundle.

## macOS without hardware

Push repository to GitHub. In Actions, select macOS posture → Run workflow. Download the `runner-report` artifact. The workflow uses an endpoint-only policy (`examples/runner-policy.json`), collects only the ephemeral runner and public SOFA feed, and excludes identity checks from the denominator. No employee accounts or secrets are used. The public report includes allowlisted setting states, same-major patch versions when recognized, and feed retrieval metadata and canonical SHA-256 when available. It excludes raw command output and host identifiers. An unavailable feed or unsupported command remains UNKNOWN. This is genuine lab telemetry when the workflow executes, not proof of corporate MDM, EDR or disk encryption coverage.

## GitHub Pages

From a clean committed main branch, publish only the `web/` directory using `git subtree push --prefix web origin gh-pages`. In repository Settings → Pages, select Deploy from a branch → gh-pages / root. If the branch already exists, update it via your normal reviewed deployment process. Do not deploy private evidence. For local viewing use the HTTP server command below; opening index.html directly is not supported.

## Disposable Keycloak identity lab (no local Docker required)

Run **Keycloak identity verification** in GitHub Actions. The workflow starts a versioned Keycloak development container bound to runner loopback, creates two fictional accounts and real online sessions, and uses a separate `view-users` service account for collection. An administrative lab script disables the departed user and logs out sessions; Stillgrant remains read-only. The active user serves as a negative control. The workflow fails unless the expected states are observed before and after. It uploads only a redacted report and removes the container. Password grants are used only to generate lab sessions, not as a recommended production authentication flow. The identity-only policy excludes repository permissions, endpoints and device retirement. Online session removal does not prove revocation of every previously issued token. This experiment needs no repository secrets or real employee data. The Keycloak image is version-tagged, not digest-pinned.

Keycloak 26.8.2 requires the built-in `kc-admin-api` client scope for custom Admin REST API clients. The lab assigns it to `lab-reader` as a default client scope while retaining its `view-users` role. Collection failures report the stage and HTTP status without tokens or raw response bodies. See the [Keycloak 26.8.2 upgrade guide](https://www.keycloak.org/docs/26.8.2/upgrading/).

## Repository credential retirement (single-account GitHub lab)

Use a new, empty private repository that you own, never the public Stillgrant repository. Create two temporary read-only deploy keys through GitHub's API; one is designated retired and the other is the retained control. Supply their immutable numeric IDs to `python -m stillgrant.deploy_keys capture OWNER/REPO RETIRED_ID RETAINED_ID --out private/keys-before.json`. The observer only uses GET requests and requires private repository metadata, administrator visibility and complete key listing. A missing token or inaccessible listing is UNKNOWN. For a least-privilege observer use a fine-grained token scoped to the lab repository with Administration (read); administrative creation and deletion require Administration (write). The authenticated owner CLI token may instead be used for the isolated lab, but is broader than necessary. Never publish it or the private keys.

Remove only the retired key via the GitHub API, repeat capture to a new file, and run `python -m stillgrant.deploy_keys compare private/keys-before.json private/keys-after.json --out private/keys-report.json`. Comparison rejects missing evidence, different scopes, and any change that removes the retained control. The redacted report excludes repository names, key IDs and key material. Remove the remaining test key at the end. This checks credential registration, not successful SSH authentication, human collaborator access, or cross-system identity linkage. See [Managing deploy keys](https://docs.github.com/en/authentication/connecting-to-github-with-ssh/managing-deploy-keys).

## Local reproduction

Python 3.11 or newer; no runtime dependencies. From the repository root:

```sh
python -m stillgrant demo --out private/demo
python -m stillgrant verify private/demo/after
python -m stillgrant compare private/demo/before private/demo/after
python -m http.server 8000 --bind 127.0.0.1 --directory web
```

Open http://127.0.0.1:8000 and select **Synthetic scenario** to view the bundled example. The default observation is the recorded macOS lab report. The local synthetic output is stored privately; it does not overwrite the published reports.

To run the regression tests and synthetic benchmark:

```sh
python -m pip install pytest
python -m pytest -q
python -m stillgrant benchmark --out private/benchmark.json
```
