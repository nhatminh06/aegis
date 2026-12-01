# M1 baseline audit

Audit date: 2026-12-01 (America/Chicago). Baseline commit:
`cf4efae8ed5418517593a0a67351da9299fcf4d2`, branch
`docs/humanize-pages-showcase`, clean working tree. Work continues on
`hardening/m1-repository-correctness`; main is not modified.
Origin still uses the historical `https://github.com/nhatminh06/aeigs` URL;
local remote configuration is intentionally retained, not rewritten.

## Findings and acceptance criteria

| Severity | Finding / source at baseline | Remediation and acceptance |
|---|---|---|
| HIGH | ADR 0012 security-impact section claims the writer PAT is limited to `apps/aegis-api` and cannot bypass signature policy. | Separate repository authorization, controller behavior, branch enforcement, and admission. Explain shared-repository impact on home-k3s and policy tampering. Preserve automation configuration. |
| HIGH | Public GitHub main-branch metadata reports `protected: false`, required checks off; rulesets endpoint returns `[]`. | Record current assessment and future review-branch enforcement; do not change GitHub settings. CI success is not mandatory merge enforcement. |
| MEDIUM | `repo-security.yml` omits permissions; all checkout steps retain credentials; Pages privileges are workflow-wide; no job timeouts/concurrency for security CI. Git hygiene interpolates a PR base ref into shell text. | Explicit read permissions, nonpersistent checkout, job-scoped Pages privileges, bounded jobs, safe environment transfer; validate workflows without removing gates. |
| MEDIUM | Active old-name URLs in README, site, bootstrap writer, ADR 0012, architecture, and three Flux GitRepository resources. | Use verified canonical repository and Pages URL; preserve ADR 0009's historical command as historical evidence. Render both environments. |
| MEDIUM | README and site call 3m45s Git-managed/full recovery. Runbook defines it as pod Ready to alert inactive. | Define six intervals from original timestamps; distinguish readiness, application latency, alert resolution, and total incident time. |
| MEDIUM | Lab comparisons change work input 10 to 34; histogram p95 estimates lack retained raw query responses. | Qualify 4.75ms/237ms and the approximate 49.89 ratio; do not present a controlled same-input 50x benchmark. |
| MEDIUM | Architecture and backup runbook say CA/SOPS roots unavailable, contrary to later SOPS recovery runbook Phase 5E. | Reconcile current status with replacement SOPS identity and replacement CA; preserve historical recovery proofs and abandoned-state limits. |
| MEDIUM | Portfolio says SOPS covers every secret; signature policy prose overstates scope/background verification. | Document namespace/label/image matching, untested coverage gaps, no SBOM admission enforcement, historical scan scope, and separate runtime roots. No policy expansion. |
| MEDIUM | Demo calls itself read-only but creates a temporary attacker pod and uses server-side dry-run admission. | Clearly separate read-only inspection from optional mutating/live admission demonstrations. Do not execute either during M1. |

## External read-only observations

Public API `https://api.github.com/repos/nhatminh06/aegis` confirms
`full_name: nhatminh06/aegis`, public, default branch main. The repository
homepage metadata still points to the old Pages path; this remote setting is
not changed here. `https://nhatminh06.github.io/aegis/` serves the showcase;
`https://nhatminh06.github.io/aeigs/` returns HTTP 404. The served page itself
still contains stale Open Graph URLs. No publishing is performed by M1.

`GET /repos/nhatminh06/aegis/branches/main` reports protection disabled and
no required status contexts; `GET /repos/nhatminh06/aegis/rulesets` returns
an empty list. This is public metadata, not inspection of private account
permissions or organization rules. No credential was read.

The latest returned security workflow run is successful at remote commit
`eae70d54ba0074e154e9c5d85b71991ce10474db` on 2026-11-25:
[run 45699114904](https://github.com/nhatminh06/aegis/actions/runs/45699114904).
It is not evidence that this local baseline or M1 passes remote CI.

## Initial checks before changes

| Check | Status | Actual result |
|---|---|---|
| Git baseline / tracked reference inventory | PASS | Clean tree, branch/HEAD/remotes recorded; old references found. |
| Full `./scripts/verify-repo.sh` | BLOCKED | Stops at missing ShellCheck. |
| ShellCheck / Kyverno / Gitleaks | BLOCKED | Binaries not on PATH or found in searched tool directories. |
| Strict schemas | BLOCKED | kubeconform and Flux schema directory unavailable. |
| Exact-version rendering | BLOCKED | Installed kubectl is 1.35.8, repository pins 1.36.5; use verified pinned binary for qualification. |
| Trivy config | PASS | Installed scanner exits 0 with embedded checks after sandbox DNS blocks bundle refresh; full network-enabled rerun required. |
| Renovate | BLOCKED | Docker socket denied in sandbox; approved read-only validator still to run outside sandbox. |
| Workflow validation | NOT_RUN | No actionlint installed; existing suite has no workflow syntax gate. |
| Documentation links / correctness negative tests | NOT_RUN | No existing automated gates. |
| `./scripts/verify-repo.sh hygiene` | PASS | No whitespace errors. |
| Live infrastructure / secret decryption | NOT_RUN | Prohibited and unnecessary for M1. |

## Temporary prerequisite proposal (before binary downloads)

User authorized isolated, checksum-verified static tools under `/tmp`.
Existing workflow pins and hashes remain authoritative for kubectl 1.36.5,
Kyverno 1.19.1, Gitleaks 8.30.1, kubeconform 0.8.0, and Flux 2.9.5 schemas.
Official upstream release checksum lists (kubectl: dl.k8s.io SHA-256 file)
will be checked against those pins before execution. Any mismatch stops
provisioning; it is not bypassed.

ShellCheck is unpinned (CI uses the runner copy). Proposed local version:
0.11.0, official `koalaman/shellcheck` Linux x86_64 tar.xz release,
SHA-256 `8c3be12b05d5c177a04c29e3c78ce89ac86f1595681cab149b65b97c4e227198`,
published in GitHub release asset metadata. This does not change platform
dependency versions.

Proposed actionlint 1.7.7 from official `rhysd/actionlint` release: verify
the archive against `actionlint_1.7.7_checksums.txt`, then pin that digest in
the new CI gate. It addresses the demonstrated absence of workflow syntax
and expression validation. Zizmor is deferred to avoid a second toolchain.
No unverified install script or global package install is authorized.

Renovate uses the existing image in `scripts/verify-repo.sh`, read-only
repository mount. Tool sources, hashes, actual results, and cleanup are
recorded in the companion hardening report after validation.
