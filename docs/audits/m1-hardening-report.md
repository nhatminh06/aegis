# M1 repository correctness and security hardening

Date: 2026-12-01 (America/Chicago). Baseline:
`cf4efae8ed5418517593a0a67351da9299fcf4d2` on
`docs/humanize-pages-showcase`. Implementation branch:
`hardening/m1-repository-correctness`. No commit, push, PR, merge, live
cluster access, secret decryption, or recovery-root inspection is part of M1.
See [baseline audit](m1-baseline-audit.md) for initial findings/checks.

## Findings and changes

| Severity | Before | After |
|---|---|---|
| HIGH | ADR 0012 describes a stolen PAT as path-limited and unable to bypass image policy. | Repository authorization, Flux behavior, GitHub enforcement, and admission are distinguished. Shared-repository compromise can affect home-k3s and policy definitions. No credential or promotion architecture changed. |
| HIGH, accepted operational risk | main has no publicly reported protection or required checks. | Public API assessment recorded; review-branch promotion, required checks/reviews, restricted bypass, short-lived App tokens or expiring PATs are future recommendations only. |
| MEDIUM | Security CI has implicit token permissions, persistent checkout credentials, no bounded jobs/concurrency, shell interpolation of a base ref. | Explicit contents:read; all checkout persistence disabled; timeouts/concurrency; base ref passed through a quoted environment variable. Pages write/OIDC permissions belong only to deploy. |
| MEDIUM | Active repository/Pages references use the old name. | Active URLs and all three Flux GitRepository sources use the verified canonical name. ADR 0009's old test command, baseline observations, and negative-test strings remain explicitly historical. Local origin is intentionally not changed. |
| MEDIUM | 3m45s is advertised as recovery; 50x comparison lacks workload qualification. | Six intervals and endpoints documented consistently; approximate histogram p95 values and changed inputs disclosed; no generalized MTTR/SLA/guarantee. |
| MEDIUM | SOPS/CA recovery status contradicts later reset evidence. | Replacement SOPS identity and CA, protected copies, and recorded dev-kind validation distinguished from historical home recovery and unqualified post-reset home state. |
| MEDIUM | Broad signature, secret, network, scanner, and diagram claims. | Workload/image matching, separately provisioned roots, ingress-only policy, historical vulnerability evidence, and no SBOM admission enforcement disclosed. Raster retained with superseding captions. |
| MEDIUM | Demo claims read-only despite temporary Pod creation. | Optional mutating and admission sections explicitly identified; no commands executed against a cluster. |

## Verified canonical references and remote assessment

Public unauthenticated GitHub metadata confirms `nhatminh06/aegis`, public,
default branch main. Canonical Pages `https://nhatminh06.github.io/aegis/`
returned HTTP 200; the old `/aeigs/` URL returned 404. The served page still
has old metadata until a separately authorized deployment. Repository
homepage settings also still use the old path; no remote setting was changed.

Public endpoints inspected:

- `GET https://api.github.com/repos/nhatminh06/aegis`
- `GET https://api.github.com/repos/nhatminh06/aegis/branches/main`
- `GET https://api.github.com/repos/nhatminh06/aegis/rulesets`
- `GET https://api.github.com/repos/nhatminh06/aegis/actions/runs?per_page=5`

main reports `protected: false`, checks enforcement off, empty contexts;
rulesets returns `[]`. This assessment does not inspect private grants,
token expiry, organization settings, or credentials. Latest returned CI is
[successful run 45699114904](https://github.com/nhatminh06/aegis/actions/runs/45699114904)
at remote SHA `eae70d54ba0074e154e9c5d85b71991ce10474db`, not the local
baseline or this change. M1 remote CI remains UNVERIFIED.

## Security scope and M2 qualification gaps

`security/policies/verify-aegis-api-image.yaml` is unchanged semantically:
Enforce; Pod namespace `aegis-api`; selector `app: aegis-api`;
image pattern `ghcr.io/nhatminh06/aegis-api*`; `mutateDigest: false`;
`verifyDigest: true`; `required: true`; one keyless attestor;
issuer `https://token.actions.githubusercontent.com`; anchored subject
regex for `nhatminh06/aegis-api/.github/workflows/release.yml` on numeric
`vMAJOR.MINOR.PATCH` tags; Rekor URL configured.

This is workload-specific enforcement, not a universal image allowlist:

- Removing/changing the workload label or using another namespace places
  Pods outside the explicit match. Controller autogeneration and actual
  CREATE/UPDATE/subresource behavior require separate live qualification.
- A different image reference outside the pattern is not required to be
  signed by this rule. The wildcard also includes sibling names beginning
  with `aegis-api`; it is broader than an exact repository-name match.
- No new live bypass tests were performed. Existing static signature-policy
  fixture covers exclusion only; it is not proof of signature verification.
- `background: true` is configuration, not evidence of repeated registry
  verification or enforcement against running Pods. Comments no longer
  promise periodic Sigstore re-verification.
- A Git writer can tamper with the policy or its Flux composition. An intact
  policy cannot serve as an independent defense against that same writer.
- ImagePolicy selects semver versions and reflects digests; it does not
  check signatures. Cosign establishes signing identity/provenance, not
  behavioral correctness. Trivy scans known vulnerabilities at scan time;
  it does not prove vulnerability freedom. SBOM generation/attestation is
  not enforced by admission policy.
- Privileged/latest-tag policies exclude three system namespaces. The
  latest-tag rule permits specific mutable tags; it does not require all
  images to be digest-pinned.
- SOPS encrypts Git-managed Secret values, not every runtime credential.
  SOPS, CA, database-backup, and Git-writer roots are separately provisioned.
- Network policies constrain selected ingress paths; no namespace-wide
  default deny, comprehensive egress restriction, or zero-trust claim.
- TLS uses a development CA; it is not publicly trusted production PKI.
  Replacement dev-kind HTTPS/OIDC evidence does not qualify current home
  trust or recovery against changed credentials.

M2 recommendations: authorized label/namespace/image-pattern admission
negative controls, policy ownership/tampering protections, qualified
review-branch promotion with branch enforcement, credential lifetime and
revocation procedures, and current home recovery/TLS validation. ClusterPolicy
deprecation warnings from the pinned CLI are recorded; policy migration is
outside M1 and no dependency upgrade was made.

## Reliability evidence integrity

Original incident table timestamps and original result blocks are preserved.
Primary Git evidence: rollback `451e3de75e5a720422c1f3f01390f95b18670310`
at 2026-08-17 14:01:23 UTC changes the image and suspend flag together.
Same-day notes in `278a7a6249085f7fc70a147b36fe501014264092` report runtime
events, but M1 found no retained raw Prometheus/Kubernetes/Flux transcripts.
Source for the [defective release](https://github.com/nhatminh06/aegis-api/blob/5f771f50c386a8d8eb923747cfc4195a55c3ea85/internal/api/api.go)
shows recursive Fibonacci at lines 198–202 and histogram middleware at
104–112; the [healthy release](https://github.com/nhatminh06/aegis-api/blob/c7280400d822bb1654a238df27581ea0d289170e/internal/api/api.go)
uses iteration. These sources were inspected in the preceding read-only audit;
M1 does not rerun those releases or requalify live behavior.

| Recorded interval | Approximate elapsed |
|---|---|
| 13:56:16 load → ~13:58:15 firing | 1m59s |
| ~13:58:15 firing → 14:01:23 commit/documented push | 3m08s |
| 14:01:23 documented push → ~14:01:45 replacement Ready | 22s |
| ~14:01:45 Ready → 14:05:30 inactive | 3m45s |
| ~13:58:15 firing → 14:05:30 inactive | 7m15s |
| 13:56:16 load → 14:05:30 inactive | 9m14s |

The 3m45s excludes detection/remediation. Detection requires relevant traffic;
rollout used forced Flux reconciliation; readiness is not latency recovery.
Git timestamps do not establish push receipt. Pending/firing approximations
span only 115s versus a 120s hold; exact transitions remain unresolved.
`237 / 4.75 = 49.8947`; both are histogram estimates, baseline input 10
versus degraded input 34, and API paths are aggregated. No same-input 50x
claim, generalized MTTR, production SLA, or guaranteed recovery is established.

## CI design and regression prevention

Existing checks, action SHAs, checksums, image pins, triggers, and scan scopes
are preserved. No pull_request_target or privileged PR execution is added.
Security jobs get only contents:read; Pages build gets contents:read and
pages:read (the pinned configure-pages action reads existing site metadata);
Pages deploy gets actions:read, pages:write, id-token:write. No job needs an
authenticated Git operation after checkout. Pages uploads only `site/` and
the copied public diagram; no credential artifacts are introduced.

Actionlint 1.7.7 is the one added static prerequisite: the prior suite had
no workflow syntax/expression validation. Its official archive checksum is
pinned in CI. Zizmor is deferred to avoid overlapping tooling without another
demonstrated gap. Existing tool/platform versions remain unchanged.

`verify-repo.sh correctness` uses Python's standard library and tests old
URL rejection, wrong Flux sources, missing permissions, write permissions,
persistent checkouts, mutable action refs, and broken link targets/anchors.
Five test methods include multiple positive/negative cases. Fixtures use
in-memory strings or temporary files; no intentionally invalid tracked input
is applied. Historical URL exemptions are restricted to ADR 0009, audit
records, and the explicit negative-test file. The checker is a narrow policy
check, not a general YAML security analyzer; actionlint owns workflow syntax.

Credential-scope prose and public metric consistency were reviewed manually
against configuration and the incident table. No brittle exact-prose test
was added. Link validation covers tracked/untracked repository Markdown/HTML
targets and conventional heading/HTML-ID anchors; external URLs are not
continuously crawled. Pages' copied diagram is explicitly mapped to its
tracked source. Showcase CSS/design and raster contents are unchanged.

## Validation execution

Initial unavailable prerequisites and the sandbox Trivy fallback are recorded
in the baseline audit. After explicit authorization, an isolated
`/tmp/aegis-m1-validation` directory received official release files only.
`python3 /tmp/aegis-m1-provision.py` fetched official release metadata and
checksum lists with urllib, compared published SHA-256 against repository
pins, verified downloaded bytes, then extracted executables. All matched;
no checksum bypass, unverified installer, sudo, or global package install.

Commands executed include:

```sh
./scripts/verify-repo.sh
./scripts/verify-repo.sh hygiene
./scripts/verify-repo.sh trivy
python3 /tmp/aegis-m1-provision.py
PATH=/tmp/aegis-m1-validation:$PATH FLUX_SCHEMA_DIR=/tmp/aegis-m1-validation/flux-schemas ./scripts/verify-repo.sh
./scripts/verify-repo.sh correctness
/tmp/aegis-m1-validation/actionlint -shellcheck='' -pyflakes='' .github/workflows/*.yml
```

The first full run after provisioning passed all preexisting gates. Final
post-change checks and preservation results are recorded below. Gitleaks
history scanning is supplemented with a redacted worktree scan, including new
files, because this change is intentionally uncommitted. Trivy is installed
0.76.2; no Trivy executable was downloaded. The final run uses a temporary
cache directory. The existing Renovate 44.30.3 image is resolved by digest
`sha256:d3d60a87bab73203327dd664f94f11e83091441ee4964c920662d83023446395`
and run via the existing read-only `/work` mount. No Docker socket is mounted
inside the validator and no Kubernetes container/cluster is started.

## Rollback and operational boundary

Review the uncommitted diff on the hardening branch. To abandon it, discard
only M1-owned edits/new files after confirming there are no later user edits;
do not reset unrelated work. If merged later, revert the M1 commit(s) through
normal reviewed Git changes. A reversion restores old references and claims,
so assess it before reconciling either environment. No live rollback was run.

Remote CI, deployment of the updated showcase, Flux reconciliation of new
canonical URLs, admission bypass qualification, current token grants, and
home post-reset recovery/TLS remain separate authorized operational work.
No M2 work was begun.

## Download provenance

<!-- Generated from verified local download metadata; appended below. -->

| Tool/version | Official distribution | Verified SHA-256 | Published checksum source |
|---|---|---|---|
| gitleaks 8.30.1 | https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz | `551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb` | https://api.github.com/repos/gitleaks/gitleaks/releases/tags/v8.30.1 |
| kyverno 1.19.1 | https://github.com/kyverno/kyverno/releases/download/v1.19.1/kyverno-cli_v1.19.1_linux_x86_64.tar.gz | `b38228f367fc0fdc2b08f4c83ea50ac5f16c60ff8d62d76a66157c33c47b70ae` | https://api.github.com/repos/kyverno/kyverno/releases/tags/v1.19.1 |
| kubeconform 0.8.0 | https://github.com/yannh/kubeconform/releases/download/v0.8.0/kubeconform-linux-amd64.tar.gz | `9bc2bffbf71f261128533edaf912153948b7ff238f9a531ae6d34466ec287883` | https://api.github.com/repos/yannh/kubeconform/releases/tags/v0.8.0 |
| flux-schemas 2.9.5 | https://github.com/fluxcd/flux2/releases/download/v2.9.5/crd-schemas.tar.gz | `3c6c976df251e5a7e8c1c6a0ee63e6c28026d568b14ffa2f13cc32a6a564f238` | https://api.github.com/repos/fluxcd/flux2/releases/tags/v2.9.5 |
| shellcheck 0.11.0 | https://github.com/koalaman/shellcheck/releases/download/v0.11.0/shellcheck-v0.11.0.linux.x86_64.tar.xz | `8c3be12b05d5c177a04c29e3c78ce89ac86f1595681cab149b65b97c4e227198` | https://api.github.com/repos/koalaman/shellcheck/releases/tags/v0.11.0 |
| actionlint 1.7.7 | https://github.com/rhysd/actionlint/releases/download/v1.7.7/actionlint_1.7.7_linux_amd64.tar.gz | `023070a287cd8cccd71515fedc843f1985bf96c436b7effaecce67290e7e0757` | https://github.com/rhysd/actionlint/releases/download/v1.7.7/actionlint_1.7.7_checksums.txt |
| kubectl 1.36.5 | https://dl.k8s.io/release/v1.36.5/bin/linux/amd64/kubectl | `33bc88a24c3b09cf55bfd59e6ca977881b61fc3f25ab65bc80c65b430248648e` | https://dl.k8s.io/release/v1.36.5/bin/linux/amd64/kubectl.sha256 |

## Final local validation results

The complete suite exited 0. After the last workflow/checker refinements,
correctness tests, actionlint, and ShellCheck were rerun and exited 0.

| Check / executed stage | Actual result |
|---|---|
| `verify-repo.sh shellcheck` | PASS, ShellCheck 0.11.0 over existing scripts and verifier. |
| `verify-repo.sh kyverno` | PASS, 20/20 expected fixture results; ClusterPolicy deprecation warnings only. |
| `verify-repo.sh manifests` | PASS, both root environments render. dev-kind: 50 resources, 36 valid, 14 CRD definitions skipped, 0 invalid/errors. home-k3s: 42 resources, 31 valid, 11 CRD definitions skipped, 0 invalid/errors. |
| Schema scope | Existing strict built-in/Flux schema checks, Kubernetes 1.36.0 at pinned schema commit; CRD definitions skipped as before. Does not recursively render every Flux child or Helm chart, or qualify runtime admission. |
| `verify-repo.sh gitleaks` | PASS, Gitleaks 8.30.1: 188 commits, no leaks. |
| `gitleaks dir <temporary tracked/new-file snapshot> --redact --exit-code 1` | PASS, final snapshot 1.29 MB scanned, no leaks; snapshot excludes private workstation/config directories. |
| `verify-repo.sh trivy` / full-suite Trivy stage | PASS, installed 0.76.2, network-refreshed checks, 104 configuration files detected, no HIGH/CRITICAL findings. Existing exclusions unchanged. Not an application-image vulnerability scan. |
| `verify-repo.sh renovate` | PASS, existing digest-pinned 44.30.3 validator reports configuration valid against 1 file. Repository mounted read-only. |
| `verify-repo.sh workflows` | PASS, official checksum-verified actionlint 1.7.7, all workflows, syntax/expressions. ShellCheck/pyflakes discovery disabled only inside actionlint; existing ShellCheck gate remains intact. |
| `verify-repo.sh correctness` | PASS, five test methods with positive/negative cases; all canonical references, Flux sources, workflow controls, local targets and anchors pass. |
| Preservation checks | PASS, YAML parsed before/after using installed PyYAML: only three GitRepository URLs change semantics. Image automation and image verification policy are comment-only. All encrypted files, .sops.yaml, deployments/images/digests, Renovate/platform pins, alert rules, bootstrap behavior, backup/restore scripts unchanged. Writer bootstrap change is messages only. |
| Historical evidence check | PASS, original incident timestamp table and healthy measurement block byte-for-byte preserved; raster unchanged; no Git history rewritten. |
| `git diff --check` | PASS. Complete tracked diff and new checker/tests/audits reviewed. |

All commands were static; kubectl was used only for client metadata or
local Kustomize rendering. No kubeconfig, live cluster, credential, recovery
key, backup artifact, database, or secret decryption operation was used.
The accepted residual limits below are not claims of live validation.

## Acceptance matrix

| Gate | Status |
|---|---|
| BASELINE_AUDIT | PASS |
| CANONICAL_REPOSITORY_REFERENCES | PASS |
| GITHUB_PAGES_VERIFICATION | PASS — existing canonical site HTTP 200; M1 source unpublished |
| CREDENTIAL_THREAT_MODEL | PASS |
| BRANCH_PROTECTION_ASSESSMENT | PASS — public metadata says unprotected; settings unchanged |
| CI_LEAST_PRIVILEGE | PASS |
| WORKFLOW_VALIDATION | PASS |
| RELIABILITY_METRIC_ACCURACY | PASS — documented estimates/intervals, not new runtime measurements |
| SECURITY_CLAIM_ACCURACY | PASS — scoped text supersedes historical raster labels |
| KYVERNO_STATIC_TESTS | PASS |
| MANIFEST_RENDERING | PASS |
| SCHEMA_VALIDATION | PASS — existing CRD-definition exclusion disclosed |
| SECRET_SCANNING | PASS — history and worktree snapshot |
| TRIVY_CONFIG | PASS |
| SHELLCHECK | PASS |
| RENOVATE_VALIDATION | PASS |
| DOCUMENTATION_CONSISTENCY | PASS |
| NEGATIVE_REGRESSION_TESTS | PASS |
| HISTORICAL_EVIDENCE_PRESERVED | PASS |
| FEATURE_FREEZE_PRESERVED | PASS |
| NO_SECRET_MODIFICATIONS | PASS |
| LIVE_INFRASTRUCTURE_UNCHANGED | PASS — no live access performed |
| LIVE_FLUX_RECONCILIATION | UNVERIFIED |
| REMOTE_CI | UNVERIFIED for M1 |
| GIT_DIFF_HYGIENE | PASS |

## Complete changed-file inventory

- `.github/workflows/pages.yml`
- `.github/workflows/repo-security.yml`
- `README.md`
- `apps/aegis-api/imageupdateautomation.yaml`
- `clusters/dev-kind/flux-system/gotk-sync.yaml`
- `clusters/dev-kind/flux-system/image-automation.yaml`
- `clusters/home-k3s/flux-system/gotk-sync.yaml`
- `docs/architecture/README.md`
- `docs/architecture/diagram-spec.md`
- `docs/audits/m1-baseline-audit.md`
- `docs/audits/m1-hardening-report.md`
- `docs/decisions/0003-use-sops-age-for-secrets.md`
- `docs/decisions/0009-minimize-runtime-git-credentials.md`
- `docs/decisions/0012-image-automation-git-write-credential.md`
- `docs/demo.md`
- `docs/portfolio.md`
- `docs/runbooks/aegis-api-bad-release.md`
- `docs/runbooks/dependency-upgrade.md`
- `docs/runbooks/home-k3s-stateful-recovery.md`
- `docs/runbooks/sops-key-recovery.md`
- `docs/runbooks/stateful-lab-postgresql-backup-restore.md`
- `reliability-lab/aegis-api-slo/README.md`
- `scripts/bootstrap-image-writer.sh`
- `scripts/tests/test_verify_correctness.py`
- `scripts/verify-correctness.py`
- `scripts/verify-repo.sh`
- `security/policies/verify-aegis-api-image.yaml`
- `site/index.html`

## Review handoff

Recommended commit message: `Harden repository references, CI permissions, and evidence claims`

Proposed PR title: `M1: harden repository correctness and security boundaries`

Proposed PR description:

> Stale repository references, an overstated image-writer credential boundary,
> and ambiguous recovery metrics made the platform's documented security and
> reliability scope misleading. Update canonical repository/Pages references,
> document repository-wide credential risk and current public branch settings,
> distinguish incident intervals and post-reset recovery status, and tighten
> workflow permissions/checkout behavior. Add pinned workflow validation and
> small offline repository correctness checks with negative controls.
>
> Validation: full local verifier passes; Kyverno 20/20; strict root manifests
> 36/31 valid with existing CRD-definition exclusions; Gitleaks history and
> worktree clean; Trivy config, ShellCheck, Renovate, actionlint, links, and
> negative controls pass. No encrypted files, image/dependency versions,
> application or backup behavior changed. Remote CI and live reconciliation
> remain unverified; no deployment or M2 work performed.

Ready for human review, not a claim of deployment readiness or enforced
branch protection. The HIGH residual Git-writer/main-branch risk remains
explicitly documented, as required by M1's prohibition on architecture and
remote setting changes. Missing raw incident evidence, historical raster
labels, backup-root redundancy, and post-reset home qualification remain
accepted/disclosed limitations rather than fabricated successes.

Decision: `M1_LOCAL_PASS_READY_FOR_REVIEW`.

## Cleanup completion

Removed the newly downloaded Renovate image reference/digest with
`docker image rm ghcr.io/renovatebot/renovate:44.30.3@sha256:d3d60a87bab73203327dd664f94f11e83091441ee4964c920662d83023446395`;
Docker reported it untagged and deleted. No image/volume/system prune ran.
Removed `/tmp/aegis-m1-validation`, including binaries, schema files,
Trivy cache, logs, snapshot, and Pages response; also removed the two M1
provision/edit helper scripts. This report retains checksums and result
summaries. Existing installed tools and unrelated Docker images were untouched.

Final full-suite command (exit 0 before cleanup):

```sh
PATH=/tmp/aegis-m1-validation:$PATH FLUX_SCHEMA_DIR=/tmp/aegis-m1-validation/flux-schemas TRIVY_CACHE_DIR=/tmp/aegis-m1-validation/trivy-cache ./scripts/verify-repo.sh
```
