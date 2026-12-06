# M3 final portfolio acceptance

Decision: **portfolio publication prepared**. Final M3 acceptance requires this PR's exact-head hosted static checks and mergeability. No new cluster or hosted runtime attempt was used for M3. The two M2.8 hosted runs remain the executable qualification; M3 changes presentation and retains their already sanitized public evidence.

## Baseline and scope

M2.8 PR #40 merged as `ecdb3d5d48a06b9d6bd03daba4b4aa54bd8ad2f7`. Its main-branch static CI [passed](https://github.com/nhatminh06/aegis/actions/runs/47691791102). Qualified executable commit `2073543a05cd7cfa13783586f624837bf463feac` remains the source for [hosted run 1](https://github.com/nhatminh06/aegis/actions/runs/47626798378) and [run 2](https://github.com/nhatminh06/aegis/actions/runs/47627770945). M3 does not claim a new runtime qualification. A path comparison against that commit confirmed `.github/`, `apps/`, `clusters/`, `integration/`, `scripts/` and `security/` remain byte-identical.

## Portfolio work

The README now presents the strongest hosted results first and links to detailed historical evidence. A maintained Mermaid diagram separates the application supply chain, dev-kind/home-k3s and reduced hosted integration cluster; the stale raster stays as labeled historical material. The showcase uses the same three scopes and verified hosted figures without implying live status. The demo uses existing public records without operational cluster access. The portfolio guide contains six technical stories and three three-bullet role variants. The roadmap marks M0–M2.8 complete and M4 cloud deployment optional and deferred.

## Durable evidence

Before seven-day artifact expiry, both GitHub artifact ZIPs were downloaded (67,188 and 69,128 bytes); their SHA-256 values matched the corresponding GitHub artifact records. The inner sanitized archives were safely extracted and independently revalidated against exact candidate identity and SHA-256: [initial](../evidence/m2-8/initial-sanitized.tar.gz) `e0a07c33792bfe46d1496e234dab75287bdfd9606be30b1acb3ca7d64715ae52` (66,497 bytes), [reproducibility](../evidence/m2-8/reproducibility-sanitized.tar.gz) `ef2c0c9509bcd41ec27b8870e2d4243fe1898148ea0468f27e1dd764c149784e` (68,437 bytes). Gitleaks found no leaks in the extracted allowlisted contents; a focused scan found no private filesystem paths, Authorization headers, bearer tokens or private keys. Only these reviewed sanitized archives are retained in Git. Private raw hosted records were validated in-job but were not durably retained; expiring GitHub artifacts are not a permanent archive.

## Release boundary

The qualified profile is a single-node disposable integration environment. Its two observed drift, rollback, resource and policy timings are not production benchmarks or a general recovery guarantee. home-k3s remains a single host with manual promotion and documented backup and trust-root limits. This PR does not change cluster manifests, workflows, dependency locks, policies or runtime harness code. The showcase's repository source is reviewed here; its published GitHub Pages deployment can be confirmed only after merge.

## Verification

The complete canonical static verifier passed: 252 integration tests, 20/20 Kyverno semantic expectations, manifest and schema validation, ShellCheck, Gitleaks, Trivy, Renovate validation, repository links and workflow syntax. The static Pages artifact preparation and its internal navigation/run links passed. Independent technical, security/evidence and portfolio reviewers found no remaining material blocker. A Git path comparison against the qualified M2.8 executable commit found no changes in `.github/`, `apps/`, `clusters/`, `integration/`, `scripts/` or `security/`; this M3 candidate changes documentation, the static site and the two verified sanitized archives only. Exact-head hosted CI and mergeability must be checked after opening the PR.

Proposed first platform portfolio tag after reviewed merge: **`v0.1.0`** (no existing platform tags). Suggested notes: evidence-led README and current architecture; two verified M2.8 hosted runs with durable sanitized archives; evidence-first demo and interview guide; no new infrastructure, runtime qualification or production-availability claim. Do not create the tag until the PR is reviewed and merged.
