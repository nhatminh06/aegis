# Aegis portfolio and interview guide

## 60-second introduction

Aegis is a security-focused Kubernetes GitOps platform with two separate environments and a reduced GitHub-hosted qualification cluster. I built a signed Go application pipeline and used Flux, Kyverno and Cilium to test real admission, network and reconciliation behavior. Two independent hosted runs passed 11 admission, 9 signature and 6 network cases each, with validated command receipts and verified cleanup. Earlier home-k3s experiments showed where GitOps stops: it can rebuild desired infrastructure, but an encrypted backup is needed to recover deleted database identity. [Architecture](architecture/README.md) · [hosted evidence](audits/m2-runtime-qualification.md)

## Interview stories

### A. Secure software supply chain

- **Problem:** A selected image may be unsigned, signed by an unauthorized workflow, vulnerable, or simply defective; one control cannot answer all four questions.
- **Approach:** A tagged `aegis-api` release runs Go tests and `go vet`, pushes an amd64/arm64 staging digest, scans both platform digests with Trivy, produces Syft SBOMs, signs the index digest with Cosign keyless identity, verifies that signer, and promotes the same digest. Flux selects desired state; Kyverno enforces signature identity for the selected workload.
- **Measured result:** Hosted ADM 11/11 and SIG 9/9 passed twice. Historical lab tests distinguished unsigned from wrong-signer denials. A separately signed but slow release passed provenance gates and was caught by Prometheus after about 1m59s of generated traffic.
- **Trade-off:** Keep selection, vulnerability scanning, provenance and behavior monitoring as separate decisions. The policy intentionally covers selected images and namespaces.
- **Limit:** A signature does not prove application correctness or future-image safety. The historical latency incident is one lab observation, not MTTR.
- **Likely follow-ups:** What identity does Kyverno trust? Why scan both platform images? What would catch a signed performance bug?

### B. GitOps reliability

- **Problem:** Applying manifests once does not prove that the system follows Git after drift, update or rollback.
- **Approach:** A reviewed harness created an isolated read-only Git fixture from the candidate manifests. Flux fetched exact generated revisions, deployed the API, changed its port through Git, corrected an out-of-band annotation change and recovered after a Git rollback.
- **Measured result:** Both hosted runs passed the Flux/API regression. Drift corrected in 8.7s and 9.9s; rollback recovery took 64.3s and 82.9s, including readiness and connectivity checks.
- **Trade-off:** The isolated fixture permits controlled revisions without write access to the public repository or personal credentials. home-k3s promotion remains a deliberate human Git commit.
- **Limit:** Fixture commits are not the public candidate SHA, and two timings are not a production recovery guarantee. Flux cannot restore deleted database rows.
- **Likely follow-ups:** How did you bind applied revision to the test? What happens if Flux is healthy but the application is slow?

### C. Network isolation

- **Problem:** A failed connection alone could be DNS, routing, refusal or policy; it cannot prove isolation.
- **Approach:** Use selected namespace and pod labels, an authorized client, denied label/namespace combinations, Cilium endpoint realization and fresh Hubble `POLICY_DENIED` tuples. Remove and reapply the policy to test both directions.
- **Measured result:** NET 6/6 passed in both hosted runs. Connectivity returned after removal in 8.6s and 9.6s; isolation returned after reapplication in 49.3s and 49.2s. The historical home-k3s lab also showed lateral traffic to Authentik PostgreSQL change from allowed to denied.
- **Trade-off:** A narrow ingress policy with positive and negative controls gives a defensible claim about that traffic path.
- **Limit:** The hosted policy does not prove egress isolation, every namespace or port, or the complete home-k3s deployment.
- **Likely follow-ups:** Why are NetworkPolicies additive? Which Hubble fields attribute a denied flow to this policy?

### D. Reproducible hosted qualification

- **Problem:** A green static workflow cannot establish that Cilium, Flux, Kyverno and the API interact correctly on a real runner.
- **Approach:** Manual trusted-main dispatch uses separate clean harness and candidate checkouts at the same exact SHA, immutable dependency locks, a single disposable kind cluster, sequential runtime assertions, five-second resource sampling, exact command receipts and independent owned-resource absence checks. Only sanitized evidence is uploaded.
- **Measured result:** Two standard `ubuntu-24.04` jobs passed the full 26-case live matrix in 10m28s and 11m40s. They validated 4,593 and 4,663 command receipts; downloaded archives passed independent checks of members, byte lengths and SHA-256 hashes.
- **Trade-off:** A reduced hosted profile makes integrated behavior repeatable within the standard runner budget while keeping home-k3s and its data out of CI.
- **Limit:** Two runs do not establish statistical performance. Private raw records were validated in-job but not durably retained; the repository keeps reviewed sanitized archives.
- **Likely follow-ups:** How do you prevent a stale candidate? What does independent cleanup verify? Why keep the raw records private?

### E. Debugging and compatibility

- **Problem:** Qualification failures can come from the harness or runner rather than the Kubernetes behavior under test.
- **Approach:** Reproduced an exact Helm render with locked Helm 3.21.0 after ambient Helm 4.3.0 produced a mismatched receipt; separated measured startup resource admission from continuous emergency monitoring; corrected cluster-scoped command arguments and bounded evidence record sizes. Hosted failure status exposed only safe operation/category/source/exit fields. That identified Docker `image-identity` exit 125 on the standard runner: Docker 28.0.4 API 1.48 lacks `image inspect --platform` (API 1.49). The fix retained digest-pinned platform pull and identity checks and added a preallocation probe.
- **Measured result:** After two failed hosted attempts before cluster creation, two fresh runs passed all runtime and cleanup gates on unchanged Docker 28.0.4. Historical failed attempts remain recorded.
- **Trade-off:** Prefer precise compatibility handling and diagnostics over a dependency upgrade or weakened checks.
- **Limit:** A safe public failure classification omits raw command output; deeper diagnosis of future failures may need a new reviewed correction.
- **Likely follow-ups:** Why must the render receipt use the locked binary? What is the difference between a startup floor and a runtime stop? How was Docker 28 handled without changing the image-integrity oracle?

### F. Reliability and security boundaries

- **Problem:** A signed release can be unhealthy, and desired-state restoration can leave mutable data missing.
- **Approach:** Deliberately shipped a signed latency regression, monitored the SLO, and rolled back through Git. Separately destroyed the PVC/PV backing Authentik PostgreSQL, confirmed the test identity absent after Kubernetes reconstruction, then restored an encrypted backup.
- **Measured result:** The historical alert fired about 1m59s after generated traffic began; the backup restored the exact identity UUID and an interactive OAuth login. A separate Gateway failure was isolated with packet traces and an nginx control path.
- **Trade-off:** Monitoring, backups and controlled human recovery complement GitOps and admission. home-k3s uses nginx because that host's Cilium Gateway path failed a controlled comparison.
- **Limit:** Historical incident timing lacks retained raw query/event artifacts and is not generalized MTTR. Single-node home-k3s has no HA; the Gateway finding is host-specific.
- **Likely follow-ups:** Why did Kyverno allow the slow image? What state lives outside Git? Which experiment ruled out a general network outage?

## Resume-ready achievements

Choose one three-bullet variant for the target role; the counts describe overlapping checks and should not be added together.

### DevOps / platform engineering

- Built a Flux-managed Kubernetes GitOps platform across disposable and persistent environments, with a reduced GitHub-hosted integration profile that passed two complete 26-case live security/network runs.
- Verified automatic drift correction in 8.7s and 9.9s and Git-driven rollback recovery in 64.3s and 82.9s across two isolated hosted runs, with API connectivity checked after each transition.
- Implemented immutable dependency checks, continuous resource monitoring, 4,593/4,663 validated runtime command receipts, sanitized evidence export and independently verified cluster cleanup.

### Systems / software engineering

- Developed and tested a Go API release path with tag-ancestry checks, tests, multi-architecture builds, Trivy scans, Syft SBOMs and Cosign keyless signing tied to the release workflow.
- Diagnosed Docker 28 API compatibility in hosted integration and preserved exact image digest/platform verification; the corrected workflow completed twice on standard Ubuntu runners.
- Investigated a signed application latency regression and added a guard after a historical Prometheus alert, while distinguishing readiness from performance recovery.

### Cloud security engineering

- Enforced Kyverno admission and image-signature identity in two live hosted runs: 11/11 admission and 9/9 signature cases each, including distinct unsigned and wrong-signer denials.
- Validated Cilium ingress isolation with 6/6 network cases per run, positive controls, endpoint realization and Hubble denial attribution instead of treating generic connection failures as policy proof.
- Protected Git-managed secrets with SOPS and age and demonstrated encrypted database and identity recovery after destructive historical lab tests, with documented key and single-host limitations.

## Evidence boundaries

[The M2.8 report](audits/m2-runtime-qualification.md) and [retained sanitized archives](evidence/m2-8/) are the durable public sources for hosted claims. The [historical runbooks](runbooks/) preserve earlier experiments. Hosted CI validates private raw records but does not retain them durably. Two disposable runs, a single-node home host and selected policies do not justify production availability, generalized recovery or comprehensive security claims.
