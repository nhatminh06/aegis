# Aegis

Aegis is a security-focused Kubernetes GitOps platform built to test what happens when admission control, image provenance, network isolation, reconciliation, or recovery fails. It combines a signed Go application release pipeline with Flux, Kyverno, Cilium, and deliberate failure experiments across disposable and persistent environments.

**Verified at a glance:** 252 integration regression tests; 20/20 static Kyverno semantic expectations; **11/11 live admission**, **9/9 live signature**, and **6/6 live network** cases; two independent successful [GitHub-hosted integrated runs](docs/audits/m2-runtime-qualification.md) with validated command receipts, sanitized evidence, and independently verified cleanup. [Run 1](https://github.com/nhatminh06/aegis/actions/runs/47626798378) · [Run 2](https://github.com/nhatminh06/aegis/actions/runs/47627770945)

[Live showcase](https://nhatminh06.github.io/aegis/) · [5–10 minute evidence demo](docs/demo.md) · [Interview stories and resume bullets](docs/portfolio.md)

## Verified engineering achievements

| Capability | Observed result | Evidence |
| --- | --- | --- |
| Admission and provenance | Kyverno admitted selected signed images and attributed unsigned, wrong-signer, privileged and tag denials to the expected policies; ADM 11/11 and SIG 9/9 in each hosted run | [Hosted qualification](docs/audits/m2-runtime-qualification.md), [M2.5 policy boundaries](docs/audits/m2-5-acceptance-report.md) |
| Network isolation | Cilium endpoint policy and fresh Hubble `POLICY_DENIED` evidence distinguished blocked traffic from DNS, refusal and API failures; NET 6/6 in each hosted run | [Hosted qualification](docs/audits/m2-runtime-qualification.md), [M2.6 controls](docs/audits/m2-6-acceptance-report.md) |
| GitOps recovery | Exact Git revisions drove Aegis API deployment, port update and rollback; Flux corrected annotation drift automatically | [Hosted qualification](docs/audits/m2-runtime-qualification.md) |
| Evidence and cleanup | 4,593 and 4,663 runtime command receipts validated; both sanitized archives were independently downloaded and checked; owned resources were absent after each run | [Durable sanitized archives](docs/evidence/m2-8/), [evidence contract](docs/design/m2-evidence-contract.md) |
| Persistent recovery | Historical home-k3s experiments restored PostgreSQL and Authentik identity from encrypted backups after destructive tests, and checked replacement-host reconstruction | [Recovery runbooks](docs/runbooks/), [M1 audit](docs/audits/m1-baseline-audit.md) |

The two hosted jobs took **10m28s** and **11m40s**. Automatic drift correction took **8.7s** and **9.9s**; rollback recovery took **64.3s** and **82.9s**. These are two disposable-run observations, not production latency or a generalized recovery guarantee. The [qualification report](docs/audits/m2-runtime-qualification.md) records runner capacity, sampled resource use, artifact hashes and limits.

## Architecture

The [current architecture diagram](docs/architecture/README.md) separates three scopes:

1. **Application supply chain:** tagged `aegis-api` releases run tests and `go vet`, build amd64/arm64 images to a GHCR staging digest, scan both platform digests with Trivy, produce Syft SBOMs, sign the index digest with Cosign keyless identity, verify that identity, and promote the same digest to a semver tag. See the [release workflow](https://github.com/nhatminh06/aegis-api/blob/main/.github/workflows/release.yml).
2. **Platform environments:** `dev-kind` is disposable and uses Cilium Gateway ingress and Flux image automation. `home-k3s` is persistent, uses nginx ingress and manual image promotion, and hosts the documented backup/recovery experiments. They have separate control planes.
3. **Hosted integration profile:** a standard GitHub-hosted Ubuntu runner creates one disposable kind cluster with pinned Cilium, Flux, Kyverno and Aegis API dependencies plus synthetic clients. It is a reduced test profile, not a deployment of the complete home-k3s stack.

## How the system works

Flux reads this repository's desired state and reconciles Kubernetes objects. The application release pipeline publishes immutable signed images to GHCR; Flux selects or receives a digest, and Kyverno checks the selected Aegis API image at admission. Cilium enforces selected ingress policy and Hubble records policy verdicts. SOPS and age protect Git-managed Secret values; the persistent environment separately runs identity, observability and backup components. [Architecture details](docs/architecture/README.md) and [design decisions](docs/decisions/) explain where the environments deliberately diverge.

In hosted qualification, the reviewed `main` commit is both trusted harness and exact candidate, checked out separately. Flux reads an isolated, anonymous, read-only in-cluster Git fixture built from that candidate's pinned manifests. The fixture's generated update and rollback revisions are **not** the public candidate SHA or production Git transport.

## Security and reliability experiments

- **Signed but slow:** an intentionally regressed, signed and policy-admitted release triggered a Prometheus latency alert after about 1m59s of generated traffic. A human rollback through Git restored the selected digest; the [incident runbook](docs/runbooks/aegis-api-bad-release.md) explains timing and evidence limits.
- **Unsigned and unauthorized signer:** Kyverno produced distinct denials for an unsigned image and one signed by the wrong workflow. [Lab evidence](security-lab/unsigned-image/).
- **Lateral movement:** Cilium and Hubble showed selected traffic to Authentik PostgreSQL change from allowed to denied after policy correction. [Network lab](security-lab/network-lateral-movement/).
- **Mutable data loss:** Flux rebuilt database infrastructure after PVC/PV destruction, but only an encrypted backup restored the original rows and Authentik identity UUID. [Stateful recovery](docs/runbooks/stateful-lab-postgresql-backup-restore.md) · [identity recovery](docs/runbooks/home-k3s-authentik.md).
- **Gateway datapath failure:** packet traces isolated a Cilium Gateway handshake failure on home-k3s; an nginx control path succeeded, so the persistent environment uses nginx ingress. [Decision record](docs/decisions/0014-home-k3s-gateway-blocked-by-cilium-ingress-identity-bug.md).

## Reproducibility

For a repository-only check, install the tools listed in [the verifier](scripts/verify-repo.sh), then run `./scripts/verify-repo.sh`. This performs static policy, manifest, workflow, secret-scan and integration regression checks without creating a cluster. The [demo guide](docs/demo.md) walks through existing public evidence in five to ten minutes without cluster access.

An authorized operator can manually dispatch [runtime-integration.yml](.github/workflows/runtime-integration.yml) from reviewed `main` with `candidate_sha` equal to that exact full commit SHA. The workflow needs a standard `ubuntu-24.04` runner with at least four available CPUs, 2 GiB measured available physical memory and 12 GiB free disk; it enforces a 35-minute job ceiling, continuous resource monitoring, verified teardown and sanitized-only upload. A new run is a new experiment and requires the operator's authorization. The [existing archives](docs/evidence/m2-8/) can be validated without rerunning one.

## Technical decisions and trade-offs

- [Flux](docs/decisions/0001-use-flux.md) owns desired state; home-k3s promotion remains manual to avoid a persistent Git write credential.
- [Kyverno](docs/decisions/0005-use-kyverno-for-admission-policy.md) checks selected workload and image provenance; a signature proves the approved workflow produced an image, not that its behavior is correct.
- [SOPS and age](docs/decisions/0003-use-sops-age-for-secrets.md) encrypt Git-managed values; losing the age key or development CA remains a recovery-root problem.
- [Nginx ingress on home-k3s](docs/decisions/0015-home-k3s-nginx-ingress.md) reflects measured Cilium Gateway behavior on that host, not a claim that Gateway API fails generally.

## Evidence and documentation

The [M2.8 report](docs/audits/m2-runtime-qualification.md) links both successful jobs and records exact identities, case outcomes, measurements, artifact IDs and SHA-256 hashes. The two [small sanitized archives](docs/evidence/m2-8/) are retained in this repository after independent validation and secret scanning. Private raw hosted records were validated in each job but were **not** durably retained. GitHub's original seven-day artifacts may expire; these repository copies and the report remain public evidence. Historical [audit reports](docs/audits/), [runbooks](docs/runbooks/), and [interview stories](docs/portfolio.md) preserve earlier experiments and their qualifications.

## Limitations

This is a personal, single-node platform and reduced disposable CI profile, not a production availability or disaster-recovery guarantee. home-k3s depends on one host and is unavailable when that host is offline. The development CA is not publicly trusted. The demonstrated network policy covers selected ingress, not all traffic or egress. Signed images can still have defects. Git reconciliation cannot recreate mutable database rows without backups. Hosted timing and resource figures are sampled observations from two runs. M4 cloud deployment is optional and deferred; no AWS or Terraform infrastructure is part of this release.

## Technology stack

Kubernetes 1.36.1 kind node; K3s 1.36.3+k3s1; Flux 2.9.5; Cilium 1.20.0; Kyverno 1.20.0/chart 3.10.0; Helm 3.21.0 for qualified rendering; SOPS and age; cert-manager; Authentik; PostgreSQL; Prometheus and Grafana; Go; Trivy, Syft and Cosign. Exact integration dependencies and digests are in [the lock](integration/locks/dependencies-v1.json).
