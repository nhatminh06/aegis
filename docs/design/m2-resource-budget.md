# M2 resource budget and feasibility

Status: estimates and read-only host observations, **not runtime qualification**.
Observed 2026-12-01 America/Chicago; no image download or cluster creation.
The [architecture](m2-integration-ci-design.md) selects reduced option B.

## Measured local host facts

| Read-only observation | Value | Interpretation |
|---|---|---|
| `nproc`, `lscpu` | 12 logical CPUs; Intel i5-11400H, 6 cores / 12 threads, x86_64 | Host capacity, not reserved test compute |
| `free -h` | 15 GiB RAM; 9.0 GiB available; 15 GiB swap with 255 MiB used | Available memory is a point-in-time observation, not a guarantee |
| `df -h / /tmp` | Root 108 GiB available; /tmp is a 7.7 GiB tmpfs | Do not put cluster layers/checkouts/large artifacts in RAM-backed /tmp for runtime work |
| Docker info | Engine 29.10.0, 12 CPUs, 16,468,393,984 memory bytes, overlayfs | Host-native daemon; no separate VM cap observed |
| `docker system df` | Images 13.14 GB; container writable 65.55 MB; local volumes 5.226 GB; build cache 24.49 GB | Aggregate existing use only; shared layers prevent treating sums as exact physical disk use |
| Local version-only commands | kind 0.33.0, Helm 4.3.0, Flux CLI 2.10.0; kernel 7.3.4-1-cachyos; cgroup2fs | Installed CLI versions are not the repository's tested component pins; no install or cluster query was performed |

Only daemon metadata/storage totals were read, not cluster APIs or kubeconfig.
No preexisting images, volumes, workloads or caches were pruned. Existing
reclaimable storage is not part of the design's authorized capacity. For later
reviewed local runs, a user-selected disk-backed scratch directory must be
separate from source, recovery roots and existing Docker resources. This
assessment worktree in /tmp holds documentation only.

Do not use ambient kind/Helm/Flux binaries as qualified merely because they
exist. In particular, local kind differs from the config's 0.32.0 rationale
and Flux CLI differs from the deployed suite 2.9.5. M2.1 must select/review
matching test-tool versions and checksums; M2.0 neither changes versions nor
asserts compatibility. Kernel/cgroup observations do not establish privileged
kind, eBPF mount, Cilium or hosted-kernel compatibility; those are later
preflight/runtime checks, with no host sysctl/security weakening to force fit.

## Official hosted-runner facts

As checked on 2026-12-01, GitHub's [runner reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)
lists public-repository standard x64 Linux runners at **4 vCPU, 16 GB RAM,
14 GB SSD**; standard public-repository use is free. Select ubuntu-24.04,
not ubuntu-slim. Labels are rolling images: record actual image/OS/kernel and
Docker versions. The table is not proof of available disk or usable memory
after installed software; measure both before allocation.

[Actions limits](https://docs.github.com/en/actions/reference/limits) document
a six-hour hosted job limit and plan-dependent concurrency/storage; Free lists
20 standard concurrent jobs and 500 MB artifact storage. Do not infer the
operator's plan, remaining quota, or permission to spend money from these
public tables. This design uses one runtime job at a time, not the account's
whole concurrency allowance. [Artifact guidance](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/remove-workflow-artifacts)
states default retention is 90 days; propose seven days for these sanitized
test artifacts, within repository policy. No settings were changed.

## Option B working-set estimate

All values below are conservative planning ranges, not measured RSS/image
sizes. No chart/image contents were pulled to resolve them in M2.0.

| Consumer | Estimated incremental RAM | Notes |
|---|---|---|
| Single kind node/control plane, etcd, DNS, containerd | 1.5–2.5 GiB | Includes essential node services, not app controllers |
| Cilium agent/operator, no Relay/Gateway/L7 Envoy | 0.8–1.5 GiB | Kernel/BPF memory is not fully represented by pod requests |
| Flux source/kustomize/helm controllers | 0.4–0.9 GiB | Existing per-controller memory limits are 1 GiB, not measured usage |
| Kyverno admission, one replica + temporary install jobs | 0.6–1.2 GiB | Pinned chart must be rendered to validate optional-controller settings |
| App and two probe clients | 0.1–0.3 GiB | Keep existing app 100m CPU / 64Mi memory limit; no recursive-regression load |
| Host downloads/rendering/collection bursts | 0.6–1.1 GiB | Not counted twice as node Pods |
| Planning peak | approximately 5–8 GiB | Reserve 2+ GiB headroom outside the test working set |

Require at least 4 vCPU and **10 GiB available RAM before allocation**.
Current local observation (9.0 GiB) would fail that proposed conservative
floor; do not start a cluster there without a fresh passing measurement.
Swap is not counted as available capacity. Standard hosted capacity appears
plausible, but usable memory is unmeasured and the design is not qualified.

## Disk and pull accounting

| Budget item | Planning estimate | Accounting rule |
|---|---|---|
| Compressed external pull traffic | 2–4 GiB | Not the same as retained on-disk size; no bandwidth guarantee |
| Expanded images, host + kind-node stores | 5–7.5 GiB | Count duplicated stores if using docker pull + kind load; measure actual deduplication |
| Node writable state / etcd / container logs | 1–2 GiB | Cap logs; no PVC-backed databases |
| Tools, charts, checkout, rendered fixtures | 0.3–0.7 GiB | Official binaries and archives removed when no longer needed |
| Sanitized evidence before compression | <=0.25 GiB | Per-file output bounds and collector allowlist |
| Target incremental disk ceiling | **9 GiB** | Upper estimate can exceed this: fail/measure/split rather than assume fit |
| Required free-space reserve | **3 GiB** | Never consume the whole advertised disk |

Preflight free disk on the **actual Docker and workspace filesystems** must
be >=12 GiB, plus any separately measured installed-dependency growth. If two
paths share a filesystem, do not double-count free space. Monitor available
space and incremental allocated blocks every 10s; count tmpfs usage as memory.
14 GB advertised is about 13.0 GiB, leaving little slack. Do not use the local
108 GiB observation to claim a hosted job will fit. If the measured pin set
exceeds 9 GiB, choose explicitly assessed option C or reduce diagnostics/features;
never weaken assertions, silently pick smaller dependency versions or use paid
runners. Disk fit is the largest unresolved feasibility risk.

## Dependency/pull ledger to complete in M2.1

Existing runtime pins remain authoritative:

- kind node `kindest/node:v1.36.1@sha256:3489c7674813ba5d8b1a9977baea8a6e553784dab7b84759d1014dbd78f7ebd5`;
  kind 0.32.0 is mentioned in config rationale, not an executable checksum pin.
- Cilium chart 1.20.0 from helm.cilium.io; render exact agent/operator/init
  image set and record chart SHA-256 and OCI image digests before execution.
- Flux suite 2.9.5: source-controller 1.9.5, kustomize-controller 1.9.5,
  helm-controller 1.6.4 in committed generated manifests. Controller image
  tags currently lack digest pins; resolve and review test ledger digests.
- Kyverno chart 3.9.1; expected app 1.19.1. The CLI 1.19.1 pin alone does not
  prove the chart's rendered image versions, jobs or default replica count.
- aegis-api v0.1.5 index
  `sha256:71404813fa3521ebbb1ff25ae2e8ab67613ab40f6939612c9af775db3c044e77`.
- kubectl 1.36.5, kubeconform 0.8.0 and existing verifier tools retain M1 pins;
  kind/Helm/Flux runtime CLI checksums and any probe image digest need an
  explicit test ledger. No latest/version upgrade to fill a gap.

Expected new pulls are one node image, Cilium agent/operator plus chart init
images, three Flux images, Kyverno admission/init images and hook jobs,
aegis-api, and one small reusable probe image. Exact count, compressed sizes,
expanded layer sizes and signatures are **unmeasured**. Direct node pulls
avoid keeping an unnecessary host copy where feasible. Do not pull all six
Flux controllers, databases, Grafana/Prometheus, Envoy, Relay or a large tools
container. Signature metadata fetches are separate from runnable image pulls.

External endpoints include Docker Hub (node/probe if chosen), GHCR
(Flux/app/Kyverno as rendered), Quay (Cilium), Helm chart endpoints, GitHub
public source, and Sigstore trust/Rekor endpoints as verification requires.
Record actual resolved endpoints; outages/limits yield BLOCKED, not policy
PASS. Prefer no pull-cache reuse initially so cold-start cost is visible.

## Ceilings, stop conditions and timing

| Gate | Proposed hard limit / reaction |
|---|---|
| Preflight | >=4 available CPUs, >=2 GiB measured physical `MemAvailable` for the monitored M2.5/M2.6/M2.8 profile, >=12 GiB free disk on relevant filesystem; else BLOCKED before creation |
| Workload footprint | >8 GiB incremental memory for 30s, available RAM <2 GiB for 30s, OOM kill or node pressure => FAIL resource gate and cleanup |
| Disk | Incremental >9 GiB or free space <3 GiB => stop allocation/pulls, diagnostics bounded, cleanup |
| Startup | 12 min total; node <=5 min, Cilium <=5 min, later controllers within remaining bounded deadline; independent phase maxima are not all additive allowances |
| Assertions | Source/app <=180s each; drift <=120s; policy realization <=60s; probe max5s; global workload deadline25min wins |
| Teardown | <=180s reserved; failure/non-observation prevents qualification |
| Evidence | <=250 MiB raw allowlisted output; <=20 MiB compressed upload/run, seven-day retention; overflow/upload/quota error => non-success |
| Overall | Job35min; workload25 + diagnostics2 + cleanup3 + finalize/upload2 + slack3; no six-hour platform-limit dependence |

For M2.5 and its explicitly marked M2.6 network profile, `monitored-memory-v1` replaces the historical 10 GiB startup
floor with 2 GiB of measured physical `MemAvailable` at admission. Previous
M2.5 runs used at most 1.48 GiB incremental memory in the latest formal retry;
the floor now matches the existing emergency threshold rather than an
unmeasured capacity estimate. Swap does not count. The 4 CPU and disk gates
remain. During execution, independent sampling stops on memory below 2 GiB
or incremental use above 8 GiB for 30 seconds, OOM, node pressure, missing
monitoring, or existing disk and time limits. M2.2–M2.4 configurations
retain their 10 GiB startup floor.

Target end-to-end 15–25min is an estimate, not a performance promise. CPU
saturation during startup is expected; record CPU time/throttling and use
deadlines/pressure rather than declare failure merely at 100% CPU. Poll host
MemAvailable, Docker/node memory, pressure/restarts and per-filesystem disk;
API metrics-server is not assumed installed. Record sample interval, units,
start/peak/end and measurement method; do not sum incompatible RSS/cgroup
figures or infer capacity from Kubernetes requests.

At one 20 MiB artifact/day retained seven days, projected steady-state use is
140 MiB; reruns/lanes and existing artifacts add to that. This is a quota
planning example, not inspection of account usage. No paid service is selected.
M2.8 measured the completed hosted scenario on standard `ubuntu-24.04`; see the
[runtime qualification report](../audits/m2-runtime-qualification.md) for two
actual runner resource observations and the retained 35-minute ceiling.
