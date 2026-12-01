# 12. A dedicated, narrowly-scoped Git write credential for image automation

## Status

Accepted

## Context

`docs/decisions/0009-minimize-runtime-git-credentials.md` established that
no runtime Git credential is needed at all: `GitRepository/flux-system`
reads this public repository anonymously, and every controller that
reconciles cluster state only ever reads.

Flux Image Automation breaks that property by necessity. `ImageUpdateAutomation`
records the version selected by ImagePolicy and commits the chosen digest back into
this repository — an operation anonymous HTTPS cannot perform. Some Git
write capability has to exist somewhere in the cluster for that to happen
at all.

Inspecting the installed `image.toolkit.fluxcd.io/v1` CRD directly (not
assumed from documentation) showed `ImageUpdateAutomation.spec` has no
credential field of its own: `spec.sourceRef` names a `GitRepository`, and
whatever that `GitRepository`'s `spec.secretRef` holds is the only
credential the automation controller ever uses, for both checkout and
push. Attaching write credentials to `GitRepository/flux-system` — the
same object every Kustomization already reads through — would put a
write-capable secret on the one object ADR 0009 specifically emptied out.

## Decision

A second, dedicated `GitRepository/aegis-api-image-writer` (`flux-system`
namespace) exists for exactly one purpose: being the `sourceRef` for
`ImageUpdateAutomation/aegis-api`. `GitRepository/flux-system` is
untouched — still no `secretRef`, still read anonymously, still what every
Kustomization uses.

The credential is a **fine-grained GitHub personal access token**, scoped
to only `nhatminh06/aegis`, with exactly one permission: **Contents: Read
and write**. Not repository admin, not other repositories, not
organization-level access, not the classic account-wide PAT scope ADR
0009 already flagged as a problem once.

### Why a PAT and not an SSH deploy key

A repository-scoped SSH deploy key with write access was the first design
and was actually created and registered on GitHub before being reverted.
SSH turned out to be blocked in this network — confirmed empirically, not
assumed: `ssh -T git@github.com` and the documented `ssh.github.com:443`
fallback both timed out during the banner exchange, tested both from the
development workstation and from inside the cluster via a throwaway pod.
The deploy key was deleted from GitHub once this was confirmed, since an
unusable-from-this-network write-capable key sitting registered is pure
risk with no offsetting benefit. A fine-grained PAT over HTTPS was the
remaining officially-supported option, and HTTPS is confirmed working
throughout this project.

The tradeoff accepted: fine-grained PATs cannot be created via the GitHub
API or `gh` CLI — only through the web UI — so provisioning this
credential is a manual, one-time human step, unlike the deploy key which
could have been created entirely by tooling.

## Storage

Not SOPS-encrypted in Git. The age key that decrypts every `*.enc.yaml` in
this repository and the Git-write credential are kept as separate trust
domains on purpose — the same reasoning already applied to the development
CA key in `docs/decisions/0011-development-ca-trust-root.md`. Encrypting
the writer token into the repository it can write to would mean whatever
already holds the age key (Flux, at runtime) could also reach a credential
capable of pushing to that same repository, collapsing a separation this
project has otherwise been careful to keep.

Instead it is restored off-cluster, the same restore-not-regenerate shape
as the age key and the CA key: `scripts/bootstrap-image-writer.sh` reads
the token from a local file (`~/.config/aegis/git-writer/token` by
default, `0600`) and creates `Secret/aegis-api-image-writer` in
`flux-system`. Unlike the other two, there is no `--init` path that
generates this credential — fine-grained PAT creation requires the GitHub
web UI, so the one-time provisioning step happens outside any script in
this repository.

## Recovery implications

- **Cluster loss, workstation intact**: `bootstrap-image-writer.sh`
  restores the same token; image automation resumes writing with the same
  identity and scope.
- **Token expiry or revocation**: `ImageUpdateAutomation` and
  `GitRepository/aegis-api-image-writer` report a failed condition;
  `GitRepository/flux-system` and every Kustomization it drives are
  entirely unaffected, because they never reference this credential.
- **Workstation loss**: the token is gone from local storage but still
  exists on GitHub until explicitly revoked there; a fresh one can be
  generated on GitHub's side and restored the same way.

## Security impact — stated plainly

**Before this decision**: no Git write credential existed anywhere in the
cluster.

**After**: dev-kind holds a fine-grained PAT configured for Contents: Read
and write on `nhatminh06/aegis`. Its live grants, expiry, and revocation
state were not inspected in M1. The dedicated Secret and GitRepository
separate normal consumers; they do not isolate a compromised controller
with access to Secrets in the same namespace.

Four distinct boundaries apply:

1. **GitHub authorization:** the token is repository-scoped, not file- or
   path-scoped. A stolen token may modify other repository content and
   branches within its actual grants. No Workflows or administration grant
   is intended; those restrictions do not protect policy YAML or scripts
   writable with Contents permission.
2. **Flux configuration:** `update.path: ./apps/aegis-api`, the policy
   selector, and Setters determine ordinary controller edits. They are not
   cryptographic or GitHub-enforced path authorization. The controller
   checks out and pushes main directly in the current design.
3. **Branch enforcement:** public GitHub metadata inspected on 2026-12-01
   reports main unprotected, required checks off, and no listed rulesets.
   CI runs and Renovate's `automerge: false` are not mandatory review or
   required-check enforcement for arbitrary direct pushes. Private account
   permissions and organization settings were not inspected.
4. **Admission:** Kyverno verifies images matching the configured namespace,
   labels, image pattern, digest, and signing identity while its policy is
   intact. Repository write access can modify or remove policy definitions,
   Flux sources, or workload labels, so admission is not an independent
   defense against compromise of the repository that manages it.

**home-k3s also trusts this repository.** It has no writer PAT or image
automation, reducing local credential exposure and accidental promotion;
it is not isolated from a stolen dev-kind writer. Such a writer can
potentially change home-k3s desired state, shared admission policies, or
other configuration consumed by its anonymous reader.

### Future enforcement recommendations (not implemented in M1)

Protect main with required reviews and status checks, restrict bypass and
direct pushes, and test those rules against both human and automation
identities. The current direct-to-main automation would need a reviewed
promotion branch/PR design; simply enabling required PRs can break it.
Protect policy and workflow ownership with review rules where supported,
and avoid giving the writer a bypass that defeats the review boundary.

A repository-limited GitHub App installation token offers short lifetimes
and distinct identity, but still no file-path authorization. Its token
issuer and private key create operational responsibilities. Compare that
with a short-expiry fine-grained PAT and documented renewal/revocation.
Revocation stops future authenticated writes; it does not undo malicious
commits already pushed or reconciled. Inspect repository and cluster state
under separate incident authorization after suspected compromise.

M1 changes documentation only: no credentials, branch settings, or promotion
architecture are changed. Live reconciliation remains UNVERIFIED.

## Alternatives considered

- **Classic PAT**: rejected outright — ADR 0009 already identified this
  exact problem (`repo` scope reaching every repository) and removed one.
  Reintroducing it here for a narrower purpose would be a regression.
- **GitHub App installation token**: the most granular and rotation-friendly
  option, but requires registering and installing a GitHub App — real
  operational weight for a single personal repository that a fine-grained
  PAT already covers adequately.
- **Push to a review branch instead of `main`**: considered and rejected
  for this milestone specifically because the goal is proving the full
  automated chain end-to-end (see the engineering log for this milestone).
  A review-branch model is a legitimate stronger-control alternative and
  worth revisiting if this repository's trust model changes.
