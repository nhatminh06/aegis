# Aegis milestone roadmap

| Milestone | Outcome | Evidence |
| --- | --- | --- |
| M0 | Initial platform and failure labs established across dev-kind and home-k3s | [Architecture](architecture/README.md), [runbooks](runbooks/) |
| M1 | Repository correctness and security baseline hardened; historical claims qualified | [M1 audit](audits/m1-baseline-audit.md), [hardening report](audits/m1-hardening-report.md) |
| M2.2–M2.4 | Owned disposable lifecycle, Cilium/API baseline and Flux update, drift and rollback qualified locally | [M2.2](audits/m2-2-acceptance-report.md), [M2.4](audits/m2-4-acceptance-report.md) |
| M2.5–M2.6 | Kyverno ADM 11/11, SIG 9/9 and Cilium NET 6/6 qualified in owned disposable clusters | [M2.5](audits/m2-5-acceptance-report.md), [M2.6](audits/m2-6-acceptance-report.md) |
| M2.7 | Historical local evidence replay and sanitized archive validation completed offline | [M2.7](audits/m2-7-acceptance-report.md) |
| M2.8 | Two independent GitHub-hosted integrated runs passed on the same exact candidate; safe archives retained | [Hosted qualification](audits/m2-runtime-qualification.md), [archives](evidence/m2-8/) |
| M3 | Final portfolio presentation, current architecture, evidence-first demo and interview guide; final static CI and PR review required | [M3 acceptance](audits/m3-final-acceptance.md) |
| M4 | Optional cloud deployment, explicitly deferred | No AWS/Terraform work is included in this release |

Milestone reports preserve their original observations and failures. Hosted M2.8 did not rerun the full persistent home-k3s environment; M3 does not add new runtime qualification.
