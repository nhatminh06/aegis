"""Offline contracts only. This module never executes Kubernetes or Docker."""
from datetime import datetime, timezone
import hashlib
import json
import os
import pwd
import stat
from pathlib import Path
import re
import subprocess
from urllib.parse import urlsplit
from uuid import UUID

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = "https://github.com/nhatminh06/aegis"
SHA = r"[0-9a-f]{40}"
SHA256 = r"[0-9a-f]{64}"
REQUIRED = {
    "kind", "node", "kubectl", "helm", "cilium-chart", "cilium-agent",
    "cilium-operator", "flux-source", "flux-kustomize", "flux-helm",
    "kyverno-chart", "kyverno-admission", "kyverno-init", "aegis-api",
    "network-probe", "composition-inventory",
}
SOURCES = {
    "git-fixture": ("https://registry-1.docker.io/v2/alpine/git/",),
    "kind": ("https://github.com/kubernetes-sigs/kind/",),
    "node": ("https://registry-1.docker.io/v2/kindest/node/", "https://github.com/kubernetes-sigs/kind/"),
    "kubectl": ("https://dl.k8s.io/",),
    "helm": ("https://get.helm.sh/", "https://github.com/helm/helm/"),
    "cilium-chart": ("https://helm.cilium.io/",),
    "cilium-agent": ("https://quay.io/cilium/",),
    "cilium-operator": ("https://quay.io/cilium/",),
    "flux-source": ("https://ghcr.io/fluxcd/",),
    "flux-kustomize": ("https://ghcr.io/fluxcd/",),
    "flux-helm": ("https://ghcr.io/fluxcd/",),
    "kyverno-chart": ("https://kyverno.github.io/kyverno/",),
    "kyverno-admission": ("https://ghcr.io/kyverno/", "https://reg.kyverno.io/kyverno/"),
    "kyverno-init": ("https://ghcr.io/kyverno/", "https://reg.kyverno.io/kyverno/"),
    "kyverno-migration": ("https://reg.kyverno.io/kyverno/",),
    "kyverno-readiness": ("https://ghcr.io/kyverno/",),
    "kyverno-readiness-latest": ("https://ghcr.io/kyverno/",),
    "aegis-api": ("https://ghcr.io/nhatminh06/aegis-api",),
    "network-probe": ("https://registry-1.docker.io/v2/library/busybox/",),
    "composition-inventory": ("https://github.com/nhatminh06/aegis/",),
    "flux-cli": ("https://github.com/fluxcd/flux2/",),
    "cosign": ("https://github.com/sigstore/cosign/",),
}


class Invalid(ValueError):
    """A rejected input, not a runtime observation."""


def require(condition, message):
    if not condition:
        raise Invalid(message)


def load_json(path):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    return json.loads(Path(path).read_text(), object_pairs_hook=unique,
                      parse_constant=lambda _: (_ for _ in ()).throw(Invalid("nonfinite JSON")))


def validate_schema(value, schema, path="$", document=None):
    """Enforce the closed subset used by our schemas, not arbitrary JSON Schema."""
    document = document or schema
    known = {"$schema", "$id", "$defs", "$ref", "title", "description", "type",
             "properties", "required", "additionalProperties", "items", "enum",
             "pattern", "minimum", "maximum", "minLength", "minItems", "uniqueItems"}
    require(not set(schema) - known, "unsupported schema keyword")
    if "$ref" in schema:
        ref = schema["$ref"]
        require(ref.startswith("#/$defs/"), "external schema reference forbidden")
        return validate_schema(value, document["$defs"][ref[8:]], path, document)
    types = {"object": type(value) is dict, "array": type(value) is list,
             "string": type(value) is str, "integer": type(value) is int,
             "boolean": type(value) is bool, "null": value is None}
    if "type" in schema:
        allowed = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        require(all(t in types for t in allowed), "unsupported schema type")
        require(any(types[t] for t in allowed), path + ": incorrect type")
    if "enum" in schema:
        require(value in schema["enum"], path + ": unsupported value")
    if type(value) is dict:
        props = schema.get("properties", {})
        require(set(schema.get("required", [])) <= value.keys(), path + ": missing field")
        if schema.get("additionalProperties") is False:
            require(not set(value) - props.keys(), path + ": unknown field")
        for key in value.keys() & props.keys():
            validate_schema(value[key], props[key], path + "." + key, document)
    if type(value) is list:
        require(len(value) >= schema.get("minItems", 0), path + ": empty list")
        if schema.get("uniqueItems"):
            require(len({json.dumps(v, sort_keys=True) for v in value}) == len(value), path + ": duplicates")
        for item in value:
            validate_schema(item, schema.get("items", {}), path + "[]", document)
    if type(value) is str:
        require(len(value) >= schema.get("minLength", 0), path + ": empty string")
        if "pattern" in schema:
            require(re.fullmatch(schema["pattern"], value) is not None, path + ": invalid format")
    if type(value) is int:
        require(value >= schema.get("minimum", value), path + ": below minimum")
        require(value <= schema.get("maximum", value), path + ": above maximum")


def check(value, schema_name):
    validate_schema(value, load_json(ROOT / "contracts" / schema_name))


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def safe_path(value, root):
    """Reject lexical traversal and every symlink component, including dangling links."""
    p, root = Path(value), Path(root)
    require(p.is_absolute() and root.is_absolute(), "absolute paths required")
    require(".." not in p.parts and ".." not in root.parts, "path traversal")
    for candidate in (root, p):
        for component in (candidate, *candidate.parents):
            require(not component.is_symlink(), "symlink component forbidden")
    require(p != root and p.is_relative_to(root), "path outside approved root")
    require(p.resolve().is_relative_to(root.resolve()), "resolved path escape")
    return p


def read_artifact(directory, relative, limit=2 * 1024**2):
    """Descriptor-relative, no-follow traversal avoids path-swap escapes while reading."""
    root, leaf = Path(directory), Path(relative)
    require(root.is_absolute() and not leaf.is_absolute() and ".." not in (*root.parts, *leaf.parts), "unsafe artifact path")
    require(leaf.parts and str(leaf) != ".", "artifact file required")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        parts = (*root.parts[1:], *leaf.parts)
        for index, part in enumerate(parts):
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            if index < len(parts) - 1:
                flags |= os.O_DIRECTORY
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        import stat
        require(stat.S_ISREG(os.fstat(fd).st_mode), "artifact is not a regular file")
        with os.fdopen(os.dup(fd), "rb") as stream:
            data = stream.read(limit + 1)
        require(len(data) <= limit, "artifact overflow")
        return data
    except OSError as exc:
        raise Invalid("missing/unsafe artifact") from exc
    finally:
        os.close(fd)


def validate_config(config, approved_root):
    check(config, "input-v1.schema.json")
    root = Path(approved_root)
    # Only this account's dedicated cache root is added; HOME is not trusted.
    cache_root = Path(pwd.getpwuid(os.getuid()).pw_dir) / ".cache/aegis-integration-runs"
    if root == cache_root:
        try:
            info = root.lstat()
        except OSError as exc:
            raise Invalid("missing dedicated cache scratch root") from exc
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
                and stat.S_IMODE(info.st_mode) == 0o700, "cache scratch root must be owned and 0700")
    else:
        require(root.is_relative_to("/tmp") or root.is_relative_to("/home/runner/work/_temp"), "unapproved temporary root")
    require(config["repository"] == REPOSITORY, "repository not approved")
    run = config["run_id"]
    require(config["cluster_name"] == "aegis-ci-" + run, "cluster name/run mismatch")
    require(config["context"] == "kind-" + config["cluster_name"], "unexpected context")
    directory = safe_path(config["run_dir"], approved_root)
    require(directory == Path(approved_root) / run, "run directory mismatch")
    for key, leaf in (("kubeconfig", "kubeconfig"), ("artifacts", "artifacts"),
                      ("kind_config", "kind.yaml")):
        require(safe_path(config[key], directory) == directory / leaf, "run-specific path required")
    require(config["ownership_marker"] == "aegis.integration/v1:" + run, "ownership marker mismatch")
    require(config["docker_context"] != "default", "ambiguous Docker context")
    require(config["lock_reference"] == "integration/locks/dependencies-v1.json", "unknown lock reference")
    budgets = config["resources"]
    if config.get("m26_network_profile"):
        require(config.get("m25_resource_contract") == "monitored-memory-v1",
                "M2.6 monitored resource contract required")
    if config.get("hosted_runtime"):
        require(config.get("m26_network_profile") == "cilium-ingress-v1" and
                config["candidate_commit"] == config["harness_revision"] and
                type(config.get("hosted_run_id")) is str and
                re.fullmatch(r"[0-9]+", config["hosted_run_id"]) and
                type(config.get("hosted_attempt")) is int and config["hosted_attempt"] >= 1,
                "hosted reviewed-main source contract required")
    if config.get("m25_resource_contract"):
        require(budgets["min_memory_bytes"] == 2 * 1024**3, "M2.5 startup memory floor mismatch")
    else:
        require(budgets["min_memory_bytes"] >= 10 * 1024**3, "legacy startup memory floor")
    require(budgets["min_disk_bytes"] >= budgets["max_incremental_disk_bytes"] + budgets["reserve_disk_bytes"], "conflicting disk budget")
    timeouts = config["timeouts"]
    require(sum(v for k, v in timeouts.items() if k != "job_seconds") <= timeouts["job_seconds"], "timeout sum exceeds job")
    require(set(config["test_selection"]) <= set(test_ids()) | set(LIFECYCLE_TESTS), "unknown test selection")
    return config


def test_ids():
    return load_json(ROOT / "contracts" / "test-matrix-v1.json")["required"]


def validate_lock(lock, runtime=False):
    check(lock, "lock-v1.schema.json")
    entries = lock["dependencies"]
    names = [e["name"] for e in entries]
    require(len(names) == len(set(names)), "duplicate dependency")
    require(REQUIRED <= set(names), "missing required dependency")
    for e in entries:
        require(e["name"] in SOURCES, "unknown dependency")
        expected = "executable" if e["name"] in {"kind", "kubectl", "helm", "flux-cli", "cosign"} else "chart" if e["name"].endswith("-chart") else "inventory" if e["name"] == "composition-inventory" else None
        require(e["artifact_type"] in ({expected} if expected else {"image-index", "image-manifest"}), "dependency artifact type mismatch")
        def trusted(url):
            prefixes = SOURCES[e["name"]]
            prefixes += tuple(p.replace(urlsplit(p).netloc + "/", urlsplit(p).netloc + "/v2/") for p in prefixes if p.startswith(("https://ghcr.io/", "https://reg.kyverno.io/", "https://quay.io/")))
            return any(url == prefix.rstrip("/") or url.startswith(prefix if prefix.endswith("/") else prefix + "/") for prefix in prefixes)
        require(trusted(e["source"]), "untrusted dependency source")
        require(urlsplit(e["source"]).username is None and urlsplit(e["source"]).password is None, "credential-bearing URL")
        if e["name"] in REQUIRED:
            require(e["required"], "required dependency demoted")
        if e["status"] == "RESOLVED":
            require(e["version"] is not None and e["version"] != "latest", "exact version required")
            require(e["digest"] is not None and e["verification_source"] is not None, "missing integrity information")
            require(e["verification_method"] != "unverified" and e["evidence_sha256"] is not None, "unverified integrity")
            api = {"kind": "kubernetes-sigs/kind", "helm": "helm/helm", "flux-cli": "fluxcd/flux2", "cosign": "sigstore/cosign"}.get(e["name"])
            require(trusted(e["verification_source"]) or bool(api and e["verification_source"].startswith("https://api.github.com/repos/" + api + "/")), "untrusted verification source")
            if e["artifact_type"] == "image-index":
                require(e["platform_digest"] is not None, "index requires architecture-specific digest")
            if e["artifact_type"] in {"executable", "chart"}:
                require(e["verification_method"] == "published-sha256", "published artifact checksum required")
            if e["artifact_type"] in {"image-index", "image-manifest"}:
                require(e["verification_method"] == "registry-manifest-sha256", "registry manifest verification required")
        if runtime and e["required"]:
            require(e["status"] == "RESOLVED" and e["compatible"], "runtime dependency unresolved/incompatible: " + e["name"])
    return lock


def validate_candidate(config, facts):
    check(facts, "checkout-v1.schema.json")
    require(facts["repository"] == config["repository"] == REPOSITORY, "candidate repository mismatch")
    require(facts["commit"] == config["candidate_commit"], "candidate commit mismatch")
    if config["candidate_tree"] is not None:
        require(facts["tree"] == config["candidate_tree"], "candidate tree mismatch")
    require(facts["clean"], "dirty candidate")
    # A local checkout does not establish that an anonymous Flux fetch will work.
    return {"url": config["repository"] + ".git", "commit": facts["commit"],
            "tree": facts["tree"], "remote_fetchability": "UNVERIFIED"}


def inspect_checkout(directory):
    """Read Git object identity only; no credentials, remote queries or checkout mutations."""
    def git(*args):
        return subprocess.run(["git", "-C", str(directory), *args], check=True,
                              capture_output=True, text=True).stdout.strip()
    return {"commit": git("rev-parse", "HEAD"), "tree": git("rev-parse", "HEAD^{tree}"),
            "clean": not bool(git("status", "--porcelain"))}


def revision_sha(revision):
    require(type(revision) is str, "missing revision")
    match = re.fullmatch(r"(?:[A-Za-z0-9_./-]+@)?sha1:([0-9a-f]{40})", revision)
    require(match is not None, "malformed or moving revision")
    return match[1]


def validate_revisions(expected, source, applied):
    require(re.fullmatch(SHA, expected) is not None, "invalid expected SHA")
    require(revision_sha(source) == expected, "fetched revision mismatch")
    require(revision_sha(applied) == expected, "applied revision mismatch")


def validate_ownership(config, marker, observed, state):
    check(marker, "ownership-v1.schema.json")
    check(observed, "identity-v1.schema.json")
    require(marker["run_id"] == config["run_id"] and marker["marker"] == config["ownership_marker"], "missing/mismatched ownership")
    require(marker["state"] in state, "invalid lifecycle state")
    require(marker["cluster_name"] == config["cluster_name"], "cleanup target mismatch")
    expected = marker["identity"]
    require(expected == observed, "cluster identity mismatch")
    require(observed["context"] == config["context"], "context mismatch")
    require(observed["docker_context"] == config["docker_context"] != "default", "ambiguous Docker context")
    require(observed["docker_endpoint"] == config["docker_endpoint"], "Docker endpoint mismatch")
    try:
        port = urlsplit(observed["api_endpoint"]).port
        uid = str(UUID(observed["kube_system_uid"]))
    except ValueError as exc:
        raise Invalid("malformed cluster identity") from exc
    require(port is not None and 1 <= port <= 65535 and uid == observed["kube_system_uid"], "invalid endpoint/UID")
    return True


def command(config, tool, action, approved_root, marker=None, observed=None, extra=(), environment=None):
    """Return argv only. No shell and no execution; fixed operations avoid connection overrides."""
    validate_config(config, approved_root)
    require(config["execution_mode"] == "runtime-plan", "command planning disabled")
    require(not extra, "caller-supplied arguments forbidden")
    require(not set(environment or {}) & {"KUBECONFIG", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"}, "ambient connection overrides")
    if tool == "kind" and action == "create":
        check(marker, "ownership-v1.schema.json")
        require(marker is not None and marker.get("run_id") == config["run_id"] and marker.get("marker") == config["ownership_marker"] and marker.get("state") == "CONFIGURED" and marker.get("cluster_name") == config["cluster_name"], "allocation ownership missing")
        require(observed is None, "cannot create an existing cluster")
        require(marker["identity"] is None, "allocation already has cluster identity")
        argv = ["kind", "create", "cluster", "--name", config["cluster_name"], "--config", config["kind_config"], "--kubeconfig", config["kubeconfig"]]
        return {"argv": argv, "environment": {"DOCKER_CONTEXT": config["docker_context"], "KUBECONFIG": config["kubeconfig"]}}
    require(marker is not None and observed is not None, "cluster ownership proof required")
    validate_ownership(config, marker, observed, {"READY"} if tool != "kind" else {"TEARDOWN_REQUESTED"})
    if tool == "kubectl" and action == "inspect":
        return {"argv": ["kubectl", "--kubeconfig", config["kubeconfig"], "--context", config["context"], "get", "pods", "--namespace", "aegis-api"], "environment": {"KUBECONFIG": config["kubeconfig"]}}
    if tool == "kind" and action == "delete":
        return {"argv": ["kind", "delete", "cluster", "--name", config["cluster_name"], "--kubeconfig", config["kubeconfig"]], "environment": {"DOCKER_CONTEXT": config["docker_context"], "KUBECONFIG": config["kubeconfig"]}}
    raise Invalid("unsupported command; no arbitrary operations")


def timestamp(value):
    require(type(value) is str and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z", value), "RFC3339 UTC timestamp required")
    try:
        result = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise Invalid("invalid timestamp") from exc
    return result


def validate_resources(observation, budget, now, expected_docker=None, startup_floor=True):
    check(observation, "resources-v1.schema.json")
    validate_schema(budget, load_json(ROOT / "contracts/input-v1.schema.json")["properties"]["resources"])
    if expected_docker is not None:
        for key in ("docker_context", "docker_endpoint", "docker_daemon_id_sha256"):
            require(observation[key] == expected_docker[key], "Docker resource identity mismatch: " + key)
    require(now.tzinfo is not None, "trusted UTC clock required")
    age = (now - timestamp(observation["observed_at"])).total_seconds()
    require(-5 <= age <= 60, "stale/future resource observation")
    require(observation["available_memory_bytes"] <= observation["host_memory_bytes"], "available exceeds host capacity")
    require(observation["docker_available_memory_bytes"] <= observation["docker_memory_bytes"], "available exceeds Docker capacity")
    require(min(observation["logical_cpus"], observation["docker_cpus"]) >= budget["min_cpus"], "insufficient CPUs")
    # Explicit M2.5 development exception; formal and other profiles retain their startup floor.
    development = expected_docker is not None and expected_docker.get("development_resource_exception") == "M2.5-development-memory-20261205"
    if startup_floor and not development:
        require(min(observation["available_memory_bytes"], observation["docker_available_memory_bytes"]) >= budget["min_memory_bytes"], "insufficient available memory")
    require(min(observation["available_disk_bytes"], observation["docker_available_disk_bytes"]) >= budget["min_disk_bytes"], "insufficient available disk")


def runtime_admission(config, lock, observation, approved_root, now):
    validate_config(config, approved_root)
    require(config["execution_mode"] == "runtime-plan", "runtime mode not requested")
    require(config["lock_sha256"] == fingerprint(lock), "lock fingerprint mismatch")
    require(set(config["test_selection"]) == set(test_ids()), "mandatory runtime cases omitted")
    admit_dependencies(lock, "M2.8")
    validate_resources(observation, config["resources"], now, config)
    # Still not authorization, cluster creation, remote fetchability or runtime qualification.
    return {"status": "OFFLINE_ADMISSION_ONLY", "remote_fetchability": "UNVERIFIED"}


def validate_evidence(evidence, directory, config, profile="M2.8", retained_directory=None):
    require(profile in {"M2.2", "M2.8"}, "unsupported evidence profile")
    lifecycle = profile == "M2.2"
    require(set(config["test_selection"]) == set(LIFECYCLE_TESTS if lifecycle else test_ids()), "evidence/configuration profile mismatch")
    check(evidence, "lifecycle-evidence-v1.schema.json" if lifecycle else "evidence-v1.schema.json")
    if lifecycle and "execution" in evidence:
        from integration.harness.lifecycle import validate_execution_fields
        validate_execution_fields(evidence, config)
    require(Path(directory) == Path(config["artifacts"]), "evidence directory mismatch")
    for key, expected in (("candidate_commit", config["candidate_commit"]),
                          ("candidate_tree", config["candidate_tree"]),
                          ("harness_revision", config["harness_revision"]),
                          ("run_id", config["run_id"]), ("lock_sha256", config["lock_sha256"])):
        require(evidence[key] == expected, "evidence identity mismatch: " + key)
    require(evidence["configuration_sha256"] == fingerprint(config), "configuration fingerprint mismatch")
    if retained_directory is not None:
        require(lifecycle, "retained directory is lifecycle-only")
        import stat
        retained = Path(retained_directory)
        info = retained.stat()
        require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700, "retained artifacts must be private")
        safe_path(str(retained / "observations.json"), retained)
        directory = retained
    ids = [case["test_id"] for case in evidence["tests"]]
    require(len(ids) == len(set(ids)), "duplicate test identifiers")
    require(set(ids) == set(LIFECYCLE_TESTS if lifecycle else test_ids()), "mandatory evidence missing/unknown")
    artifacts = {}
    for item in evidence["artifacts"]:
        require(item["path"] not in artifacts, "duplicate artifact")
        require(not Path(item["path"]).is_absolute(), "relative artifact path required")
        p = safe_path(str(Path(directory) / item["path"]), directory)
        data = read_artifact(directory, item["path"], 8 * 1024**2 if item["path"] == "observations.json" else 2 * 1024**2)
        require(len(data) == item["bytes"], "artifact size mismatch")
        require(hashlib.sha256(data).hexdigest() == item["sha256"], "artifact checksum mismatch")
        require(item["sanitized"], "unsanitized artifact")
        artifacts[item["path"]] = item
    for case in evidence["tests"]:
        start, end = case["started_at"], case["finished_at"]
        if start is None:
            require(end is None and case["duration_ms"] is None and case["outcome"] in {"NOT_RUN", "BLOCKED", "UNVERIFIED"}, "unexecuted test cannot pass")
        else:
            require(end is not None and case["duration_ms"] is not None, "incomplete execution times")
            elapsed = (timestamp(end) - timestamp(start)).total_seconds() * 1000
            require(elapsed >= 0 and case["duration_ms"] <= elapsed + 1000, "contradictory times/duration")
        for ref in case["output_refs"]:
            require(ref in artifacts, "unknown output reference")
        for assertion in case["assertions"]:
            require(assertion["passed"] == (assertion["expected"] == assertion["observed"]), "false assertion result")
        if case["outcome"] == "PASS":
            require(case["assertions"] and case["output_refs"] and case["actual_result"] == case["expected_result"], "PASS without behavior/evidence")
            require(all(a["passed"] for a in case["assertions"]), "PASS with failed assertion")
        if case["outcome"] == "NOT_RUN":
            require(start is None and case["actual_result"] is None, "NOT_RUN contradicts execution")
    if evidence["outcome"] == "PASS":
        require(evidence["record_kind"] == "runtime", "synthetic fixtures never qualify runtime")
        require(all(t["outcome"] == "PASS" for t in evidence["tests"]), "overall false PASS")
        cleanup = evidence["cleanup"]
        require(cleanup["outcome"] == "PASS" and cleanup["attempted"] and cleanup["verified_absent"] and cleanup["observations"], "cleanup not verified")
        require(cleanup["run_id"] == config["run_id"] and cleanup["cluster_name"] == config["cluster_name"], "cleanup ownership mismatch")
        require(all(ref in artifacts for ref in cleanup["observations"]), "missing cleanup observation artifact")
        require(evidence["resource_observations"], "missing resource observations")
        validate_resources(evidence["resource_observations"][0], config["resources"], min(timestamp(t["started_at"]) for t in evidence["tests"]), config)
        if not lifecycle:
            validate_revisions(config["candidate_commit"], evidence["source"]["fetched_revision"], evidence["source"]["applied_revision"])
        require(evidence["cluster_identity"] is not None and evidence["cluster_identity"]["context"] == config["context"], "missing/wrong cluster identity")
        local = lifecycle and evidence.get("execution", {}).get("local_process_result") == "success"
        require(evidence["workflow_result"] == "success" or (local and evidence["workflow_result"] == "UNVERIFIED"), "workflow not qualified")
        identity = evidence["cluster_identity"]
        marker = dict(run_id=config["run_id"], marker=config["ownership_marker"], cluster_name=config["cluster_name"], state="DELETED", identity=identity)
        validate_ownership(config, marker, identity, {"DELETED"})
    if lifecycle:
        validate_lifecycle_fields(evidence, artifacts, config)
    return evidence["outcome"] == "PASS"


LIFECYCLE_TESTS = ("LIFE-01", "LIFE-02", "CLEAN-01")
LIFECYCLE_DEPS = {"kind", "node", "kubectl"}
APPLICATION_DEPS = LIFECYCLE_DEPS | {"helm", "cilium-chart", "cilium-agent", "cilium-operator", "aegis-api", "network-probe", "composition-inventory"}
FLUX_DEPS = APPLICATION_DEPS | {"flux-source", "flux-kustomize", "flux-helm"}
ADMISSION_DEPS = FLUX_DEPS | {"kyverno-chart", "kyverno-admission", "kyverno-init", "kyverno-migration", "kyverno-readiness", "kyverno-readiness-latest"}
PROFILE_DEPS = {"M2.2": LIFECYCLE_DEPS, "M2.3": APPLICATION_DEPS, "M2.4": (FLUX_DEPS - {"flux-helm"}) | {"git-fixture"},
                "M2.5": (FLUX_DEPS - {"flux-helm"}) | {"git-fixture", "cosign", "kyverno-chart", "kyverno-admission", "kyverno-init"}, "M2.6": ADMISSION_DEPS, "M2.8": ADMISSION_DEPS}
VERSIONS = {"cosign": "2.6.5", "git-fixture": "2.49.1", "kind": "0.32.0", "node": "1.36.1", "kubectl": "1.36.5", "helm": "3.21.0",
            "cilium-chart": "1.20.5", "cilium-agent": "1.20.5", "cilium-operator": "1.20.5",
            "aegis-api": "0.1.5", "network-probe": "1.37.0", "flux-source": "1.9.5",
            "flux-kustomize": "1.9.5", "flux-helm": "1.6.4", "kyverno-chart": "3.10.0",
            "kyverno-admission": "1.20.0", "kyverno-init": "1.20.0",
            "kyverno-migration": "1.19.1", "kyverno-readiness": "1.19.1"}


def dependency_profiles():
    value = load_json(ROOT / "config/dependency-profiles-v1.json")
    require(set(value) == {"schema_version", "profiles"} and value["schema_version"] == "aegis.integration.profiles/v1", "unknown profiles format")
    require(set(value["profiles"]) == set(PROFILE_DEPS), "incomplete dependency profiles")
    for name, required in PROFILE_DEPS.items():
        entry = value["profiles"][name]
        require(set(entry) == {"required", "capability"} and entry["required"] == sorted(required), "profile closure changed: " + name)
    return value["profiles"]


def verify_metadata(entry):
    """Bind supplied pins to retained public bytes, including the exact platform child."""
    require(entry["metadata_file"] is not None, "missing retained dependency receipt")
    data = read_artifact(ROOT / "locks", entry["metadata_file"])
    require(hashlib.sha256(data).hexdigest() == entry["evidence_sha256"], "metadata checksum mismatch")
    timestamp(entry["retrieved_at"])
    if entry["artifact_type"] in {"image-index", "image-manifest"}:
        require("sha256:" + hashlib.sha256(data).hexdigest() == entry["digest"], "OCI manifest digest mismatch")
        manifest = json.loads(data)
        if entry["artifact_type"] == "image-index":
            require(manifest.get("mediaType") in {"application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json"}, "OCI index type mismatch")
            descriptors = [d for d in manifest.get("manifests", []) if d.get("platform", {}).get("os") == entry["os"] and d.get("platform", {}).get("architecture") == entry["architecture"]]
            require(len(descriptors) == 1 and descriptors[0]["digest"] == entry["platform_digest"], "OCI index/platform mismatch")
            child = read_artifact(ROOT / "locks", "receipts/m21a/" + entry["name"] + "-" + entry["platform_digest"].split(":")[1] + ".json")
            require("sha256:" + hashlib.sha256(child).hexdigest() == entry["platform_digest"], "OCI child bytes mismatch")
        else:
            require(manifest.get("mediaType") in {"application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"} and "config" in manifest and entry["platform_digest"] == entry["digest"], "OCI platform manifest mismatch")
    elif entry["artifact_type"] == "chart":
        metadata = json.loads(data)
        require(metadata["digest"].removeprefix("sha256:") == entry["digest"].split(":")[1] and metadata["version"] == entry["version"], "chart receipt mismatch")
    elif entry["artifact_type"] == "executable":
        require(entry["digest"].split(":")[1] in data.decode(), "published checksum mismatch")


def validate_composition(inventory, lock, profile):
    require(set(inventory) == {"schema_version", "scope", "images", "unresolved_dynamic", "inputs", "fingerprint"}, "incomplete composition inventory")
    require(inventory["schema_version"] == "aegis.integration.composition/v1" and inventory["scope"] == "reduced-option-B", "unknown composition scope")
    require(inventory["fingerprint"] == fingerprint({k: v for k, v in inventory.items() if k != "fingerprint"}), "inventory fingerprint mismatch")
    # A milestone may admit only its own complete image closure.
    unresolved=inventory["unresolved_dynamic"]
    require(type(unresolved) is dict and set(unresolved)==set(PROFILE_DEPS)-{"M2.2"} and
            all(type(v) is list and all(type(reason) is str and reason for reason in v)
                for v in unresolved.values()), "invalid unresolved image inventory")
    require(not unresolved[profile], "dynamic image closure unresolved")
    require(inventory["images"] and inventory["inputs"], "empty composition")
    entries = {e["name"]: e for e in lock["dependencies"]}
    required_images = {name for name in PROFILE_DEPS[profile] if name in entries and entries[name]["artifact_type"] in {"image-index", "image-manifest"}}
    present = {item.get("dependency") for item in inventory["images"] if profile in item.get("profiles", [])}
    require(required_images <= present, "composition missing required images")
    for item in inventory["images"]:
        require(set(item) == {"dependency", "image", "profiles", "locations"}, "invalid inventory image")
        if profile not in item["profiles"]:
            continue
        require(item["dependency"] in PROFILE_DEPS[profile] and item["dependency"] in entries, "missing transitive image lock")
        entry = entries[item["dependency"]]
        require(entry["status"] == "RESOLVED" and entry["digest"] and item["image"].endswith("@" + entry["digest"]), "unresolved/tag-only composition image")
    sentinel = entries["composition-inventory"]
    require(sentinel["digest"] == "sha256:" + inventory["fingerprint"], "lock/composition mismatch")


def admit_dependencies(lock, profile, inventory=None):
    require(profile in PROFILE_DEPS, "unknown dependency profile")
    dependency_profiles()
    validate_lock(lock)
    entries = {e["name"]: e for e in lock["dependencies"]}
    require(PROFILE_DEPS[profile] <= set(entries), "missing profile dependency")
    for name in sorted(PROFILE_DEPS[profile] - {"composition-inventory"}):
        entry = entries[name]
        require(profile in entry["required_profiles"], "dependency profile demoted")
        require(entry["status"] == "RESOLVED" and entry["compatible"], "profile dependency unresolved/incompatible: " + name)
        require(entry["version"] == VERSIONS.get(name), "incompatible dependency version: " + name)
        require(entry["os"] == "linux" and entry["architecture"] == "amd64", "incompatible platform")
        verify_metadata(entry)
    if "composition-inventory" in PROFILE_DEPS[profile]:
        require(entries["composition-inventory"]["status"] == "RESOLVED", "composition inventory unresolved")
        validate_composition(inventory or load_json(ROOT / "composition/inventory-v1.json"), lock, profile)
    return {"status": "OFFLINE_DEPENDENCY_ADMISSION_ONLY", "profile": profile, "lock_sha256": fingerprint(lock), "runtime_qualification": "NOT_RUN"}


def lifecycle_admission(config, lock, observation, approved_root, now, startup_floor=True):
    validate_config(config, approved_root)
    require(config["execution_mode"] == "runtime-plan", "runtime mode not requested")
    require(config["lock_sha256"] == fingerprint(lock), "lock fingerprint mismatch")
    require(set(config["test_selection"]) == set(LIFECYCLE_TESTS), "lifecycle test scope mismatch")
    admit_dependencies(lock, "M2.2")
    validate_resources(observation, config["resources"], now, config, startup_floor=startup_floor)
    return {"status": "OFFLINE_ADMISSION_ONLY", "profile": "M2.2", "runtime_qualification": "NOT_RUN"}


def validate_lifecycle_fields(evidence, artifacts, config):
    start, end = evidence["started_at"], evidence["finished_at"]
    if start is None:
        require(end is None and evidence["outcome"] in {"NOT_RUN", "BLOCKED", "UNVERIFIED"}, "unstarted lifecycle cannot qualify")
        require(not evidence["lifecycle_transitions"] and not evidence["resource_samples"], "unstarted lifecycle has observations")
        require(all(t["started_at"] is None and t["outcome"] in {"NOT_RUN", "BLOCKED", "UNVERIFIED"} for t in evidence["tests"]), "unstarted lifecycle has executed tests")
        return
    start = timestamp(start)
    end = timestamp(end) if end is not None else None
    require(end is None or end >= start, "lifecycle time reversal")
    states = [t["state"] for t in evidence["lifecycle_transitions"]]
    order = ["CONFIGURED", "CREATED", "READY", "TEARDOWN_REQUESTED", "DELETED"]
    require((not states and evidence["outcome"] != "PASS" and not evidence.get("execution")) or
            (states and states[0] == "CONFIGURED" and all(s in order for s in states)
             and [order.index(s) for s in states] == sorted(set(order.index(s) for s in states))), "invalid lifecycle transition order")
    require("READY" not in states or "CREATED" in states, "ready without creation")
    require("DELETED" not in states or "TEARDOWN_REQUESTED" in states, "deletion without teardown")
    if evidence.get("execution"):
        actual = {t["state"] for t in evidence["execution"]["transitions"]}
        require(("TEARDOWN_REQUESTED" in states) == ("CLEANUP" in actual), "teardown transition mismatch")
        require(("DELETED" in states) == ("CLEANED" in actual), "deletion transition mismatch")
        require(("DELETED" in states) == (evidence["cleanup"]["verified_absent"] is True), "cleanup result/transition mismatch")
    last = start
    for transition in evidence["lifecycle_transitions"]:
        observed = timestamp(transition["observed_at"])
        require(observed >= last and (end is None or observed <= end), "transition outside run")
        require(all(ref in artifacts for ref in transition["output_refs"]), "missing transition artifact")
        last = observed
    for sample in evidence["resource_samples"]:
        observed = timestamp(sample["observed_at"])
        require(observed >= start and (end is None or observed <= end), "sample outside run")
        require(all(ref in artifacts for ref in sample["output_refs"]), "missing sample artifact")
    cleanup = evidence["cleanup"]
    if cleanup["attempted"]:
        require(cleanup["started_at"] is not None and cleanup["finished_at"] is not None and end is not None, "cleanup time missing")
        a, b = timestamp(cleanup["started_at"]), timestamp(cleanup["finished_at"])
        require(start <= a <= b <= end and (b-a).total_seconds() <= cleanup["deadline_seconds"], "cleanup deadline violated")
        transition_times = {t["state"]: timestamp(t["observed_at"]) for t in evidence["lifecycle_transitions"]}
        require("TEARDOWN_REQUESTED" in transition_times and transition_times["TEARDOWN_REQUESTED"] <= a, "cleanup/transition chronology mismatch")
        require(("DELETED" in transition_times) == (cleanup["verified_absent"] is True), "cleanup result/transition mismatch")
        if cleanup["verified_absent"]:
            require(b <= transition_times["DELETED"], "cleanup/transition chronology mismatch")
    if evidence["outcome"] == "PASS":
        require(end is not None, "lifecycle finish missing")
        require([t["state"] for t in evidence["lifecycle_transitions"]] == ["CONFIGURED", "CREATED", "READY", "TEARDOWN_REQUESTED", "DELETED"], "incomplete lifecycle transitions")
        require([s["phase"] for s in evidence["resource_samples"]] == ["start", "peak", "end"], "missing start/peak/end samples")
        require(cleanup["started_at"] is not None and cleanup["finished_at"] is not None and not cleanup["residual_resources"], "incomplete cleanup")
        require(all(cleanup[k] for k in ("daemon_reachable", "node_absent", "api_listener_closed", "scratch_removed")), "cleanup absence unverified")
        for case in evidence["tests"]:
            require(start <= timestamp(case["started_at"]) <= timestamp(case["finished_at"]) <= end, "test outside lifecycle")
        samples = evidence["resource_samples"]
        require([timestamp(s["observed_at"]) for s in samples] == sorted(timestamp(s["observed_at"]) for s in samples), "sample time reversal")
        require(samples[1]["incremental_memory_bytes"] >= max(s["incremental_memory_bytes"] for s in samples), "peak memory contradiction")
        for sample in samples:
            require(sample["incremental_memory_bytes"] <= 8 * 1024**3 and sample["incremental_disk_bytes"] <= config["resources"]["max_incremental_disk_bytes"] and sample["available_disk_bytes"] >= config["resources"]["reserve_disk_bytes"] and sample["available_memory_bytes"] >= 2 * 1024**3, "resource ceiling violated")


if __name__ == "__main__":
    import ast
    for path in ROOT.rglob("*.json"):
        load_json(path)
    for path in ROOT.rglob("*.py"):
        ast.parse(path.read_text(), filename=str(path))
    validate_lock(load_json(ROOT / "locks" / "dependencies-v1.json"))
    print("PASS: offline lock inventory valid; runtime resolution is a separate gate")
