"""governance engine switch: the OpenShell governance interceptor or APF.

Check the local configuration for the public APF chart: the inputs, the
Argo CD Application, the NetworkPolicy and each SAW's gateway bindings.
"""
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest
from helm_cache import run_helm
import yaml

ROOT = Path(__file__).resolve().parents[2]
GOV_CHART = ROOT / "charts" / "governance-interceptor"
SAW_CHART = ROOT / "charts" / "openshell-saw"
# Cluster CIDRs that make saw-create and the pattern discover on a cluster (#88).
TOPOLOGY = ROOT / "tests" / "fixtures" / "saw-network-topology.yaml"
HELM = shutil.which("helm")

pytestmark = pytest.mark.skipif(not HELM, reason="helm is not installed")

sys.path.insert(0, str(ROOT / "tests" / "scripts"))
from test_apf_bundle import load_script  # noqa: E402

CHART_DIGEST = "sha256:" + "1" * 64
GATEWAY_DIGEST = "sha256:" + "2" * 64
SERVICE_DIGEST = "sha256:" + "3" * 64

# crates/openshell-gateway-interceptors/src/routes.rs: the only RPCs a gateway
# lets an interceptor bind to. Anything else stops the gateway at startup.
INTERCEPTABLE = {
    "CreateSandbox", "AttachSandboxProvider", "DetachSandboxProvider", "DeleteSandbox",
    "CreateSshSession", "ExposeService", "DeleteService", "RevokeSshSession",
    "CreateProvider", "ImportProviderProfiles", "UpdateProviderProfiles", "UpdateProvider",
    "ConfigureProviderRefresh", "RotateProviderCredential", "DeleteProviderRefresh",
    "DeleteProvider", "DeleteProviderProfile", "UpdateConfig", "SubmitPolicyAnalysis",
    "ApproveDraftChunk", "RejectDraftChunk", "ApproveAllDraftChunks", "EditDraftChunk",
    "UndoDraftChunk", "ClearDraftChunks",
}


def template(chart, *args, namespace="openshell-agents"):
    return run_helm([HELM, "template", "governance-interceptor", str(chart),
                           "--namespace", namespace, *args], capture_output=True, text=True)


def docs(chart, *args):
    result = template(chart, *args)
    assert result.returncode == 0, result.stderr
    return {(d["kind"], d["metadata"]["name"]): d for d in yaml.safe_load_all(result.stdout) if d}


@pytest.fixture(scope="module")
def apf_chart(tmp_path_factory):
    """The chart with a bundle signed by a throwaway key in files/apf."""
    tmp = tmp_path_factory.mktemp("apf")
    chart = tmp / "governance-interceptor"
    shutil.copytree(GOV_CHART, chart, ignore=shutil.ignore_patterns("files"))
    values_file = chart / "values.yaml"
    values = yaml.safe_load(values_file.read_text())
    apf = values["apf"]
    apf["chart"]["digest"] = CHART_DIGEST
    apf["values"]["policyGateway"]["image"]["digest"] = GATEWAY_DIGEST
    apf["values"]["policyService"]["image"]["digest"] = SERVICE_DIGEST
    values_file.write_text(yaml.safe_dump(values, sort_keys=False))
    mod = load_script(tmp / "policy", chart / "files" / "apf", tmp / "keys" / "apf.seed")
    mod.cmd_keygen(type("A", (), {"force": False})())
    mod.cmd_build(type("A", (), {"bump": False})())
    return chart


@pytest.mark.ci_external
def test_interceptor_is_the_default():
    rendered = docs(GOV_CHART)
    assert ("Deployment", "governance-interceptor") in rendered
    assert ("Service", "governance-interceptor") in rendered
    assert not [k for k in rendered if k[0] in ("Application", "ExternalSecret")]
    pod = rendered[("NetworkPolicy", "governance-interceptor")]["spec"]["podSelector"]
    assert pod == {"matchLabels": {"app.kubernetes.io/name": "governance-interceptor"}}


@pytest.mark.ci_external
def test_the_pattern_sets_the_engine():
    values = yaml.safe_load((ROOT / "values-global.yaml").read_text())
    assert values["global"]["governance"]["engine"] in ("interceptor", "apf")


@pytest.mark.ci_external
def test_apf_needs_a_signed_bundle(tmp_path):
    chart = tmp_path / "governance-interceptor"
    shutil.copytree(GOV_CHART, chart, ignore=shutil.ignore_patterns("files"))
    result = template(chart, "--set", "engine=apf")
    assert result.returncode != 0
    assert "make apf-keys apf-bundle" in result.stderr


@pytest.mark.ci_external
def test_unknown_engine_fails():
    result = template(GOV_CHART, "--set", "engine=opa")
    assert result.returncode != 0
    assert "interceptor or apf" in result.stderr


def test_global_engine_wins(apf_chart):
    rendered = docs(apf_chart, "--set", "engine=interceptor", "--set", "global.governance.engine=apf")
    assert ("Deployment", "governance-interceptor") not in rendered
    assert ("Application", "governance-apf") in rendered


def test_apf_replaces_the_interceptor(apf_chart):
    rendered = docs(apf_chart, "--set", "engine=apf", "--set", "global.vpArgoNamespace=vp-gitops")
    assert ("Deployment", "governance-interceptor") not in rendered
    assert ("Service", "governance-interceptor") not in rendered

    app = rendered[("Application", "governance-apf")]
    assert app["metadata"]["namespace"] == "vp-gitops"
    # Pruned when the engine switches back: APF's objects must go with it.
    assert app["metadata"]["finalizers"] == ["resources-finalizer.argocd.argoproj.io"]
    source = app["spec"]["source"]
    assert source["repoURL"] == "oci://ghcr.io/validatedpatterns-sandbox/charts/apf"
    assert source["path"] == "."
    assert source["targetRevision"] == CHART_DIGEST
    assert "chart" not in source
    helm = source["helm"]
    # The Service keeps the name every SAW gateway calls.
    assert helm["releaseName"] == "governance-interceptor"
    values = helm["valuesObject"]
    assert values["fullnameOverride"] == "governance-interceptor"
    assert values["openshift"] is True
    gateway = values["policyGateway"]
    assert gateway["openshell"] == {
        "gatewayEndpoint": "",
        "admission": {"port": 18081, "allowInsecureTransport": True},
    }
    assert gateway["extraArgs"] == ["--openshell-compute-driver=podman"]
    assert gateway["image"] == {
        "registry": "ghcr.io", "repository": "validatedpatterns-sandbox/apf-policy-gateway",
        "digest": GATEWAY_DIGEST,
    }
    service = values["policyService"]
    assert service["image"] == {
        "registry": "ghcr.io", "repository": "validatedpatterns-sandbox/apf-policy-service",
        "digest": SERVICE_DIGEST,
    }
    assert service["bundle"] == {
        "source": "local",
        "local": {"existingConfigMap": "governance-apf-bundle", "manifest": "bundle.yaml"},
    }
    assert service["trustRoot"] == {"existingConfigMap": "governance-apf-trust"}
    assert service["signing"] == {
        "existingSecret": "governance-apf-signing", "keyFile": "apf-dev.seed", "keyId": "apf-dev",
    }
    assert service["http"] == {"tokenSecret": "governance-apf-http"}
    assert "imagePullSecrets" not in values.get("global", {})
    # A new bundle restarts the APF pod (its chart only watches inputs it renders).
    import hashlib
    files = apf_chart / "files" / "apf"
    assert values["podAnnotations"] == {"governance.openshell.pattern/bundle-checksum": hashlib.sha256(
        (files / "bundle.tar.gz").read_bytes() + (files / "apf.pub").read_bytes()).hexdigest()}
    assert app["spec"]["destination"]["namespace"] == "openshell-agents"


@pytest.mark.parametrize("key", ["apf.chart.digest", "apf.values.policyGateway.image.digest",
                                 "apf.values.policyService.image.digest"])
def test_apf_requires_digest_pins(apf_chart, key):
    result = template(apf_chart, "--set", "engine=apf", "--set-string", f"{key}=latest")
    assert result.returncode != 0
    assert f"{key} must be a sha256" in result.stderr


def test_apf_inputs_come_from_the_chart_files(apf_chart):
    import base64
    rendered = docs(apf_chart, "--set", "engine=apf")
    bundle = rendered[("ConfigMap", "governance-apf-bundle")]["binaryData"]["bundle.tar.gz"]
    assert base64.b64decode(bundle) == (apf_chart / "files/apf/bundle.tar.gz").read_bytes()
    trust = rendered[("ConfigMap", "governance-apf-trust")]["data"]["apf-dev.pub"]
    assert trust.strip() == (apf_chart / "files/apf/apf.pub").read_text().strip()
    assert "seed" not in str(rendered[("ConfigMap", "governance-apf-trust")])


def test_apf_secrets_come_from_vault(apf_chart):
    rendered = docs(apf_chart, "--set", "engine=apf")
    assert {name for kind, name in rendered if kind == "ExternalSecret"} == {
        "governance-apf-signing", "governance-apf-http",
    }
    seed = rendered[("ExternalSecret", "governance-apf-signing")]["spec"]
    assert seed["target"]["name"] == "governance-apf-signing"
    assert seed["data"] == [
        {"secretKey": "apf-dev.seed", "remoteRef": {"key": "secret/data/hub/apf-signing", "property": "seed"}},
    ]
    token = rendered[("ExternalSecret", "governance-apf-http")]["spec"]
    assert token["target"]["name"] == "governance-apf-http"
    assert token["data"] == [
        {"secretKey": "token", "remoteRef": {"key": "secret/data/hub/apf-signing", "property": "http_token"}},
    ]


def test_quickstart_leaves_out_argo_and_vault(apf_chart):
    rendered = docs(apf_chart, "--set", "engine=apf", "--set", "apf.application.enabled=false",
                    "--set", "apf.externalSecrets.enabled=false")
    assert not [k for k in rendered if k[0] in ("Application", "ExternalSecret")]
    assert ("ConfigMap", "governance-apf-bundle") in rendered


def test_networkpolicy_selects_the_apf_pod(apf_chart):
    rendered = docs(apf_chart, "--set", "engine=apf")
    policy = rendered[("NetworkPolicy", "governance-interceptor")]["spec"]
    # The APF chart's selectorLabels: its chart name and the release name.
    assert policy["podSelector"] == {"matchLabels": {
        "app.kubernetes.io/name": "apf", "app.kubernetes.io/instance": "governance-interceptor"}}
    sources = policy["ingress"][0]["from"]
    assert {"namespaceSelector": {"matchLabels": {"openshell.pattern/saw": "true"}},
            "podSelector": {"matchLabels": {"kubevirt.io": "virt-launcher"}}} in sources
    assert policy["ingress"][0]["ports"] == [{"port": 18081, "protocol": "TCP"}]


# -- the gateway side (openshell-saw) -----------------------------------------------

def gateway_toml_text(*args):
    result = run_helm([HELM, "template", "saw-test", str(SAW_CHART), "--namespace", "saw-alice",
                             "--set", "sandboxName=saw-test", "-f", str(TOPOLOGY),
                             "-f", str(ROOT / "tests/fixtures/credential-proxy-values.yaml"), *args],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    for doc in yaml.safe_load_all(result.stdout):
        if doc and doc["kind"] == "ConfigMap" and "gateway.toml" in doc.get("data", {}):
            return doc["data"]["gateway.toml"]
    raise AssertionError("no gateway.toml")


def gateway_toml(*args):
    return tomllib.loads(gateway_toml_text(*args))


GOLDEN = Path(__file__).resolve().parent / "golden"


@pytest.mark.ci_external
@pytest.mark.parametrize("golden,args", [
    ("gateway-interceptor.toml", ()),
    ("gateway-interceptor-direct.toml", ("--set", "credentialProxy.enabled=false")),
    ("gateway-interceptor-oidc.toml", ("--set", "oidc.issuerUrl=https://kc.example.com/realms/openshell")),
])
def test_interceptor_engine_gateway_toml_is_byte_identical(golden, args):
    """Keep the gateway settings stable apart from intentional gate mounts."""
    assert gateway_toml_text(*args) == (GOLDEN / golden).read_text()


def bindings(interceptor):
    return {b["rpc"].removeprefix("openshell.v1.OpenShell/"): b["phases"] for b in interceptor["bindings"]}


@pytest.mark.ci_external
def test_interceptor_engine_keeps_its_four_bindings():
    [gov] = gateway_toml()["openshell"]["gateway"]["interceptors"]
    assert gov["binding_policy"] == "allowlist"
    assert bindings(gov) == {"CreateSandbox": ["modify_operation", "validate"],
                             "CreateProvider": ["validate"], "UpdateConfig": ["validate"],
                             "SubmitPolicyAnalysis": ["validate"]}


@pytest.mark.ci_external
@pytest.mark.parametrize("flag", ["governance.engine=apf", "global.governance.engine=apf"])
def test_apf_engine_uses_the_bindings_apf_declares(flag):
    """APF declares one binding per phase (three each for CreateSandbox and
    UpdateConfig). OpenShell's allowlist and exact modes reject that
    ("declared multiple bindings", seen live), so APF runs with dynamic:
    its own RPCs, phases and per-binding failure policy (fail_open for
    post_commit), limited to OpenShell's interceptable RPCs."""
    gateway = gateway_toml("--set", flag)["openshell"]["gateway"]
    [gov] = gateway["interceptors"]
    assert gateway["provider_profile_sources"] == [{"type": "interceptor", "name": "governance"}]
    assert gov["name"] == "governance"
    assert gov["grpc_endpoint"] == "http://governance-interceptor.openshell-agents.svc.cluster.local:18081"
    assert gov["failure_policy"] == "fail_closed"
    assert gov["binding_policy"] == "dynamic"
    assert "bindings" not in gov


@pytest.mark.ci_external
def test_apf_bindings_can_still_be_narrowed(tmp_path):
    values = tmp_path / "narrow.yaml"
    values.write_text("governance:\n  engine: apf\n  bindings:\n    apf:\n"
                      "      - { rpc: CreateSandbox, phases: [validate] }\n")
    gov = gateway_toml("-f", str(values))["openshell"]["gateway"]["interceptors"][0]
    assert gov["binding_policy"] == "dynamic"
    assert bindings(gov) == {"CreateSandbox": ["validate"]}
    assert set(bindings(gov)) <= INTERCEPTABLE


@pytest.mark.ci_external
@pytest.mark.parametrize("flag", ["governance.engine=apf", "global.governance.engine=apf"])
def test_apf_engine_allows_agent_driver_config(flag):
    """Every agent sandbox has gate and audit mounts, with or without a harness."""
    gateway = gateway_toml("--set", flag)
    assert gateway["openshell"]["drivers"]["podman"]["allow_driver_config"] is True


def test_the_apf_bundle_admits_the_mounts_the_installer_makes():
    """Each installer combination matches exactly one signed allowlist entry."""
    import importlib.util
    import json
    from types import SimpleNamespace
    spec = importlib.util.spec_from_file_location(
        "apply_bom_for_apf", ROOT / "charts" / "openshell-saw" / "files" / "installer" / "apply_bom.py")
    ab = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ab)
    rule = load_script_rule()
    for kind, ref, count in (("nemoclaw", {}, 2), ("openclaw", {"name": "demo"}, 3)):
        ws = SimpleNamespace(name="default")
        sb = SimpleNamespace(name="notebook", type=kind, harness_ref=ref)
        request = json.loads(ab.sandbox_mounts_json(ws, sb))
        matches = [entry for entry in rule["allowed"] if entry["max_mounts"] == count]
        assert len(matches) == 1
        entry, = matches
        assert list(request) == entry["drivers"] == ["podman"]
        assert entry["require_role"] == "openshell-admin"
        mounts = request["podman"]["mounts"]
        assert len(mounts) == count
        for mount, allowed in zip(mounts, entry["mounts"]):
            assert set(mount) == {"type", "source", "target", "read_only"}
            assert mount["type"] == allowed["type"] == "volume"
            assert mount["source"].startswith(allowed["source_prefix"])
            assert mount["target"] == allowed["target"]
            assert mount["read_only"] is allowed["read_only"]
    assert ab.sandbox_mounts(SimpleNamespace(name="default"),
                             SimpleNamespace(name="toolbox", type="generic", harness_ref={})) == []
    assert rule["deny_templates"] is True


def load_script_rule():
    import importlib.util
    spec = importlib.util.spec_from_file_location("apf_bundle_rule", ROOT / "scripts" / "apf-bundle.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.AGENT_DRIVER_CONFIG


@pytest.mark.ci_external
def test_interceptor_engine_keeps_agent_driver_config():
    gateway = gateway_toml()["openshell"]["drivers"]["podman"]
    assert gateway["allow_driver_config"] is True


@pytest.mark.ci_external
def test_unknown_engine_fails_in_openshell_saw():
    result = run_helm([HELM, "template", "saw-test", str(SAW_CHART), "--set", "sandboxName=x",
                             "--set", "governance.engine=opa",
                             "-f", str(ROOT / "tests/fixtures/credential-proxy-values.yaml")], capture_output=True, text=True)
    assert result.returncode != 0
    assert "governance.engine" in result.stderr


# -- the committed bundle ---------------------------------------------------------------

def test_committed_bundle_is_signed_and_current():
    """Only once someone has signed a bundle. With the pattern on apf, a
    governance-policy change must come with a re-signed bundle."""
    bundle = GOV_CHART / "files" / "apf" / "bundle.tar.gz"
    if not bundle.exists():
        pytest.skip("no APF bundle committed yet (make apf-keys apf-bundle)")
    engine = yaml.safe_load((ROOT / "values-global.yaml").read_text())["global"]["governance"]["engine"]
    mod = load_script()
    assert mod.verify(check_current=engine == "apf") == []
    assert mod.history_problems() == []      # no revert to an older signed revision
