"""Translate a deliberately small SAW profile subset to pinned OpenShell RPCs.

Only the administrator binding file may select PVCs/resources/RuntimeClasses.
No API calls, secret reads or mutations happen during compilation.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import uuid
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

from .core import shared
from . import harness
from . import attestation,storage_contract,guest_initialize,browser_proof
from . import provider as governed

SOURCE_REVISION = "305c8b3d7bbdb97a6f2f7264c3ad43b0087c307f"
OWNER = "saw.redhat.com/runtime-owner"
REVISION = "saw.redhat.com/desired-sha256"
MANAGED = "saw.redhat.com/managed-by"
NAME = re.compile(r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?\Z")
IMAGE = re.compile(r"[^\s@]+@sha256:[0-9a-f]{64}\Z")
QUANTITY = re.compile(r"[1-9][0-9]*(?:m|Ki|Mi|Gi|Ti)?\Z")
INIT_DATA_ANNOTATION = "io.katacontainers.config.hypervisor.cc_init_data"


SAFE_FAILURE_REASONS = frozenset({
    "ProfileRejected", "InvalidPlan", "PlacementRejected", "IdentityConflict",
    "InvalidIntent", "StaleIntent", "ReconcilerStateRejected", "GatewayMismatch",
    "ProviderProfileMismatch", "ProviderRefreshFailed",
    "WorkspaceRejected", "ProviderRejected", "SandboxRejected",
    "SandboxStateMismatch", "SandboxDrift", "ReenrollRequired",
    "ProviderProfileMismatch", "AttestationIntegrationUnavailable",
    "SandboxStateMismatch", "SandboxDrift", "AttestationLaunchSpecMismatch",
    "ConfidentialHarnessUnsupported", "GuestImagePolicyKeyRejected",
    "ConfidentialStoragePlanRejected", "ConfidentialStoragePlacementMismatch",
    "ConfidentialStorageDriverPlacementRejected", "ConfidentialInitializationRequired",
    "ConfidentialInitializationReceiptRejected", "ConfidentialInstanceRevocationRequired",
    "ConfidentialInitializerPublicationMismatch", "ConfidentialBrowserProofRequired",
    "ConfidentialBrowserProofBindingRejected", "ConfidentialBrowserProofCommandRejected",
})


class ContractError(ValueError):
    """An input is invalid or requires an unimplemented capability.

    ``safe_reason`` is an optional, fixed code for status reporting. Exception
    text can contain private values, so callers must never publish it.
    """

    def __init__(self, message, *, safe_reason=None):
        super().__init__(message)
        self.safe_reason = (safe_reason if isinstance(safe_reason, str)
                            and safe_reason in SAFE_FAILURE_REASONS else None)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def request_id(owner, operation, value):
    return str(uuid.uuid5(uuid.UUID(owner), operation + ":" + digest(value)))


def mapping(value, allowed, required, where):
    if not isinstance(value, dict) or not all(isinstance(k, str) for k in value):
        raise ContractError(f"{where} must be an object")
    if set(value) - set(allowed) or set(required) - set(value):
        raise ContractError(f"{where} has unknown or missing fields")
    return value


def name(value, where, max_length=19):
    if not isinstance(value, str) or len(value) > max_length or not NAME.fullmatch(value):
        raise ContractError(f"{where} must be a DNS label of at most {max_length} characters")
    return value


def _claim(binding, workspace, mount_path, volume_name):
    mapping(binding, {"claimName", "uid", "readOnly"}, {"claimName", "uid", "readOnly"}, "PVC binding")
    # Intentionally stricter than Kubernetes subdomains for this first adapter.
    name(binding["claimName"], "claimName", 63)
    if not isinstance(binding["uid"], str) or not binding["uid"]:
        raise ContractError("PVC binding requires its observed UID")
    if type(binding["readOnly"]) is not bool:
        raise ContractError("PVC readOnly must be explicit boolean")
    volume = {"name": volume_name, "persistent_volume_claim": {
        "claim_name": binding["claimName"], "read_only": binding["readOnly"]}}
    mount = {"name": volume_name, "mount_path": mount_path, "read_only": binding["readOnly"]}
    reference = {"workspace": workspace, "name": binding["claimName"], "uid": binding["uid"]}
    return volume, mount, reference


def _storage(binding, workspace, *, whole_volume=False):
    paths = shared.tool_gate_paths(whole_volume=whole_volume)
    mapping(binding, {"workspace", "mounts", "resources", "browser", "toolGate"}, {"workspace"}, "sandbox binding")
    volume, mount, reference = _claim(binding["workspace"], workspace, "/sandbox/workspace", "saw-workspace")
    if reference["name"].startswith(("saw-gate-", "saw-audit-")):
        raise ContractError("reserved tool PVC cannot be used as a workspace")
    if binding["workspace"]["readOnly"]:
        raise ContractError("/sandbox/workspace must be writable")
    volumes, mounts, refs = [volume], [mount], [reference]
    if "toolGate" in binding:
        gate = binding["toolGate"]
        mapping(gate, {"trusted", "audit", "ownerLogin", "receiptKey", "localAudit", "modelSelector", "harness"}, {"trusted", "audit", "ownerLogin"}, "toolGate")
        name(gate["ownerLogin"], "toolGate ownerLogin", 63)
        # localAudit: the gate appends a best-effort log to its own audit volume.
        # Otherwise that volume is an exchange with the receipt writer (or, in old
        # plans, a sealed append-only file). Either way the governance extension
        # admits only its log/ subtree; the kubelet creates it group-writable.
        if "localAudit" in gate and (gate["localAudit"] is not True or "receiptKey" in gate):
            raise ContractError("localAudit is true, and only without a receipt key")
        for field, volume_name, path, readonly in [
            ("trusted", "saw-gate", paths["trustedMount"], True),
            ("audit", "saw-audit", paths["auditMount"], False),
        ]:
            volume, mount, reference = _claim(gate[field], workspace, path, volume_name)
            if not reference["name"].startswith(volume_name + "-") or mount["read_only"] != readonly:
                raise ContractError(f"{field} requires the reserved claim prefix and mount mode")
            if not whole_volume:
                mount["sub_path"] = "bundle" if readonly else "log"
            volumes.append(volume)
            mounts.append(mount)
            refs.append(reference)
    extra = binding.get("mounts", [])
    if not isinstance(extra, list) or len(extra) > 16:
        raise ContractError("mounts must be a list of at most 16 additional PVCs")
    for i, item in enumerate(extra):
        mapping(item, {"claimName", "uid", "readOnly", "mountPath"},
                {"claimName", "uid", "readOnly", "mountPath"}, "mount")
        path = item["mountPath"]
        # The driver reserves /sandbox itself. Mount the retained workspace below it. Additional data may
        # only mount under /data, never over trusted/runtime/configuration trees.
        if not isinstance(path, str) or not (path == "/data" or path.startswith("/data/")):
            raise ContractError("additional mounts must be at /data or below it")
        if str(PurePosixPath(path)) != path or ".." in PurePosixPath(path).parts or any(ord(c) < 32 for c in path):
            raise ContractError("mountPath must be normalized")
        for existing in mounts:
            other = existing["mount_path"]
            if path == other or path.startswith(other + "/") or other.startswith(path + "/"):
                raise ContractError("overlapping mounts are not supported")
        claim = {k: v for k, v in item.items() if k != "mountPath"}
        volume, mount, reference = _claim(claim, workspace, path, f"data-{i}")
        if reference["name"].startswith(("saw-gate-", "saw-audit-")):
            raise ContractError("reserved tool PVC cannot be used as a data mount")
        if any(r["name"] == reference["name"] for r in refs):
            raise ContractError("one PVC cannot be attached through multiple bindings")
        volumes.append(volume); mounts.append(mount); refs.append(reference)
    resources = binding.get("resources", {})
    mapping(resources, {"requests", "limits"}, set(), "resources")
    for group in resources.values():
        mapping(group, {"cpu", "memory", "ephemeral-storage"}, set(), "resource quantities")
        if any(not isinstance(v, str) or not QUANTITY.fullmatch(v) for v in group.values()):
            raise ContractError("resource quantities must be positive supported quantity strings")
    return {"volumes": volumes, "containers": {"agent": {
        "volume_mounts": mounts, "resources": resources}}}, refs


def compile_profile(profile_dir, config):
    """Directory frontend for the same flat ConfigMap compiler used by the controller."""
    root = Path(profile_dir)
    if not root.is_dir() or root.is_symlink():
        raise ContractError("profile path must be a real directory")
    files = {}
    for directory in sorted(root.iterdir()):
        if not directory.is_dir() or directory.is_symlink():
            raise ContractError("profile must contain workspace directories only")
        if "__" in directory.name:
            raise ContractError("workspace directory cannot contain a flat-key separator")
        for path in sorted(directory.iterdir()):
            if path.is_symlink() or not path.is_file():
                raise ContractError("profile documents must be regular files, not symlinks")
            try:
                files[f"profiles__input__{directory.name}__{path.name}"] = path.read_text(encoding="utf-8")
            except (OSError, UnicodeError):
                raise ContractError("cannot read profile document") from None
    return compile_profile_files(files, config)


def _model_settings(info):
    """Build the OpenClaw model fields and reasoning defaults."""
    entry = {key: info[key] for key in ("contextWindow", "maxTokens") if key in info}
    thinking = info.get("thinking", "")
    reasoning = info.get("reasoning")
    if reasoning is None and thinking:
        reasoning = thinking != "off"
    if reasoning is not None:
        entry["reasoning"] = reasoning
        if reasoning:
            entry["compat"] = {"supportedReasoningEfforts": list(shared.REASONING_EFFORTS)}
    return entry, thinking


PUBLISHED_SETTINGS_JS = """
if (selection.settings !== undefined &&
    (typeof selection.settings !== 'object' || selection.settings === null || Array.isArray(selection.settings)))
  throw new Error('invalid published model settings');
const published = (() => {
  const settings = Object.assign(@SAW_LITERAL_SETTINGS@, selection.settings ?? {});
  for (const [key, value] of Object.entries(settings)) {
    const ok = key === 'thinking' ? @SAW_THINKING_LEVELS@.includes(value)
      : key === 'reasoning' ? typeof value === 'boolean'
      : (key === 'maxTokens' || key === 'contextWindow') && Number.isSafeInteger(value) && value > 0;
    if (!ok) throw new Error('invalid published model settings');
  }
  const entry = {};
  for (const key of ['contextWindow', 'maxTokens']) if (key in settings) entry[key] = settings[key];
  const thinking = settings.thinking ?? '';
  const reasoning = settings.reasoning ?? (thinking ? thinking !== 'off' : undefined);
  if (reasoning !== undefined) {
    entry.reasoning = reasoning;
    if (reasoning) entry.compat = {supportedReasoningEfforts: @SAW_REASONING_EFFORTS@};
  }
  return {entry, thinking};
})();
"""


def _published_settings_js(literal):
    return (PUBLISHED_SETTINGS_JS
            .replace("@SAW_LITERAL_SETTINGS@", json.dumps(literal, sort_keys=True))
            .replace("@SAW_THINKING_LEVELS@", json.dumps(list(shared.THINKING_LEVELS)))
            .replace("@SAW_REASONING_EFFORTS@", json.dumps(list(shared.REASONING_EFFORTS))))


HOST_AUTOMATIONS_OFF_LINE = "export OPENCLAW_DISABLE_CRON_HOST_EXECUTION=1\n"


def _openclaw_startup(kind, info, host_automations=False, published_settings=False):
    key_env = governed.inference_key_env(kind)
    endpoint = info.get("baseUrl") or shared.NATIVE_BASE_URLS[kind]
    provider_id = shared.openclaw_managed_provider_id(kind)
    timeout = info.get("timeoutSeconds", 0)
    if published_settings:
        model_entry = "Object.assign({id: model, name: model}, published.entry)"
        defaults = ("if (published.thinking) config.agents.defaults.models = "
                    "{['@SAW_PROVIDER_ID@/' + model]: {params: {thinking: published.thinking}}};\n")
    else:
        entry, thinking = _model_settings(info)
        model_entry = ("{id: model, name: model}" if not entry else
                       "Object.assign({id: model, name: model}, " + json.dumps(entry, sort_keys=True) + ")")
        defaults = ("" if not thinking else
                    "config.agents.defaults.models = {['@SAW_PROVIDER_ID@/' + model]: "
                    "{params: {thinking: " + json.dumps(thinking) + "}}};\n")
    script = Path(__file__).with_name("openclaw.sh").read_text()
    if script.count(HOST_AUTOMATIONS_OFF_LINE) != 1:
        raise ContractError("openclaw.sh must set the host-automation kill switch exactly once")
    if host_automations:
        # The profile's allowHostExecutedAutomations: a trusted deployment.
        script = script.replace(HOST_AUTOMATIONS_OFF_LINE,
                                "# Host-executed automations are enabled by this sandbox's profile.\n")
    return (script
            .replace("@SAW_MODEL_ENTRY@", model_entry)
            .replace("@SAW_MODEL_DEFAULTS@\n", defaults)
            .replace("@SAW_PROVIDER_KEY@", json.dumps(provider_id))
            .replace("@SAW_BASE_URL@", json.dumps(endpoint))
            .replace("@SAW_TIMEOUT@", f"timeoutSeconds: {timeout}, " if timeout else "")
            .replace("@SAW_API@", "anthropic-messages" if info["protocol"] == "anthropic" else "openai-completions")
            .replace("@SAW_KEY_ENV@", key_env)
            .replace("@SAW_PROVIDER_ID@", provider_id))


KEYED_CUSTOM_URL = re.compile(r"https://[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::443)?(?:/[A-Za-z0-9_-]+)*/v1")


def keyed_custom_url(endpoint):
    """Require a DNS-based HTTPS endpoint before a keyed request can run."""
    if not isinstance(endpoint, str) or not KEYED_CUSTOM_URL.fullmatch(endpoint):
        raise ContractError("custom inference endpoint is not approved: keyed endpoints require HTTPS on port 443 and a /v1 path")
    try:
        ipaddress.ip_address(urlsplit(endpoint).hostname)
    except ValueError:
        return endpoint
    raise ContractError("custom inference endpoint is not approved: keyed endpoints require a DNS name")


def _compatible_inference(workspace, sandbox, config):
    """Resolve the shared BOM against explicit credential and public-input bindings."""
    provider = shared.select_inference_provider(
        workspace.providers, sandbox.providers,
        inference_ref=(sandbox.inference or {}).get("providerRef"))
    if provider is None or provider.type not in {"openai", "anthropic", "nvidia", "custom-inference"}:
        raise ContractError("agent requires a supported bound inference provider")
    custom = provider.type == "custom-inference"
    protocol = "openai" if custom else shared.PROVIDER_PROTOCOLS[provider.type]
    endpoint = (config.get("customInferenceURL") if custom else
                shared.NATIVE_BASE_URLS.get(provider.type) or shared.PROTOCOL_NATIVE_BASE_URLS[protocol])
    if custom:
        keyed_custom_url(endpoint)
    inputs = config.get("modelInputs", {})
    credentials = {(b["secret"], b["key"]) for b in config.get("credentialBindings", [])}
    settings = set()
    for name in shared.MODEL_SETTING_KEYS:
        source = (sandbox.inference or {}).get(name)
        reference = source.get("secretKeyRef") if isinstance(source, dict) else None
        if isinstance(reference, dict) and reference.get("name") == provider.credential_secret:
            settings.add(reference.get("key"))
    def read_model(secret, key):
        if secret != provider.credential_secret or (secret, key) in credentials:
            raise ContractError("model input is outside the public inference binding")
        if key in settings:
            return inputs.get(secret + "." + key, "")
        if custom and key == "url":
            return endpoint
        if custom and key != "model":
            raise ContractError("unapproved custom inference input")
        return inputs.get(secret + "." + key, "")
    try:
        if sandbox.inference:
            info = shared.resolve_inference(workspace, sandbox, read_model, lambda *_: None,
                                            forbidden=credentials)
        else:
            info = {"providerRef": provider.name,
                    "protocol": shared.sandbox_protocol(sandbox, provider),
                    "baseUrl": shared.sandbox_endpoint(sandbox, provider),
                    "model": shared.sandbox_model(sandbox, provider), "timeoutSeconds": 0}
    except shared.InstallerError as exc:
        raise ContractError("invalid sandbox inference inputs") from exc
    if (provider.name not in sandbox.providers or info["baseUrl"] not in ("", endpoint)
            or info["protocol"] != protocol or info.get("models")
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,180}", info["model"])):
        raise ContractError("inference inputs differ from the approved endpoint or supported protocol")
    info["baseUrl"] = endpoint
    return provider, info


REFRESH_MATERIAL = ("client_id", "client_secret", "refresh_token")


def _confidential_configuration(value, mode, runtime_class):
    if value is None:
        return None
    mapping(value, {"settings", "owner", "registration", "installation", "placements", "storageContracts", "bootstrapJSON", "trusteeBridgeResources"},
            {"settings", "owner", "registration", "installation", "bootstrapJSON"}, "confidential attestation")
    supplied_placements = value.get("placements")
    if supplied_placements is not None and not isinstance(supplied_placements, dict):
        raise ContractError("confidential placements must be an object", safe_reason="PlacementRejected")
    try:
        settings = attestation.validate({"attestation": value["settings"]}, mode)
        if settings is None:
            raise attestation.AttestationError("AttestationConfigurationRejected")
        owner = name(value["owner"], "attestation owner", 19)
        registration = value["registration"]
        if not isinstance(registration, str) or not re.fullmatch(r"[a-f0-9]{16}", registration):
            raise attestation.AttestationError("AttestationIdentityRejected")
        installation = value["installation"]
        if str(uuid.UUID(installation)) != installation:
            raise ValueError()
        if not runtime_class:
            raise attestation.AttestationError("AttestationConfigurationRejected")
    except attestation.AttestationError as exc:
        raise ContractError(str(exc), safe_reason=str(exc)) from None
    except (ValueError, TypeError, AttributeError):
        raise ContractError("AttestationIdentityRejected", safe_reason="AttestationConfigurationRejected") from None
    result = {"settings": settings, "owner": owner, "registration": registration,
              "installation": installation}
    if "bootstrapJSON" in value:
        raw = value["bootstrapJSON"]
        try:
            parsed = json.loads(raw)
            if (not isinstance(raw, str) or canonical(parsed) != raw
                    or len(raw.encode()) > 64 * 1024
                    or not isinstance(parsed, dict)
                    or set(parsed) != {"schemaVersion", "policy", "resources", "publicCAFile", "nativeCredentials"}):
                raise ValueError()
            bridge_resources = value.get("trusteeBridgeResources")
            bridge_refs = "trusteeBridge" in settings["references"]
            if bridge_refs:
                expected = attestation.approved_trustee_bridge_overrides(bridge_resources)
            elif bridge_resources is not None:
                raise ValueError()
            else:
                expected = None
            attestation.verify_supervisor_bootstrap(
                raw, parsed["policy"], owner, registration,
                expected_resource_overrides=expected)
        except attestation.AttestationError as exc:
            raise ContractError(str(exc), safe_reason=str(exc)) from None
        except (ValueError, TypeError, AttributeError):
            raise ContractError("AttestationBootstrapRejected", safe_reason="AttestationBootstrapRejected") from None
        result["bootstrapJSON"] = raw
        if bridge_resources is not None:
            result["trusteeBridgeResources"] = bridge_resources
    if supplied_placements is not None:
        result["placements"] = supplied_placements
    if "storageContracts" in value:
        contracts=value["storageContracts"]
        if not isinstance(contracts,dict) or len(contracts)!=1:
            raise ContractError("experimental storage requires one slot",safe_reason="ConfidentialStoragePlanRejected")
        try: result["storageContracts"]={slot:storage_contract.validate(v) for slot,v in contracts.items()}
        except storage_contract.StorageContractError as error: raise ContractError(str(error),safe_reason=str(error)) from None
    return result


def _profile_inputs(files):
    """Parse the canonical BOM and validate its supported capabilities."""
    if not isinstance(files, dict) or any(not isinstance(k, str) or not isinstance(v, str)
                                          for k, v in files.items()):
        raise ContractError("profile data must be a mapping of flat file names to YAML text")
    try:
        documents, raw_harness, index = shared.split_bom_files(files)
        bundles = harness.read_bundles(raw_harness, index)
        profiles = shared.parse_profiles(documents, strict=True, document_check=_check_document_capabilities)
        shared.validate_profiles(profiles, governed=True)
    except shared.InstallerError:
        # Parser errors may contain input snippets. The controller publishes
        # status; do not accidentally turn that into a profile/secret echo.
        raise ContractError("profile documents fail shared SAW schema or semantic validation") from None
    return profiles, bundles


def _workspace_providers(workspace, config, owner, confidential):
    """Validate provider references without fetching credential values."""
    providers = []
    for provider in workspace.providers:
        if not provider.enabled:
            continue
        name(provider.name, "provider")
        name(provider.type, "provider type")
        # All semantic checks (references, credentialFree, governed names)
        # live in the common core. OpenShell owns the credential once the
        # reconciler hands it over; the plan only names where it comes from.
        entry = {"metadata": {"name": provider.name, "labels": {
            MANAGED: "kubernetes-runtime", OWNER: owner}}, "type": provider.type}
        if provider.credentials_spec or provider.refresh_strategy not in ("", "oauth2_refresh_token"):
            raise ContractError("provider requires an unported credential/refresh capability or approval")
        if provider.credential_free:
            if provider.type == "custom-inference":
                raise ContractError("custom inference requires a bound credential")
        else:
            ref = {"secret": provider.credential_secret, "key": provider.credential_secret_key,
                   "type": provider.type}
            if provider.refresh_strategy:
                ref["refresh"] = provider.refresh_strategy
            if ref not in config.get("credentialBindings", []):
                raise ContractError("provider credential is not one the site approved")
            if confidential is not None:
                public_bindings = [{**binding, "refresh": bool(binding.get("refresh"))}
                                   for binding in config.get("credentialBindings", [])]
                entry["credentials"] = governed.checked_marker(
                    provider, public_bindings, config.get("customInferenceURL"))
            else:
                entry["credentialRef"] = {"secret": ref["secret"], "key": ref["key"]}
            if provider.refresh_strategy and confidential is None:
                # OpenShell refreshes the access token from this material
                # (in the same Secret) once the reconciler configures it.
                entry["refresh"] = {"strategy": provider.refresh_strategy, "material": list(REFRESH_MATERIAL)}
        providers.append(entry)
    return providers


def _sandbox_spec(workspace, sandbox, config, bindings, bundles, providers,
                  confidential, gateway_profiles=None):
    """Build the exact public process once; callers enforce launch approval."""
    ws_name = name(workspace.name, "workspace")
    name(sandbox.name, "sandbox")
    if sandbox.gpu_enabled:
        raise ContractError("container workspaces do not support GPU device requests")
    command = ["sh", "-c", "sleep infinity"]
    gate_digest = None
    private_browser = None
    storage_configuration = (confidential.get("storageContracts", {}).get(f"{ws_name}/{sandbox.name}")
                             if confidential is not None else None)
    if sandbox.env or sandbox.model or sandbox.agent != "openclaw":
        raise ContractError("harness/UI/inference/env capability is not yet ported to Kubernetes")
    if sandbox.ui and (sandbox.type not in ("openclaw","nemoclaw") or sandbox.ui != {"route": True}
                       or not bindings.get(f"{ws_name}/{sandbox.name}", {}).get("browser")):
        raise ContractError("UI route capability requires the matching approved OpenClaw browser binding")
    if sandbox.type in ("openclaw", "nemoclaw"):
        inference_provider, info = _compatible_inference(workspace, sandbox, config)
        if not any(p["metadata"]["name"] == inference_provider.name and
                   (p.get("credentials") if confidential is not None else p.get("credentialRef"))
                   for p in providers):
            raise ContractError("agent requires an explicitly bound inference credential")
        kind = inference_provider.type
        gate_binding = bindings.get(f"{ws_name}/{sandbox.name}", {}).get("toolGate", {})
        input_settings = ([key for key in shared.MODEL_SETTING_KEYS
                           if isinstance((sandbox.inference or {}).get(key), dict)]
                          if gate_binding.get("modelSelector") is True else [])
        literal_settings = {key: info[key] for key in shared.MODEL_SETTING_KEYS
                            if key in info and key not in input_settings}
        script = _openclaw_startup(kind, info, sandbox.host_automations, bool(input_settings))
        browser = bindings.get(f"{ws_name}/{sandbox.name}", {}).get("browser")
        extra = ""
        if browser is not None:
            if "toolGate" not in bindings[f"{ws_name}/{sandbox.name}"]:
                raise ContractError("browser requires the read-only tool gate for its relay proof")
            mapping(browser, {"origin", "ownerLogin"}, {"origin", "ownerLogin"}, "browser")
            origin, login = browser["origin"], browser["ownerLogin"]
            if (not isinstance(origin, str) or not re.fullmatch(r"https://[a-z0-9.-]+", origin)
                    or not isinstance(login, str) or not NAME.fullmatch(login)):
                raise ContractError("browser requires an explicit HTTPS origin and owner login")
            extra = ("const proof = fs.readFileSync('/sandbox/.saw/trusted/relay-proof','ascii');\n"
                     "if (!/^[a-f0-9]{64}$/.test(proof)) throw new Error('invalid browser relay proof');\n"
                     "config.gateway.trustedProxies = ['127.0.0.1/32','::1/128'];\n"
                     "config.gateway.controlUi = {allowedOrigins:[" + json.dumps(origin) + "]};\n"
                     "config.gateway.auth = {mode:'trusted-proxy',password:config.gateway.auth.token,"
                     "trustedProxy:{userHeader:'x-saw-relay-identity',allowUsers:[" + json.dumps(config["ownerSubject"]) + " + '.' + proof],"
                     "allowLoopback:true,deviceAutoApprove:{enabled:true,scopes:['operator.read','operator.write']}}};\n")
            if storage_configuration is not None:
                private_browser = storage_configuration.get("browserProof")
                if private_browser is None:
                    raise ContractError("ConfidentialBrowserProofRequired", safe_reason="ConfidentialBrowserProofRequired")
                try:
                    browser_proof.validate(private_browser, storage_configuration["identity"])
                except browser_proof.BrowserProofError as error:
                    raise ContractError(str(error), safe_reason=str(error)) from None
                extra = extra[extra.index("config.gateway.trustedProxies"):]
                extra = extra.replace(json.dumps(config["ownerSubject"]) + " + '.' + proof", json.dumps(config["ownerSubject"]))
        script = script.replace("@SAW_BROWSER_CONFIG@\n", extra)
        command = ["sh", "-ec", script, "saw-openclaw", info["model"]]
    elif sandbox.type != "generic" or sandbox.inference:
        raise ContractError("agent or inference capability is not yet ported to Kubernetes")
    if storage_configuration is not None and storage_configuration.get("browserProof") and private_browser is None:
        raise ContractError("ConfidentialBrowserProofBindingRejected", safe_reason="ConfidentialBrowserProofBindingRejected")
    if not IMAGE.fullmatch(sandbox.image):
        raise ContractError("sandbox image must be pinned by sha256 digest")
    references = sandbox.providers
    if len(set(references)) != len(references):
        raise ContractError("sandbox provider references must be unique")
    key = f"{ws_name}/{sandbox.name}"
    if key not in bindings:
        raise ContractError(f"{key} requires an administrator-approved retained workspace PVC")
    if sandbox.type not in ("openclaw", "nemoclaw") and "browser" in bindings[key]:
        raise ContractError("browser settings require an OpenClaw sandbox")
    driver, refs = _storage(bindings[key], ws_name, whole_volume=confidential is not None)
    if "toolGate" in bindings[key]:
        if sandbox.type not in ("openclaw", "nemoclaw"):
            raise ContractError("toolGate requires an OpenClaw sandbox")
        login = bindings[key]["toolGate"]["ownerLogin"]
        if browser and login != browser["ownerLogin"]:
            raise ContractError("browser and tool gate owners must match")
        identity = shared.tool_gate_identity(login, config["ownerSubject"], ws_name, sandbox.name)
        assets = Path(shared.__file__).parent
        receipt_key = bindings[key]["toolGate"].get("receiptKey")
        local_audit = bindings[key]["toolGate"].get("localAudit") is True
        try:
            enrolled = harness.binding_for(sandbox, bundles)
            rules = harness.tool_rules(bundles[enrolled["name"]] if enrolled else None)
            _, _, gate_digest, _ = shared.tool_gate_bundle(assets, identity, receipt_key, rules, whole_volume=confidential is not None)
        except shared.InstallerError as exc:
            raise ContractError(str(exc)) from exc
        script = Path(__file__).with_name("tool_gate_preflight.js").read_text()
        if bindings[key]["toolGate"].get("modelSelector") is True:
            if not (receipt_key or local_audit):
                raise ContractError("mutable model requires a trusted gate")
            # The shared model resolver validates the original choice.
            # The command is stable across an owner's later selections.
            command[-1] = "model-from-gate"
            command[2] = command[2].replace("const model = process.argv[2];", """
const selection = JSON.parse(fs.readFileSync('/sandbox/.saw/trusted/model.json','utf8'));
if (!Number.isSafeInteger(selection.generation) || selection.generation < 1 ||
    typeof selection.model !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/.test(selection.model))
  throw new Error('invalid published model');
const model = selection.model;
""" + (_published_settings_js(literal_settings) if input_settings else ""))
            if kind in {"custom-inference", "nvidia"}:
                command[2] = command[2].replace("[A-Za-z0-9._-]{0,99}", r"[A-Za-z0-9._\/-]{0,99}")
            script = script.replace("for (const path of treeFiles(root).sort()) {",
                "for (const path of treeFiles(root).sort()) {\n  if (path === root + '/model.json') continue;")
        if browser and private_browser is None:
            script = script.replace("for (const path of treeFiles(root).sort()) {",
                "for (const path of treeFiles(root).sort()) {\n  if (path === root + '/relay-proof') continue;")
        if receipt_key or local_audit:
            # Keep the VM-style file preflight for previously published plans.
            script = script[:script.index("if (!fs.lstatSync(audit)")] + ("""
// Best-effort audit: the plugin appends each tool decision here, as in VM mode.
fs.closeSync(fs.openSync(audit, O_WRONLY | O_APPEND | fs.constants.O_CREAT | O_NOFOLLOW, 0o600));
if (!fs.lstatSync(audit).isFile()) throw new Error('audit trail must be a regular file');
""" if local_audit else "") + """
config.plugins = {allow:['saw-tool-gate'],load:{paths:[root+'/plugin']},
                  entries:{'saw-tool-gate':{enabled:true}}};
config.tools = {allow:['read','write','exec']};
"""
            command[2] = command[2].replace("exec openclaw gateway", """openclaw plugins list --json > "$TMPDIR/saw-plugins.json"
node -e 'const p=JSON.parse(require("fs").readFileSync(process.argv[1])).plugins.find(x=>x.id==="saw-tool-gate");if(!p?.enabled||p.status!=="loaded"||p.rootDir!=="/sandbox/.saw/trusted/plugin")process.exit(1)' "$TMPDIR/saw-plugins.json"
exec openclaw gateway""")
            if browser:
                command[2] = command[2].replace("scopes:['operator.read','operator.write']",
                    "scopes:['operator.read','operator.write','operator.approvals']")
        command[2] = command[2].replace("const target = process.env.OPENCLAW_CONFIG_PATH;",
            script.replace("@SAW_GATE_DIGEST@", gate_digest) + "\nconst target = process.env.OPENCLAW_CONFIG_PATH;")
    gate = bindings[key].get("toolGate", {})
    try:
        expected_harness = harness.binding_for(sandbox, bundles)
        if expected_harness != gate.get("harness"):
            raise ContractError("sandbox harness differs from its enrolled binding")
        if confidential is not None and "storageContracts" in confidential:
            try:
                initialization = confidential["storageContracts"][key]["bundle"]
                published = guest_initialize.publication_harness(initialization)
                if (initialization["gateDigest"] != gate_digest
                        or (None if published is None else {"name": published.name, "digest": published.digest}) != expected_harness
                        or (published is not None and harness.bundle_tree(published) != harness.bundle_tree(bundles[expected_harness["name"]]))
                        or (initialization.get("publication", {}).get("model", {}).get("model")
                            != (info["model"] if gate.get("modelSelector") is True else None))):
                    raise ValueError()
            except (ValueError, KeyError, TypeError, shared.InstallerError):
                raise ContractError("ConfidentialInitializerPublicationMismatch",
                                    safe_reason="ConfidentialInitializerPublicationMismatch") from None
        if expected_harness:
            if not (gate.get("receiptKey") or gate.get("localAudit")) or sandbox.type not in ("openclaw", "nemoclaw"):
                raise ContractError("harness requires an enrolled agent and its tool gate")
            provider_types = {p.type for p in workspace.providers if p.enabled and p.name in sandbox.providers}
            # The providers the gateway serves, as in VM mode; enrollment has
            # no gateway yet and leaves this check to the controller.
            catalog = (None if gateway_profiles is None else
                       {t: gateway_profiles[t] for t in provider_types if t in gateway_profiles})
            harness.configure(command, driver, bundles[expected_harness["name"]], workspace, sandbox, catalog,
                              whole_volume=confidential is not None)
    except shared.InstallerError as exc:
        raise ContractError(str(exc)) from exc
    if confidential is not None and "toolGate" in bindings[key]:
        paths = shared.tool_gate_paths(whole_volume=True)
        # Hash the nested bundle, but check the actual PVC mount roots.
        command[2] = (command[2]
            .replace("mountOptions(root)", "mountOptions(" + json.dumps(paths["trustedMount"]) + ")")
            .replace("mountOptions('/sandbox/.saw/audit')",
                     "mountOptions(" + json.dumps(paths["auditMount"]) + ")")
            .replace("/sandbox/.saw/trusted", paths["trusted"])
            .replace("/sandbox/.saw/audit/", paths["audit"] + "/"))
    if private_browser is not None:
        try:
            command[2] = browser_proof.startup(command[2], private_browser, storage_configuration["identity"])
        except browser_proof.BrowserProofError as error:
            raise ContractError(str(error), safe_reason=str(error)) from None
    spec = {"template": {"image": sandbox.image, "driver_config": {"kubernetes": driver}},
            "providers": sorted(references), "command": command, "tty": False}
    # OpenShift assigns a distinct UID per namespace. Set a writable temporary
    # directory for every sandbox type before the boundary binary starts.
    spec["template"]["environment"] = {"TMPDIR": "/tmp"}
    return key, spec, refs


def prepare_confidential_process(files, inputs):
    """Prepare the measured process without producing an executable plan.

    This local artifact has no placement, policy, qualification or release
    authority. Normal compilation always retains its separate approval checks.
    """
    try:
        required = {"schemaVersion", "identity", "bindings", "credentialBindings", "bundle"}
        mapping(inputs, required | {"browserProof", "modelInputs", "customInferenceURL"},
                required, "process preparation")
        if type(inputs["schemaVersion"]) is not int or inputs["schemaVersion"] != 1:
            raise ValueError()
        identity = inputs["identity"]
        mapping(identity, {"owner", "subject", "registration", "installation", "workspace", "sandbox"},
                {"owner", "subject", "registration", "installation", "workspace", "sandbox"}, "identity")
        name(identity["owner"], "owner", 19)
        for field in ("subject", "installation"):
            if str(uuid.UUID(identity[field])) != identity[field] or uuid.UUID(identity[field]).int == 0:
                raise ValueError()
        attestation.resource(identity["owner"], identity["registration"], "inference")
        slot = name(identity["workspace"], "workspace") + "/" + name(identity["sandbox"], "sandbox")
        profiles, bundles = _profile_inputs(files)
        enabled = [(workspace, sandbox) for _, workspace in shared.enabled_workspaces(profiles)
                   for sandbox in workspace.sandboxes if sandbox.enabled]
        if len(enabled) != 1:
            raise ValueError()
        workspace, sandbox = enabled[0]
        if (workspace.name + "/" + sandbox.name != slot
                or sandbox.type not in ("openclaw", "nemoclaw")
                or not isinstance(inputs["bindings"], dict) or set(inputs["bindings"]) != {slot}):
            raise ValueError()
        bundle = guest_initialize.public_input(canonical(inputs["bundle"]))
        if any(bundle[key] != identity[key] for key in ("owner", "subject", "workspace", "sandbox")):
            raise ValueError()
        storage = {"identity": identity, "bundle": bundle}
        if "browserProof" in inputs:
            storage["browserProof"] = browser_proof.validate(inputs["browserProof"], identity)
        confidential = {"storageContracts": {slot: storage}}
        credentials = inputs["credentialBindings"]
        if not isinstance(credentials, list) or not 1 <= len(credentials) <= 16:
            raise ValueError()
        for entry in credentials:
            mapping(entry, {"secret", "key", "type", "refresh"}, {"secret", "key", "type"}, "credential reference")
        expected = []
        for provider in workspace.providers:
            if provider.enabled and not provider.credential_free:
                entry = {"secret": provider.credential_secret, "key": provider.credential_secret_key,
                         "type": provider.type}
                if provider.refresh_strategy:
                    entry["refresh"] = provider.refresh_strategy
                expected.append(entry)
        if sorted(map(canonical, credentials)) != sorted(map(canonical, expected)):
            raise ValueError()
        model_inputs = inputs.get("modelInputs", {})
        if not isinstance(model_inputs, dict):
            raise ValueError()
        allowed_inputs = set()
        def public_references(value):
            if isinstance(value, dict):
                if "secretKeyRef" in value:
                    ref = value["secretKeyRef"]
                    allowed_inputs.add(ref["name"] + "." + ref["key"])
                for nested in value.values():
                    public_references(nested)
            elif isinstance(value, list):
                for nested in value:
                    public_references(nested)
        public_references(sandbox.inference)
        credential_inputs = {e["secret"] + "." + e["key"] for e in credentials}
        if (set(model_inputs) - (allowed_inputs - credential_inputs)
                or any(not isinstance(value, str) or len(value) > 4096 for value in model_inputs.values())):
            raise ValueError()
        config = {"ownerID": identity["installation"], "ownerSubject": identity["subject"],
                  "bindings": inputs["bindings"], "credentialBindings": credentials, "modelInputs": model_inputs}
        if "customInferenceURL" in inputs:
            config["customInferenceURL"] = inputs["customInferenceURL"]
        providers = _workspace_providers(workspace, config, identity["installation"], confidential)
        _, spec, _ = _sandbox_spec(workspace, sandbox, config, inputs["bindings"], bundles, providers, confidential)
        process = {"version": 1, "command": spec["command"], "tty": spec["tty"],
                   "await_main_process_attachment": False}
        return {"kind": "ConfidentialProcessPreparation", "status": "prepared-unqualified",
                "identity": dict(identity), "sandboxSpec": spec, "mainProcessSpec": process,
                "processSHA256": digest(process)}
    except (ContractError, ValueError, TypeError, KeyError, AttributeError, OSError, RecursionError, shared.InstallerError):
        raise ContractError("ConfidentialProcessPreparationRejected") from None


def compile_profile_files(files, config, gateway_profiles=None):
    """Compile stock SAW ConfigMap data with administrator-approved bindings.

    The shared VM/Kubernetes core owns document parsing, models and semantic
    validation. This adapter adds only backend capabilities, attachment approval
    inputs and the pinned Kubernetes driver envelope. No credentials are read.
    """
    profiles, bundles = _profile_inputs(files)
    mapping(config, {"ownerID", "namespace", "namespaceUID", "ownerSubject", "mode",
                     "workloadRuntimeClass", "workloadRuntimeClassUID", "workloadRuntimeClassDigest", "bindings",
                     "approvedCredentialFreeProviders", "gatewayVersion", "retiredSandboxes", "modelInputs", "credentialBindings", "customInferenceURL", "confidentialAttestation"},
            {"ownerID", "namespace", "namespaceUID", "ownerSubject", "mode", "bindings",
             "gatewayVersion"}, "administrator configuration")
    try:
        owner = str(uuid.UUID(config["ownerID"]))
        if uuid.UUID(owner).int == 0:
            raise ValueError()
    except (ValueError, TypeError, AttributeError):
        raise ContractError("ownerID must be a nonzero UUID") from None
    name(config["namespace"], "namespace", 63)
    for key in ["namespaceUID", "ownerSubject", "gatewayVersion"]:
        if not isinstance(config[key], str) or not config[key].strip():
            raise ContractError(f"{key} must be a nonempty string")
    mode = config["mode"]
    runtime = config.get("workloadRuntimeClass", "")
    runtime_ref = {"name": runtime, "uid": config.get("workloadRuntimeClassUID", "")}
    if mode == "container":
        if any(runtime_ref.values()) or "workloadRuntimeClassDigest" in config:
            raise ContractError("container mode must not select a RuntimeClass")
    elif mode == "kata":
        name(runtime, "workload RuntimeClass", 63)
        try:
            uid = uuid.UUID(runtime_ref["uid"])
            if str(uid) != runtime_ref["uid"] or not uid.int:
                raise ValueError()
        except (ValueError, AttributeError, TypeError):
            raise ContractError("kata requires a reviewed RuntimeClass UID") from None
        sha = config.get("workloadRuntimeClassDigest")
        if not isinstance(sha, str) or not re.fullmatch("[a-f0-9]{64}", sha):
            raise ContractError("kata requires a reviewed RuntimeClass digest")
        runtime_ref["sha256"] = sha
    else:
        raise ContractError("this adapter only accepts container or kata")
    confidential = _confidential_configuration(
        config.get("confidentialAttestation"), mode, runtime_ref["name"])
    bindings = config["bindings"]
    if not isinstance(bindings, dict):
        raise ContractError("bindings must be an object")
    workspaces, all_refs, used_bindings = [], [], set()
    for _, workspace in shared.enabled_workspaces(profiles):
        ws_name = name(workspace.name, "workspace")
        providers = _workspace_providers(workspace, config, owner, confidential)
        sandboxes = []
        for sandbox in workspace.sandboxes:
            if not sandbox.enabled:
                continue
            key, spec, refs = _sandbox_spec(
                workspace, sandbox, config, bindings, bundles, providers,
                confidential, gateway_profiles)
            used_bindings.add(key)
            all_refs.extend(refs)
            if confidential is not None:
                try:
                    attestation.verify_launch_spec(confidential["settings"], key, spec)
                except attestation.AttestationError as exc:
                    raise ContractError(str(exc), safe_reason=str(exc)) from None
            sandboxes.append({"name": sandbox.name, "spec": spec, "annotations": {REVISION: digest(spec)},
                              "labels": {MANAGED: "kubernetes-runtime", OWNER: owner}})
        workspaces.append({"name": ws_name, "providers": sorted(providers, key=lambda p: p["metadata"]["name"]),
                           "sandboxes": sorted(sandboxes, key=lambda s: s["name"])})
    if not workspaces or not any(w["sandboxes"] for w in workspaces):
        raise ContractError("profile must contain at least one enabled generic sandbox")
    if set(bindings) != used_bindings:
        raise ContractError("unused administrator bindings must be removed")
    claims = [r["name"] for r in all_refs]
    if len(claims) != len(set(claims)):
        raise ContractError("sharing retained claims between sandboxes is not supported")
    plan = {"schemaVersion": 3 if confidential and "storageContracts" in confidential else 2 if confidential else 1, "sourceRevision": SOURCE_REVISION, "ownerID": owner,
            "namespace": config["namespace"], "namespaceUID": config["namespaceUID"],
            "ownerSubject": config["ownerSubject"], "mode": mode, "gatewayVersion": config["gatewayVersion"],
            "requestedPlacement": ({"supervisor": "confidential", "workload": "confidential"}
                                   if confidential else {"supervisor": "container", "workload": mode}),
            "runtimeClass": runtime_ref,
            "claims": sorted(all_refs, key=lambda r: (r["workspace"], r["name"])),
            "workspaces": sorted(workspaces, key=lambda w: w["name"])}
    if confidential:
        slots = [f"{workspace['name']}/{sandbox['name']}"
                 for workspace in workspaces for sandbox in workspace["sandboxes"]]
        try:
            plan["attestation"] = attestation.placement_contract(
                {"attestation": confidential["settings"]}, confidential["owner"],
                confidential["registration"], confidential["installation"], slots,
                runtime_ref["name"])
        except attestation.AttestationError as exc:
            raise ContractError(str(exc), safe_reason=str(exc)) from None
        if "storageContracts" in confidential:
            try:
                plan["storageContracts"]=confidential["storageContracts"]
                plan["attestation"]=storage_contract.bind_placements(plan["attestation"],plan["storageContracts"])
                storage_contract.validate_plan(plan)
            except storage_contract.StorageContractError as error:
                raise ContractError(str(error),safe_reason=str(error)) from None
        placements = plan["attestation"]["placements"]
        if confidential.get("placements") is not None and confidential["placements"] != placements:
            raise ContractError("enrolled confidential placements changed", safe_reason="PlacementRejected")
        for workspace in workspaces:
            for sandbox in workspace["sandboxes"]:
                slot = f"{workspace['name']}/{sandbox['name']}"
                placement = placements[slot]["workload"]
                template = sandbox["spec"]["template"]
                platform = template.setdefault("platform_config", {})
                if not isinstance(platform, dict):
                    raise ContractError("confidential Pod template is invalid", safe_reason="PlacementRejected")
                annotations = platform.setdefault("annotations", {})
                if not isinstance(annotations, dict):
                    raise ContractError("confidential Pod annotations are invalid", safe_reason="PlacementRejected")
                platform["runtime_class_name"] = placement["runtime_class_name"]
                if placement.get("manual_launch_review") is True:
                    if INIT_DATA_ANNOTATION in annotations:
                        raise ContractError("reviewed reservation contains init-data", safe_reason="PlacementRejected")
                else:
                    annotations[INIT_DATA_ANNOTATION] = placement["init_data"]
                sandbox["annotations"][REVISION] = digest(sandbox["spec"])
    if any(p["type"] == "custom-inference" for w in workspaces for p in w["providers"]):
        plan["customInferenceURL"] = config["customInferenceURL"]
    retired = config.get("retiredSandboxes", {})
    if not isinstance(retired, dict):
        raise ContractError("retiredSandboxes must map workspace/sandbox names to retained IDs")
    for target, identifier in retired.items():
        if (not isinstance(target, str) or target.count("/") != 1 or target in used_bindings
                or not all(NAME.fullmatch(part) for part in target.split("/"))):
            raise ContractError("retired sandbox must be a distinct, named former workload")
        try:
            if str(uuid.UUID(identifier)) != identifier:
                raise ValueError()
        except (ValueError, TypeError, AttributeError):
            raise ContractError("retired sandbox requires its recorded UUID") from None
    if retired:
        plan["retiredSandboxes"] = dict(retired)
    return {**plan, "revision": digest(plan)}


def _check_document_capabilities(document, kind):
    # These fields belong to SAW's common language but are consumed by the VM
    # chart, not its normalized installer models. Reject before normalization
    # so the Kubernetes path cannot silently drop UI/harness requirements.
    if kind == "Sandboxes":
        for entry in document.get("spec", {}).get("sandboxes", []):
            if entry.get("enabled", True) and entry.get("harnessRequired") and not entry.get("harnessRef"):
                raise ContractError("required harness capability has no harnessRef")
