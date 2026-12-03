#!/usr/bin/env python3
"""Stage approved resources and request operator-managed reloads; never grant access.

The reconciler reads Secret metadata, not payloads. Vault bootstrap is a separate
administrator command whose token stays outside the cluster workload and argv.
"""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
import sys
import urllib.error
import urllib.request


MANAGED = "saw.redhat.com/trustee-managed-resources"
REVISION = "saw.redhat.com/trustee-resource-revision"
VERIFIED = "saw.redhat.com/trustee-verified-versions"
METADATA = "application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1"
SA_DIR = Path("/var/run/secrets/kubernetes.io/serviceaccount")
NAME = re.compile(r"saw-cc-[a-f0-9]{56}")
SEGMENT = re.compile(r"[A-Za-z0-9_-]+")
CREDENTIAL_TEMPLATE = "{{ $nonempty := index .credential 0 }}{{ .credential }}"
SOURCE = "saw.redhat.com/trustee-source"


class BridgeError(Exception):
    """A safe diagnostic that contains no remote response body or credentials."""


class APIError(BridgeError):
    def __init__(self, status):
        self.status = status
        super().__init__(f"API request failed (HTTP {status})")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise BridgeError("API redirects are not permitted")


class API:
    def __init__(self, server, token_file, ca_file):
        if not re.fullmatch(r"https://(?:[A-Za-z0-9.-]+|\[[a-fA-F0-9:]+\])(?::[0-9]+)?", server):
            raise BridgeError("an HTTPS API server without a path is required")
        self.server = server
        self.token_file = Path(token_file)
        self.opener = urllib.request.build_opener(
            NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=ca_file)))

    def request(self, method, path, body=None, metadata=False, vault=False):
        token = self.token_file.read_text().strip()
        if not token or "\n" in token or "\r" in token:
            raise BridgeError("invalid API token file")
        headers = {"X-Vault-Token": token} if vault else {"Authorization": "Bearer " + token}
        headers["Accept"] = METADATA if metadata else "application/json"
        headers["Content-Type"] = "application/json-patch+json" if method == "PATCH" else "application/json"
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.server + path, data=data, headers=headers, method=method)
        try:
            with self.opener.open(req, timeout=3) as response:
                raw = response.read(2 * 1024 * 1024)
            return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            raise APIError(exc.code) from None
        except (urllib.error.URLError, TimeoutError, ValueError):
            raise BridgeError("API connection or response failed") from None


def validate_config(config):
    """Also validate externally supplied bootstrap files before forming URLs/ACLs."""
    for key in ("namespace", "trusteeName", "kbsConfigName", "bootstrapPolicyName"):
        if not re.fullmatch(r"[a-z0-9]([-a-z0-9]*[a-z0-9])?", config[key]):
            raise BridgeError("invalid bridge object name")
    vault = config["vault"]
    for key in ("mount", "authMount"):
        if not SEGMENT.fullmatch(vault[key]):
            raise BridgeError("invalid Vault mount")
    if not re.fullmatch(r"[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*", vault["prefix"]):
        raise BridgeError("invalid Vault prefix")
    if not re.fullmatch(r"[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}", config["installationID"]):
        raise BridgeError("invalid installation ID")
    api = config.get("kubernetesAPI")
    try:
        api_network = ipaddress.ip_network(api["serviceCIDR"], strict=True)
        api_port = api["port"]
    except (KeyError, TypeError, ValueError):
        raise BridgeError("invalid Kubernetes API egress configuration") from None
    if (api_network.prefixlen != api_network.max_prefixlen or type(api_port) is not int
            or not 1 <= api_port <= 65535):
        raise BridgeError("Kubernetes API egress must name one service IP and port")
    seen = set()
    for resource in config["resources"]:
        name = resource["name"]
        if not NAME.fullmatch(name) or name in seen:
            raise BridgeError("invalid or duplicate resource identity")
        seen.add(name)
        if not re.fullmatch(r"([a-f0-9]{16,64}|[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12})",
                            resource["registrationID"]):
            raise BridgeError("invalid registration ID")
        if resource["guestRole"] not in {"supervisor", "notebook"}:
            raise BridgeError("invalid guest role")
        required_role = {"inference": "supervisor", "browser-proof": "notebook"}.get(resource["purpose"])
        if required_role and resource["guestRole"] != required_role:
            raise BridgeError("resource purpose is assigned to the wrong guest role")
        if not re.fullmatch(r"[a-z0-9]([-a-z0-9]*[a-z0-9])?", resource["purpose"]):
            raise BridgeError("invalid resource purpose")
        if not SEGMENT.fullmatch(resource["vaultProperty"]):
            raise BridgeError("invalid Vault property")
        owner = resource["owner"]
        if (not isinstance(owner, dict) or not isinstance(owner.get("subject"), str) or not owner["subject"]
                or not isinstance(owner.get("issuer"), str) or not owner["issuer"].startswith("https://")):
            raise BridgeError("immutable owner issuer and subject are required")
        # Match Helm's Go JSON encoder, including its HTML/U+2028 escaping.
        identity = json.dumps([config["installationID"], owner["issuer"], owner["subject"],
                               resource["registrationID"], resource["guestRole"], resource["purpose"]],
                              ensure_ascii=False, separators=(",", ":"))
        for character, escaped in (("<", "\\u003c"), (">", "\\u003e"), ("&", "\\u0026"),
                                   ("\u2028", "\\u2028"), ("\u2029", "\\u2029")):
            identity = identity.replace(character, escaped)
        if name != "saw-cc-" + hashlib.sha256(identity.encode()).hexdigest()[:56]:
            raise BridgeError("resource name does not match the declared immutable identity")
        expected = "/".join((vault["prefix"], config["installationID"],
                             resource["registrationID"], resource["guestRole"], resource["purpose"], name))
        if resource["vaultPath"] != expected or resource["kbsResource"] != f"default/{name}/value":
            raise BridgeError("resource mapping does not match the registration contract")
        source = json.dumps([vault["server"], vault["mount"], expected, resource["vaultProperty"]], separators=(",", ":"))
        if resource["sourceDigest"] != hashlib.sha256(source.encode()).hexdigest():
            raise BridgeError("resource source marker does not match its Vault mapping")


def owned_by(obj, kind, uid):
    return any(ref.get("kind") == kind and ref.get("uid") == uid and ref.get("controller") is True
               for ref in obj.get("metadata", {}).get("ownerReferences", []))


def condition_ready(obj):
    return any(condition.get("type") == "Ready" and condition.get("status") == "True"
               for condition in obj.get("status", {}).get("conditions", []))


def bridge_enabled(config):
    enabled = config.get("enabled", True)
    if type(enabled) is not bool:
        raise BridgeError("bridge enabled flag must be a boolean")
    return enabled


def secret_store_matches(store, config, resource):
    vault = config["vault"]
    expected = {
        "provider": {
            "vault": {
                "server": vault["server"],
                "path": vault["mount"],
                "version": "v2",
                "caProvider": vault["caProvider"],
                "auth": {
                    "kubernetes": {
                        "mountPath": vault["authMount"],
                        "role": resource["name"],
                        "serviceAccountRef": {
                            "name": resource["name"],
                            "audiences": [vault["audience"]],
                        },
                    }
                },
            }
        }
    }
    return store.get("spec") == expected


def kubernetes_api_server(config, environment):
    try:
        host = ipaddress.ip_address(environment["KUBERNETES_SERVICE_HOST"])
        network = ipaddress.ip_network(config["kubernetesAPI"]["serviceCIDR"], strict=True)
        port = int(environment.get("KUBERNETES_SERVICE_PORT_HTTPS", "443"))
    except (KeyError, TypeError, ValueError):
        raise BridgeError("invalid Kubernetes API service address") from None
    if host not in network or port != config["kubernetesAPI"]["port"]:
        raise BridgeError("Kubernetes API service does not match approved egress")
    server_host = f"[{host}]" if host.version == 6 else str(host)
    return f"https://{server_host}:{port}"


def patch_object(api, path, obj, annotations, spec=None):
    """One optimistic patch preserves unrelated fields and rejects concurrent edits."""
    metadata = obj["metadata"]
    merged = dict(metadata.get("annotations") or {})
    merged.update(annotations)
    patch = [{"op": "test", "path": "/metadata/resourceVersion", "value": metadata["resourceVersion"]},
             {"op": "add", "path": "/metadata/annotations", "value": merged}]
    for key, value in (spec or {}).items():
        patch.append({"op": "add", "path": "/spec/" + key, "value": value})
    return api.request("PATCH", path, patch)


def reconcile(config, api):
    if not bridge_enabled(config):
        return {"status": "disabled"}
    validate_config(config)
    ns = config["namespace"]
    core = f"/api/v1/namespaces/{ns}"
    coco = f"/apis/confidentialcontainers.org/v1alpha1/namespaces/{ns}"
    trustee = api.request("GET", coco + "/trusteeconfigs/" + config["trusteeName"])
    uid = trustee["metadata"]["uid"]
    if trustee["spec"].get("profileType") != "Restricted":
        raise BridgeError("Restricted Trustee profile is required")
    reference = trustee.get("status", {}).get("kbsConfigRef", {})
    if reference.get("name") != config["kbsConfigName"] or reference.get("namespace") != ns:
        raise BridgeError("operator-generated KbsConfig is not available")
    policy = api.request("GET", f"/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies/"
                         + config["bootstrapPolicyName"])
    pspec = policy.get("spec", {})
    if (pspec.get("podSelector") != {"matchLabels": {"app": "kbs"}}
            or "Ingress" not in pspec.get("policyTypes", []) or pspec.get("ingress", [])):
        raise BridgeError("closed bootstrap KBS ingress is required for staging")
    path = coco + "/kbsconfigs/" + config["kbsConfigName"]
    kbs = api.request("GET", path)
    if not owned_by(kbs, "TrusteeConfig", uid):
        raise BridgeError("KbsConfig ownership does not match TrusteeConfig")
    if kbs["spec"].get("kbsConfigMapName") != config["kbsConfigName"]:
        raise BridgeError("unexpected operator configuration ConfigMap")
    cm_path = core + "/configmaps/" + config["kbsConfigName"]
    cm = api.request("GET", cm_path, metadata=True)
    if not owned_by(cm, "TrusteeConfig", uid):
        raise BridgeError("configuration ConfigMap ownership does not match TrusteeConfig")
    try:
        previous = json.loads((kbs["metadata"].get("annotations") or {}).get(MANAGED, "[]"))
    except (TypeError, ValueError):
        raise BridgeError("invalid managed resource inventory") from None
    if not isinstance(previous, list) or not all(isinstance(x, str) and NAME.fullmatch(x) for x in previous):
        raise BridgeError("invalid managed resource inventory")
    annotations = kbs["metadata"].get("annotations") or {}
    try:
        verified = json.loads(annotations.get(VERIFIED, "[]"))
        if (not isinstance(verified, list) or any(
                not isinstance(row, list) or len(row) != 3
                or not all(isinstance(value, str) and value for value in row)
                or not NAME.fullmatch(row[0]) for row in verified)
                or len({row[0] for row in verified}) != len(verified)):
            raise ValueError()
    except (TypeError, ValueError):
        raise BridgeError("invalid verified resource inventory") from None
    current = kbs["spec"].get("kbsSecretResources") or []
    if not isinstance(current, list) or not all(isinstance(name, str) for name in current):
        raise BridgeError("invalid KbsConfig resource list")
    attached = set(current) & set(previous)
    active, versions = [], []
    waiting = unsafe = degraded = 0
    for resource in config["resources"]:
        name = resource["name"]
        try:
            store = api.request("GET", f"/apis/external-secrets.io/v1/namespaces/{ns}/secretstores/{name}")
            if not secret_store_matches(store, config, resource):
                unsafe += 1
                continue
            store_ready = condition_ready(store)
            es = api.request("GET", f"/apis/external-secrets.io/v1/namespaces/{ns}/externalsecrets/{name}")
            ready = condition_ready(es)
            es_spec = es.get("spec", {})
            fields = es_spec.get("data") or []
            target = es_spec.get("target") or {}
            template = target.get("template") or {}
            source_matches = (len(fields) == 1 and fields[0].get("secretKey") == "credential"
                              and fields[0].get("remoteRef", {}).get("key") == resource["vaultPath"]
                              and fields[0].get("remoteRef", {}).get("property") == resource["vaultProperty"])
            if (es.get("metadata", {}).get("deletionTimestamp")
                    or target.get("name") != name or target.get("creationPolicy") != "Owner"
                    or template.get("engineVersion") != "v2"
                    or template.get("data") != {"value": CREDENTIAL_TEMPLATE}
                    or es_spec.get("dataFrom")
                    or es_spec.get("secretStoreRef") != {"name": name, "kind": "SecretStore"}
                    or not source_matches):
                unsafe += 1
                continue
            secret = api.request("GET", core + "/secrets/" + name, metadata=True)
            if (not owned_by(secret, "ExternalSecret", es["metadata"]["uid"])
                    or (secret.get("metadata", {}).get("annotations") or {}).get(SOURCE) != resource["sourceDigest"]
                    or secret.get("metadata", {}).get("deletionTimestamp")):
                unsafe += 1
                continue
            uid = secret.get("metadata", {}).get("uid")
            resource_version = secret.get("metadata", {}).get("resourceVersion")
            if not isinstance(uid, str) or not uid or not isinstance(resource_version, str) or not resource_version:
                unsafe += 1
                continue
            version = [name, uid, resource_version]
            if not (store_ready and ready):
                if name in attached and version in verified:
                    degraded += 1
                    active.append(name)
                    versions.append(version)
                    continue
                elif name in attached:
                    unsafe += 1
                    continue
                else:
                    waiting += 1
                    continue
            active.append(name)
            versions.append(version)
        except APIError as exc:
            if exc.status != 404:
                raise
            if name in attached:
                unsafe += 1
            else:
                waiting += 1
    desired = sorted(r["name"] for r in config["resources"])
    resources = sorted((set(current) - set(previous) - set(desired)) | set(active))
    inventory = json.dumps(desired, separators=(",", ":"))
    verified_json = json.dumps(sorted(versions), separators=(",", ":"))
    revision = hashlib.sha256(verified_json.encode()).hexdigest()
    membership_changed = resources != current
    refreshed = False
    # Membership changes already roll KBS through the operator-managed volume
    # update. For a value-only change, update the watched ConfigMap first.
    if not membership_changed and annotations.get(REVISION) != revision:
        if (cm["metadata"].get("annotations") or {}).get(REVISION) != revision:
            patch_object(api, cm_path, cm, {REVISION: revision})
            refreshed = True
    checkpoint = {MANAGED: inventory, VERIFIED: verified_json, REVISION: revision}
    if membership_changed or any(annotations.get(key) != value for key, value in checkpoint.items()):
        patch_object(api, path, kbs, checkpoint,
                     {"kbsSecretResources": resources} if membership_changed else None)
    if unsafe or degraded:
        raise BridgeError(f"{unsafe} unsafe resource(s) detached; {degraded} refresh failure(s) retained")
    return {"registered": len(desired), "ready": len(active), "waiting": waiting,
            "status": "waiting" if waiting else "ready",
            "reloadRequested": membership_changed or refreshed}


def bootstrap(config, api):
    """Exact-path Vault ACLs and per-resource Kubernetes auth; no secret writes."""
    validate_config(config)
    vault = config["vault"]
    for resource in config["resources"]:
        name = resource["name"]
        acl_path = vault["mount"] + "/data/" + resource["vaultPath"]
        policy = ("path " + json.dumps(acl_path) + ' { capabilities = ["read"] }\n'
                  'path "auth/token/lookup-self" { capabilities = ["read"] }\n'
                  'path "auth/token/renew-self" { capabilities = ["update"] }\n')
        api.request("PUT", "/v1/sys/policies/acl/" + name, {"policy": policy}, vault=True)
        api.request("POST", f"/v1/auth/{vault['authMount']}/role/{name}", {
            "bound_service_account_names": [name],
            "bound_service_account_namespaces": [config["namespace"]],
            "audience": vault["audience"], "token_policies": [name],
            "token_no_default_policy": True, "token_ttl": "5m", "token_max_ttl": "10m",
        }, vault=True)
    return {"configuredVaultIdentities": len(config["resources"])}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=["reconcile", "bootstrap"])
    parser.add_argument("--config", required=True, help="public config.json from the bridge ConfigMap")
    parser.add_argument("--token-file", help="administrator Vault token file (bootstrap only)")
    parser.add_argument("--ca-file", help="Vault CA file (bootstrap only)")
    parser.add_argument("--vault-server", help="reachable HTTPS Vault endpoint (bootstrap only)")
    args = parser.parse_args(argv)
    try:
        config = json.loads(Path(args.config).read_text())
        enabled = bridge_enabled(config)
        if args.command == "reconcile" and not enabled:
            print(json.dumps({"status": "disabled"}))
            return 0
        if args.command == "bootstrap" and not enabled:
            raise BridgeError("credential bridge is disabled")
        validate_config(config)
        if args.command == "bootstrap":
            if not args.token_file or not args.ca_file:
                raise BridgeError("bootstrap requires --token-file and --ca-file")
            result = bootstrap(config, API(args.vault_server or config["vault"]["server"],
                                           args.token_file, args.ca_file))
        else:
            server = kubernetes_api_server(config, os.environ)
            result = reconcile(config, API(server, SA_DIR / "token", SA_DIR / "ca.crt"))
        print(json.dumps(result, sort_keys=True))
        return 0
    except BridgeError as exc:
        print("Trustee bridge: " + str(exc), file=sys.stderr)
    except (OSError, ValueError, KeyError, TypeError):
        print("Trustee bridge: invalid configuration or unavailable local input", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
