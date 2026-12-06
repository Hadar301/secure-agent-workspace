#!/usr/bin/env bash
# Quickstart: run APF as the governance interceptor in NS without Argo CD.
# Install the inputs chart and the same public APF chart the pattern uses.
set -euo pipefail

NS="${NS:-openshell-agents}"
APF_SEED="${APF_SEED:-$HOME/.apf-keys/apf.seed}"
REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
CHART="$REPO_DIR/charts/governance-interceptor"
PYTHON="${PYTHON:-python3}"

die() { printf 'Error: %s\n' "$*" >&2; exit 1; }

[[ -f "$APF_SEED" ]] || die "no signing seed at $APF_SEED (make apf-keys, or set APF_SEED)"
[[ -f "$CHART/files/apf/bundle.tar.gz" ]] || die "no signed bundle in the chart (make apf-bundle)"
"$PYTHON" "$REPO_DIR/scripts/apf-bundle.py" verify

apf_tmp=$(mktemp -d)
trap 'rm -rf -- "$apf_tmp"' EXIT
values="$apf_tmp/values.yaml"

helm template governance-interceptor "$CHART" -n "$NS" --set engine=apf \
  --show-only templates/apf-application.yaml | "$PYTHON" -c '
import sys, yaml

source = yaml.safe_load(sys.stdin)["spec"]["source"]
values = source["helm"]["valuesObject"]
service = values["policyService"]
print("#", source["repoURL"], source["targetRevision"],
      service["signing"]["existingSecret"], service["signing"]["keyFile"],
      service["http"]["tokenSecret"])
print(yaml.safe_dump(values, sort_keys=False))' > "$values"
read -r _ repository digest signing_secret signing_key http_secret < "$values"

# The APF chart takes over the release name the interceptor chart uses.
namespace=$(oc get namespace "$NS" --ignore-not-found -o name)
if [[ -z "$namespace" ]]; then
  oc create namespace "$NS"
else
  chart=$(helm list -n "$NS" --filter '^governance-interceptor$' -o json | "$PYTHON" -c \
    'import json,sys; r=json.load(sys.stdin); print(r[0]["chart"] if r else "")')
  if [[ "$chart" == governance-interceptor-* ]]; then
    die "release governance-interceptor is the OpenShell interceptor; remove it first: helm uninstall governance-interceptor -n $NS"
  fi
fi

printf 'Creating APF signing and HTTP Secrets in %s...\n' "$NS"
oc -n "$NS" create secret generic "$signing_secret" \
  --from-file="$signing_key=$APF_SEED" \
  --dry-run=client -o yaml | oc apply -f - >/dev/null
existing_http_secret=$(oc -n "$NS" get secret "$http_secret" --ignore-not-found -o name)
if [[ -z "$existing_http_secret" ]]; then
  openssl rand -hex 32 > "$apf_tmp/http-token"
  oc -n "$NS" create secret generic "$http_secret" --from-file="token=$apf_tmp/http-token" >/dev/null
fi

printf 'Installing APF inputs in %s...\n' "$NS"
helm upgrade --install governance-apf-inputs "$CHART" -n "$NS" \
  --set engine=apf --set apf.application.enabled=false --set apf.externalSecrets.enabled=false

printf 'Installing APF %s...\n' "$digest"
helm upgrade --install governance-interceptor "$repository@$digest" -n "$NS" -f "$values"

oc -n "$NS" rollout status deployment/governance-interceptor --timeout=180s
printf 'APF is serving governance-interceptor.%s.svc:18081.\n' "$NS"
printf 'Create SAWs with GOVERNANCE_ENGINE=apf. Restart existing VMs after changing the engine.\n'
