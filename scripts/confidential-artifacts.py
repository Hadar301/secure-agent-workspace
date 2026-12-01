#!/usr/bin/env -S uv run --script
"""Render public confidential artifacts. Never reads credentials or applies objects."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import sys
import yaml

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("saw_attestation", ROOT/"kubernetes-runtime/saw_kubernetes/attestation.py")
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)

def site_for_profile(site, profile):
    """Return a copy of a site with only the selected profile's Vault paths."""
    refs = site.get("credentialReferences") if isinstance(site, dict) else None
    if (not isinstance(profile, str) or not profile
            or not isinstance(refs, dict) or not isinstance(refs.get(profile), dict)):
        raise a.AttestationError("CredentialReferenceRejected")
    selected = dict(site)
    selected["credentialReferences"] = refs[profile]
    return selected

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=["initdata","trustee-resources","launch-input","launch-policy","initializer-input","storage-admission","storage-driver","storage-initializer","process-input","azure-userdata-budget"])
    parser.add_argument("--process-inputs", help="Local JSON with public files and preparation inputs")
    parser.add_argument("--initdata-artifact", help="Public prepared init-data JSON")
    parser.add_argument("--forwarder-max-bytes", type=int, help="Reviewed byte bound")
    parser.add_argument("--forwarder-max-lines", type=int, help="Reviewed line bound")
    parser.add_argument("--values")
    parser.add_argument("--owner")
    parser.add_argument("--subject")
    parser.add_argument("--workspace")
    parser.add_argument("--sandbox")
    parser.add_argument("--registration")
    parser.add_argument("--installation")
    parser.add_argument("--slot")
    parser.add_argument("--role",choices=["supervisor","workload"])
    parser.add_argument("--profile")
    parser.add_argument("--secret-store")
    parser.add_argument("--policy")
    parser.add_argument("--pod")
    parser.add_argument("--storage-boundary", help="Reviewed public schema-3 storage JSON")
    parser.add_argument("--runtime-profile", help="Reviewed public CRI-O profile JSON")
    parser.add_argument("--output")
    parser.add_argument("--job-name")
    parser.add_argument("--publication", help="Reviewed public harness/model publication JSON")
    args=parser.parse_args()
    if args.action == "azure-userdata-budget":
        if not args.initdata_artifact or not args.output or args.forwarder_max_bytes is None or args.forwarder_max_lines is None:
            parser.error("azure-userdata-budget requires --initdata-artifact, both forwarder bounds and --output")
    elif args.action in ("launch-input", "launch-policy"):
        if not args.pod or not args.output or (args.action == "launch-policy" and not args.policy):
            parser.error("launch actions require --pod and --output; launch-policy also requires --policy")
    elif args.action in {"storage-admission","storage-driver","storage-initializer"}:
        if not args.storage_boundary or not args.output:
            parser.error("storage-admission requires --storage-boundary and --output")
    elif args.action == "process-input":
        if not args.process_inputs or not args.output:
            parser.error("process-input requires --process-inputs and --output")
    elif args.action == "initializer-input":
        if not all([args.owner, args.subject, args.workspace, args.sandbox]):
            parser.error("initializer-input requires --owner, --subject, --workspace and --sandbox")
    elif not args.values or not args.owner or not args.registration:
        parser.error("this action requires --values, --owner and --registration")
    if args.publication and args.action != "initializer-input":
        parser.error("--publication is only valid for initializer-input")
    try:
        if args.action == "azure-userdata-budget":
            sys.path.insert(0,str(ROOT/"kubernetes-runtime"))
            from saw_kubernetes import storage_policy
            try:
                with open(args.initdata_artifact,"rb") as stream:
                    raw=stream.read(2*1024*1024+1)
                if len(raw)>2*1024*1024:raise ValueError()
                artifact=json.loads(raw)
                result=storage_policy.azure_userdata_budget(artifact["initdata"]["annotation"],
                    forwarder_bytes=args.forwarder_max_bytes,forwarder_lines=args.forwarder_max_lines)
                fd=os.open(args.output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                with os.fdopen(fd,"w") as stream:
                    stream.write(json.dumps(result,sort_keys=True,separators=(",",":"))+"\n")
            except storage_policy.PolicyError as error:
                print(str(error),file=sys.stderr)
                return 1
            except (OSError,ValueError,TypeError,KeyError,RecursionError):
                print("ConfidentialAzureUserDataBudgetRejected",file=sys.stderr)
                return 1
            print("Prepared a size bound; platform verification and launch approval remain required.")
            return 0
        if args.action == "process-input":
            sys.path.insert(0, str(ROOT / "kubernetes-runtime"))
            from saw_kubernetes.compiler import prepare_confidential_process, ContractError
            try:
                def unique(pairs):
                    result = {}
                    for key, value in pairs:
                        if key in result:
                            raise ValueError()
                        result[key] = value
                    return result
                with open(args.process_inputs, "rb") as stream:
                    raw = stream.read(2 * 1024 * 1024 + 1)
                if len(raw) > 2 * 1024 * 1024:
                    raise ValueError()
                data = json.loads(raw, object_pairs_hook=unique)
                if not isinstance(data, dict) or set(data) != {"files", "inputs"}:
                    raise ValueError()
                result = prepare_confidential_process(data["files"], data["inputs"])
                encoded = json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n"
                fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w") as stream:
                    stream.write(encoded)
            except (ContractError, OSError, ValueError, TypeError, KeyError, RecursionError):
                print("ConfidentialProcessPreparationRejected", file=sys.stderr)
                return 1
            print("Prepared unqualified process input; no plan or approval was created.")
            return 0
        if args.action in {"storage-admission","storage-driver","storage-initializer"}:
            sys.path.insert(0, str(ROOT / "kubernetes-runtime"))
            from saw_kubernetes import storage_admission, storage_contract
            try:
                def unique(pairs):
                    result = {}
                    for key, value in pairs:
                        if key in result:
                            raise ValueError()
                        result[key] = value
                    return result
                config = storage_contract.validate(json.loads(
                    Path(args.storage_boundary).read_text(), object_pairs_hook=unique))
                result = (storage_contract.driver_placement(config) if args.action == "storage-driver"
                          else storage_contract.initializer_job(config,args.job_name) if args.action == "storage-initializer"
                          else storage_admission.all_resources(config))
                encoded = (a.canonical(result)+"\n" if args.action == "storage-driver"
                           else yaml.safe_dump(result,sort_keys=False) if args.action == "storage-initializer"
                           else yaml.safe_dump_all(result, sort_keys=False))
                fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w") as stream:
                    stream.write(encoded)
            except (storage_admission.AdmissionError, storage_contract.StorageContractError) as error:
                print(str(error), file=sys.stderr)
                return 1
            print("Prepared public storage artifact; no objects were applied.")
            return 0
        if args.action == "initializer-input":
            sys.path.insert(0, str(ROOT / "kubernetes-runtime"))
            from saw_kubernetes.guest_initialize import configuration, InitializationError
            try:
                publication = None
                if args.publication:
                    with open(args.publication, "rb") as stream:
                        raw = stream.read(131073)
                    if len(raw) > 131072:
                        raise InitializationError("ConfidentialInitializerInputRejected")
                    def unique(pairs):
                        value = {}
                        for key, item in pairs:
                            if key in value:
                                raise InitializationError("ConfidentialInitializerInputRejected")
                            value[key] = item
                        return value
                    publication = json.loads(raw, object_pairs_hook=unique)
                    if not isinstance(publication, dict):
                        raise InitializationError("ConfidentialInitializerInputRejected")
                result = configuration(args.owner, args.subject, args.workspace, args.sandbox, publication=publication)
            except InitializationError as error:
                print(str(error), file=sys.stderr)
                return 1
            print(a.canonical(result))
            return 0
        if args.action in ("launch-input", "launch-policy"):
            pod = yaml.safe_load(Path(args.pod).read_text())
            if args.action == "launch-input":
                encoded = yaml.safe_dump(a.launch_policy_input(pod), sort_keys=False)
            else:
                encoded = a.compile_launch_policy(pod, Path(args.policy).read_text(),
                    json.loads(Path(args.runtime_profile).read_text()) if args.runtime_profile else None)
            # No manifest on stdout. Do not overwrite inputs or follow a link.
            fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as stream:
                stream.write(encoded)
            print("Prepared private launch artifact; deploy the original Pod manifest.")
            return 0
        values=yaml.safe_load(Path(args.values).read_text())
        site=values["containerSites"][args.owner]
        if args.action=="initdata":
            result=a.initdata(site,args.owner,args.registration,args.installation,args.slot,args.role)
        else:
            site = site_for_profile(site, args.profile)
            result=a.trustee_resources(site,args.owner,args.registration,site["providerPolicy"],args.secret_store)
        print(json.dumps(result,sort_keys=True,indent=2))
        return 0
    except a.AttestationError as exc:
        print(str(exc),file=sys.stderr)
    except (OSError,ValueError,KeyError,TypeError,yaml.YAMLError):
        print("AttestationConfigurationRejected",file=sys.stderr)
    return 1

if __name__=="__main__":
    raise SystemExit(main())
