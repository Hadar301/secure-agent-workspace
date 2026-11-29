"""Canonical CRI-O guest-storage adapters for reviewed policy compilers.

Callers must validate generator provenance, complete Pod shape and OCI output
before these transformations. This module grants no enrollment or launch.
"""
FIXED_DATA = {
    "common": "fe72866b3840675364daa789dff7f93602b5bde4ddea5b66ad1f898ad944c4bc",
    "sandbox": "ed9bcaa593756ab3759f4401a35a52bcd9499f8251fb788bbec7825b18c1606d",
    "request_defaults": "a9e85a01e5f24a3c1b6ed4e7696513de03392727956aa16d023fea6464e38621",
    "devices": "e9eade0bccab570371b3107e11f3de1f78b50bde0ea1c63a8d2a27df3f576081",
    "cluster_config": "175638aa2e84113b47c6a177e56b0ee113e892ab1402bd52fab4f5f5bbac734e",
}


def adapt_local_volumes(data, gid, local_volumes):
    """Bind the reviewed CRI-O local volumes and privileged guest fields."""
    for container in data["containers"]:
        oci = container["OCI"]
        name = oci["Annotations"].get("io.kubernetes.cri.container-name")
        volumes = local_volumes.get(name)
        if not volumes:
            continue
        original = {"driver": "", "driver_options": ["encryption_key=ephemeral"],
                    "fs_group": {"group_change_policy": 0, "group_id": gid},
                    "fstype": "ext4", "mount_point": "$(spath)/$(b64_device_id)",
                    "options": [], "shared": True, "source": ""}
        if container["storages"] != [original] * len(volumes):
            raise ValueError()
        container["storages"] = []
        for mount in oci["Mounts"]:
            volume = volumes.get(mount["destination"])
            if volume is None:
                continue
            source = "^/run/kata-containers/shared/containers/$(sandbox-id)/rootfs/local/" + volume + "$"
            mount.update(type_="local", source=source)
            container["storages"].append({"driver": "local", "driver_options": [],
                "fs_group": None, "fstype": "local", "mount_point": source,
                "options": ["mode=0777", "fsgid=" + str(gid)],
                "shared": False, "source": "local"})
        if len(container["storages"]) != len(volumes):
            raise ValueError()
        if name != "azure-disk-helper":
            continue
        # CRI-O applies all capabilities to this explicitly privileged role.
        # The host runtime must keep privileged_without_host_devices enabled.
        oci["Process"]["Capabilities"] = {key: ["$(privileged_caps)"]
                                            for key in oci["Process"]["Capabilities"]}
        options = {
            "/proc": ["nosuid", "noexec", "nodev", "rw"],
            "/dev": ["nosuid", "strictatime", "mode=755", "size=65536k", "rw"],
            "/dev/pts": ["nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620", "gid=5", "rw"],
            "/dev/mqueue": ["nosuid", "noexec", "nodev", "rw"],
            "/sys": ["nosuid", "noexec", "nodev", "rw", "rslave"],
            "/sys/fs/cgroup": ["nosuid", "noexec", "nodev", "rw", "relatime", "rslave"],
            "/etc/resolv.conf": ["bind", "nodev", "nosuid", "noexec", "rw"],
            "/etc/hostname": ["bind", "rw"],
            "/run/.containerenv": ["bind", "rw"],
        }
        for mount in oci["Mounts"]:
            if mount["destination"] in options:
                mount["options"] = options[mount["destination"]]


def extend_rules(rules, table):
    """Use the same reviewed role, identity and mount checks in both paths."""
    if table not in {'saw_storage_lab', 'saw_storage'}:
        raise ValueError('StoragePolicyTableRejected')
    needle = '    input.OCI.Process.User.UID > 0\n    input.OCI.Process.NoNewPrivileges == true'
    if rules.count(needle) != 1 or rules.count('    saw_crio_identity\n') != 1:
        raise ValueError()
    rules = rules.replace(needle, '    input.OCI.Process.User.UID == policy_data.saw_storage_lab.roles[name].uid\n    input.OCI.Process.NoNewPrivileges == policy_data.saw_storage_lab.roles[name].noNewPrivileges')
    rules = rules.replace('    saw_crio_identity\n', '    saw_crio_identity\n    saw_storage_lab_identity\n    saw_storage_lab_mounts\n')
    identity_privilege = '    object.get(a, "io.kubernetes.cri-o.PrivilegedRuntime", "false") == "false"'
    sandbox_privilege = '    a["io.kubernetes.cri-o.PrivilegedRuntime"] == "false"'
    if rules.count(identity_privilege) != 1 or rules.count(sandbox_privilege) != 1:
        raise ValueError()
    rules = rules.replace(identity_privilege, '    saw_storage_lab_privilege_context(a)')
    rules = rules.replace(sandbox_privilege, '    a["io.kubernetes.cri-o.PrivilegedRuntime"] == "true"')
    rules += '\n\nsaw_storage_lab_privilege_context(a) if {\n    a["io.kubernetes.cri-o.ContainerType"] == "sandbox"\n    a["io.kubernetes.cri-o.PrivilegedRuntime"] == "true"\n}\n\nsaw_storage_lab_privilege_context(a) if {\n    a["io.kubernetes.cri-o.ContainerType"] == "container"\n    object.get(a, "io.kubernetes.cri-o.PrivilegedRuntime", "false") == "false"\n}\n'
    rules += '\n\nsaw_storage_lab_identity if {\n    input.OCI.Annotations["io.kubernetes.pod.uid"] == policy_data.saw_storage_lab.podUID\n}\n'
    propagation_check = '    count(i_linux.RootfsPropagation) == 0'
    if rules.count(propagation_check) != 1:
        raise ValueError()
    rules = rules.replace(propagation_check, '    saw_storage_lab_propagation(i_oci)')
    rules += '\n\nsaw_storage_lab_propagation(oci) if {\n    oci.Annotations["io.kubernetes.cri.container-type"] == "sandbox"\n    count(oci.Linux.RootfsPropagation) == 0\n}\n\nsaw_storage_lab_propagation(oci) if {\n    oci.Annotations["io.kubernetes.cri.container-type"] == "container"\n    name := oci.Annotations["io.kubernetes.cri.container-name"]\n    oci.Linux.RootfsPropagation == policy_data.saw_storage_lab.roles[name].rootfsPropagation\n}\n'
    label_check = '    count(i_linux.MountLabel) == 0'
    if rules.count(label_check) != 1:
        raise ValueError()
    rules = rules.replace(label_check, '    saw_storage_lab_mount_label(i_oci)')
    rules += '\n\nsaw_storage_lab_mount_label(oci) if {\n    oci.Linux.MountLabel == ""\n}\n\nsaw_storage_lab_mount_label(oci) if {\n    oci.Annotations["io.kubernetes.cri.container-type"] == "container"\n    oci.Annotations["io.kubernetes.cri.container-name"] == "azure-disk-helper"\n    label := oci.Linux.MountLabel\n    regex.match("^system_u:object_r:container_file_t:s0:c[0-9]{1,4},c[0-9]{1,4}$", label)\n    categories := split(trim_prefix(label, "system_u:object_r:container_file_t:s0:c"), ",c")\n    low := to_number(categories[0])\n    high := to_number(categories[1])\n    low < high\n    high <= 1023\n}\n'
    rules += '\n\nsaw_storage_lab_mounts if {\n    input.OCI.Annotations["io.kubernetes.cri-o.ContainerType"] == "sandbox"\n}\n\nsaw_storage_lab_mounts if {\n    input.OCI.Annotations["io.kubernetes.cri-o.ContainerType"] == "container"\n    name := input.OCI.Annotations["io.kubernetes.container.name"]\n    every expected in object.get(policy_data.saw_storage_lab.directMounts, name, []) {\n        actual := [m | m := input.OCI.Mounts[_]; m.destination == expected.destination]\n        count(actual) == 1\n        actual[0] == expected\n    }\n}\n'
    return rules.replace('saw_storage_lab', table)
