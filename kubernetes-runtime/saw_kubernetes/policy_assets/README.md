# Pinned vendor policy assets

Source: `openshift/kata-containers`, revision
`b17f640901e87e620ab74db428e8e0883cb91b81`, under
`src/tools/genpolicy` (`rules.rego` and `genpolicy-settings.json`).
The vendor source uses Apache-2.0. `storage_policy.py` verifies both exact
file digests. It changes only `CloseStdinRequest` in a temporary settings
copy, as used by the reviewed lab policy. The test rules fixture is a
symbolic link to this runtime asset. Keep one copy of the rules.

These files are public inputs. They grant no platform qualification.
