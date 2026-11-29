# Build from the repository root. The guest launch policy pins the final digest.
FROM registry.access.redhat.com/ubi9/python-311@sha256:a0bdb55576fc5b8d6704279307817828ef027e1065533ceba133fe9516003a6c
USER 0
RUN pip install --no-cache-dir PyYAML==6.0.3
WORKDIR /opt/saw
COPY charts/openshell-saw/files/installer/saw_core.py charts/openshell-saw/files/installer/saw_admin.py charts/openshell-saw/files/installer/
COPY charts/openshell-saw/files/installer/tool-actions.yaml charts/openshell-saw/files/installer/tool-gate.mjs charts/openshell-saw/files/installer/tool-gate-plugin.mjs charts/openshell-saw/files/installer/
COPY kubernetes-runtime/saw_kubernetes kubernetes-runtime/saw_kubernetes
ENV PYTHONPATH=/opt/saw/kubernetes-runtime PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN chmod -R a+rX,go-w /opt/saw
USER 65534:65534
RUN python3 -c 'from saw_kubernetes.guest_initialize import configuration; configuration("build-check", "11111111-1111-4111-8111-111111111111", "default", "notebook")'
ENTRYPOINT ["python3", "-m", "saw_kubernetes.guest_initialize"]
