{{- define "saw-trustee.bridgeResources" -}}
{{- $b := .Values.trustee.credentialBridge -}}
{{- $resources := list -}}
{{- range $registration, $record := $b.registrations -}}
{{- range $purpose, $resource := $record.resources -}}
{{- $identity := list $b.installationID $record.owner.issuer $record.owner.subject $registration $resource.guestRole $purpose -}}
{{- $name := printf "saw-cc-%s" ($identity | toJson | sha256sum | trunc 56) -}}
{{- $path := printf "%s/%s/%s/%s/%s/%s" $b.vault.prefix $b.installationID $registration $resource.guestRole $purpose $name -}}
{{- $sourceDigest := list $b.vault.server $b.vault.mount $path $resource.property | toJson | sha256sum -}}
{{- $resources = append $resources (dict "name" $name "registrationID" $registration "owner" $record.owner "guestRole" $resource.guestRole "purpose" $purpose "vaultPath" $path "vaultProperty" $resource.property "sourceDigest" $sourceDigest "kbsResource" (printf "default/%s/value" $name)) -}}
{{- end -}}
{{- end -}}
{{- $resources | toJson -}}
{{- end -}}

{{- define "saw-trustee.credentialBridgeCronJob" -}}
{{- $root := .root -}}
{{- $b := .bridge -}}
{{- $config := .config -}}
{{- $t := .trustee -}}
apiVersion: batch/v1
kind: CronJob
metadata: {name: {{ .name }}, namespace: {{ $root.Release.Namespace }}}
spec:
  suspend: {{ not .enabled }}
  schedule: {{ $b.schedule | quote }}
  concurrencyPolicy: Forbid
  startingDeadlineSeconds: 120
  successfulJobsHistoryLimit: 1
  failedJobsHistoryLimit: 2
  jobTemplate:
    spec:
      backoffLimit: 1
      activeDeadlineSeconds: 90
      template:
        metadata:
          labels: {saw.redhat.com/trustee-bridge: {{ $t.name }}}
          annotations:
            checksum/config: {{ $config | toJson | sha256sum }}
            checksum/source: {{ $root.Files.Get "files/bridge.py" | sha256sum }}
        spec:
          serviceAccountName: {{ .name }}
          automountServiceAccountToken: false
          restartPolicy: Never
          securityContext: {runAsNonRoot: true, seccompProfile: {type: RuntimeDefault}}
          containers:
            - name: bridge
              image: {{ $b.image | quote }}
              command: [python3, /config/bridge.py, reconcile, --config, /config/config.json]
              env: [{name: PYTHONDONTWRITEBYTECODE, value: '1'}]
              securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
              resources: {requests: {cpu: 10m, memory: 48Mi}, limits: {memory: 128Mi}}
              volumeMounts:
                - {name: config, mountPath: /config, readOnly: true}
                - {name: api, mountPath: /var/run/secrets/kubernetes.io/serviceaccount, readOnly: true}
          volumes:
            - {name: config, configMap: {name: {{ .name }}}}
            - name: api
              projected:
                defaultMode: 0440
                sources:
                  - serviceAccountToken: {path: token, expirationSeconds: 600}
                  - configMap: {name: kube-root-ca.crt, items: [{key: ca.crt, path: ca.crt}]}
{{- end -}}
