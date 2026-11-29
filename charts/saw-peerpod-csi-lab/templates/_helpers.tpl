{{- define "saw-peerpod-csi-lab.validate" -}}
{{- if not (regexMatch "^[a-f0-9]{16}$" .Values.registration) }}{{ fail "LabRegistrationRejected" }}{{ end -}}
{{- if ne .Release.Namespace (printf "saw-ppvc-%s" .Values.registration) }}{{ fail "LabNamespaceRejected" }}{{ end -}}
{{- if ne .Release.Name .Release.Namespace }}{{ fail "LabReleaseNameRejected" }}{{ end -}}
{{- if not (regexMatch "^[a-z0-9][a-z0-9.-]{0,251}[a-z0-9]$" .Values.nodeName) }}{{ fail "LabNodeRejected" }}{{ end -}}
{{- if not (regexMatch "^[a-z0-9]+$" .Values.region) }}{{ fail "LabRegionRejected" }}{{ end -}}
{{- if not (regexMatch "^[a-zA-Z0-9._()-]{1,90}$" .Values.resourceGroup) }}{{ fail "LabResourceGroupRejected" }}{{ end -}}
{{- if not (regexMatch "^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$" .Values.cloudConfigSecret) }}{{ fail "LabCloudConfigReferenceRejected" }}{{ end -}}
{{- range $image := .Values.images }}{{ if not (regexMatch "^[a-z0-9][^ @]*@sha256:[a-f0-9]{64}$" $image) }}{{ fail "LabImagePinRequired" }}{{ end }}{{ end -}}
{{- if ne .Values.wrapperPatchSHA256 "e9640e5c8bf1b4a356b84e98f1f96f98497c946ae647b0512fdfbd94cd8e2b72" }}{{ fail "LabWrapperPatchRejected" }}{{ end -}}
{{- if not .Values.apiServerCIDRs }}{{ fail "LabApiTargetsRequired" }}{{ end -}}
{{- range $cidr := .Values.apiServerCIDRs }}{{ if not (regexMatch "^[0-9a-fA-F:.]+/[0-9]+$" $cidr) }}{{ fail "LabApiTargetsRejected" }}{{ end }}{{ end -}}
{{- if and .Values.wrapperBuildNamespace (not (regexMatch "^saw-[a-z0-9-]+$" .Values.wrapperBuildNamespace)) }}{{ fail "LabBuildNamespaceRejected" }}{{ end -}}
{{- if and .Values.activate (not .Values.acknowledgeGuestKubeletMarker) }}{{ fail "LabHelperMarkerReviewRequired" }}{{ end -}}
{{- if and .Values.activate (not .Values.enforceGuards) }}{{ fail "LabAdmissionGuardsRequired" }}{{ end -}}
{{- if and .Values.activate (not .Values.acknowledgePrivilegedNodeAccess) }}{{ fail "LabHostAccessReviewRequired" }}{{ end -}}
{{- with .Values.workspaceBinding }}
{{- if or (ne .transportNamespace $.Release.Namespace) (eq .namespace $.Release.Namespace) (hasPrefix "saw-ppvc-probe-" .namespace) }}{{ fail "WorkspaceTransportBindingRejected" }}{{ end -}}
{{- range $name := list .namespace .serviceAccount }}{{ if not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" $name) }}{{ fail "WorkspaceTransportBindingRejected" }}{{ end }}{{ end -}}
{{- range $uid := list .namespaceUID .transportNamespaceUID .serviceAccountUID }}{{ if not (regexMatch "^[a-f0-9]{8}-[a-f0-9]{4}-[1-5][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$" $uid) }}{{ fail "WorkspaceTransportBindingRejected" }}{{ end }}{{ end -}}
{{- if or (eq .namespaceUID .transportNamespaceUID) (eq .namespaceUID .serviceAccountUID) (eq .transportNamespaceUID .serviceAccountUID) (not (regexMatch "^[a-f0-9]{16}$" .registration)) (not (regexMatch "^[a-f0-9]{64}$" .apiCASHA256)) (not (regexMatch "^https://[a-z0-9.-]+(:[0-9]+)?$" .apiServer)) }}{{ fail "WorkspaceTransportBindingRejected" }}{{ end -}}
{{- range $claim := .claims }}{{ if not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" $claim) }}{{ fail "WorkspaceTransportBindingRejected" }}{{ end }}{{ end -}}
{{- end -}}
{{- end -}}
{{- define "saw-peerpod-csi-lab.driver" -}}{{ .Release.Namespace }}.disk.csi.saw.redhat.com{{- end -}}
{{- define "saw-peerpod-csi-lab.guestNamespace" -}}saw-ppvc-probe-{{ .Values.registration }}{{- end -}}
