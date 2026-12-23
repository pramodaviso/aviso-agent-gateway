{{- define "agw.name" -}}agent-gateway{{- end -}}

{{- define "agw.labels" -}}
app.kubernetes.io/part-of: aviso-agent-gateway
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end -}}

{{- define "agw.authzHost" -}}
gateway-authz.{{ .Release.Namespace }}.svc.cluster.local
{{- end -}}

{{- /* gateway-authz's image: repository@digest, else repository:tag with an immutable tag. */ -}}
{{- define "agw.authzImage" -}}
{{- $image := .Values.gatewayAuthz.image -}}
{{- $repository := required "gatewayAuthz.image.repository is required" $image.repository -}}
{{- if $image.digest -}}
{{ $repository }}@{{ $image.digest }}
{{- else -}}
{{- $tag := required "gatewayAuthz.image.tag is required: the immutable tag the pipeline built (git SHA), or set gatewayAuthz.image.digest" $image.tag -}}
{{- if eq $tag "latest" -}}
{{- fail "gatewayAuthz.image.tag must be immutable (the git SHA), not latest" -}}
{{- end -}}
{{ $repository }}:{{ $tag }}
{{- end -}}
{{- end -}}
