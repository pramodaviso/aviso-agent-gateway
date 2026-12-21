{{- define "agw.name" -}}agent-gateway{{- end -}}

{{- define "agw.labels" -}}
app.kubernetes.io/part-of: aviso-agent-gateway
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end -}}

{{- define "agw.authzHost" -}}
gateway-authz.{{ .Release.Namespace }}.svc.cluster.local
{{- end -}}
