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

{{- /* agentgateway's config: the pool's file, plus OTLP access-log export to the local
fluent-bit sidecar when logs are shipped. One definition for the ConfigMap and its checksum. */ -}}
{{- define "agw.poolConfig" -}}
{{- $root := index . 0 -}}
{{- $pool := index . 1 -}}
{{- if $pool.templated -}}
{{ tpl ($root.Files.Get $pool.configFile) $root }}
{{- else -}}
{{ $root.Files.Get $pool.configFile }}
{{- end }}
{{- if $root.Values.logShipping.enabled }}
# Request logs also go to the pod's fluent-bit sidecar, which sends them to Splunk.
frontendPolicies:
  accessLog:
    otlp:
      host: 127.0.0.1:4318
      protocol: http
      path: /v1/logs
{{- end }}
{{- end -}}

{{- /* The fluent-bit sidecar. Arguments: root context, config key, and whether it tails
gateway-authz's log volume. */ -}}
{{- define "agw.fluentbitContainer" -}}
{{- $root := index . 0 -}}
{{- $config := index . 1 -}}
{{- $tail := index . 2 -}}
{{- $ship := $root.Values.logShipping -}}
- name: fluent-bit
  image: {{ $ship.fluentbit.image | quote }}
  imagePullPolicy: IfNotPresent
  args: ["-c", "/fluent-bit/etc/{{ $config }}"]
  env:
  - name: SPLUNK_HEC_TOKEN
    valueFrom:
      secretKeyRef:
        name: {{ $ship.splunk.tokenSecret.name }}
        key: {{ $ship.splunk.tokenSecret.key }}
  - name: POD_NAME
    valueFrom: {fieldRef: {fieldPath: metadata.name}}
  resources:
    {{- toYaml $ship.fluentbit.resources | nindent 4 }}
  securityContext:
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
    capabilities: {drop: ["ALL"]}
  volumeMounts:
  - {name: fluent-bit-config, mountPath: /fluent-bit/etc, readOnly: true}
  - {name: fluent-bit-buffer, mountPath: /fluent-bit/buffer}
  {{- if $tail }}
  - {name: app-logs, mountPath: /var/log/app, readOnly: true}
  {{- end }}
{{- end -}}

{{- define "agw.fluentbitVolumes" -}}
- name: fluent-bit-config
  configMap: {name: agent-gateway-fluent-bit}
- name: fluent-bit-buffer
  emptyDir: {sizeLimit: 512Mi}
{{- end -}}

{{- /* fluent-bit config pieces shared by both pipelines (templates/fluent-bit.yaml). */ -}}
{{- define "agw.fluentbitService" -}}
service:
  flush: 1
  # Time to flush what is buffered when the pod stops.
  grace: 20
  log_level: {{ .Values.logShipping.fluentbit.logLevel }}
  storage.path: /fluent-bit/buffer
  storage.sync: normal
  storage.backlog.mem_limit: 8M
{{- end }}
{{- define "agw.fluentbitOutput" -}}
{{- $splunk := .Values.logShipping.splunk }}
  outputs:
  - name: splunk
    match: "*"
    host: {{ required "logShipping.splunk.host" $splunk.host }}
    port: {{ $splunk.port }}
    splunk_token: ${SPLUNK_HEC_TOKEN}
    tls: "on"
    tls.verify: {{ ternary "on" "off" $splunk.tlsVerify | quote }}
    event_index: {{ required "logShipping.splunk.index" $splunk.index }}
    event_sourcetype: {{ $splunk.sourcetype }}
    event_source: ${LOG_SOURCE}
    event_host: ${POD_NAME}
    retry_limit: 10
    # While Splunk is unreachable lines wait on disk (the buffer volume), up to this much.
    storage.total_limit_size: 384M
{{- end }}

{{- /* NetworkPolicy egress rule for the fluent-bit sidecar: Splunk HEC on 443. */ -}}
{{- define "agw.splunkEgress" -}}
{{- if .Values.logShipping.enabled }}
# The fluent-bit sidecar sends logs to Splunk HEC.
- to:
  {{- with .Values.logShipping.splunk.egressCidrs }}
  {{- range . }}
  - ipBlock: {cidr: {{ . }}}
  {{- end }}
  {{- else }}
  - ipBlock:
      cidr: 0.0.0.0/0
      except: [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16, 127.0.0.0/8]
  {{- end }}
  ports:
  - {port: {{ .Values.logShipping.splunk.port }}, protocol: TCP}
{{- end }}
{{- end -}}
