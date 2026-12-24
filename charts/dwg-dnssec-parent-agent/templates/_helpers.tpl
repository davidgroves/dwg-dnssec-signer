{{/*
Expand the name of the chart.
*/}}
{{- define "dwg-dnssec-parent-agent.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "dwg-dnssec-parent-agent.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "dwg-dnssec-parent-agent.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "dwg-dnssec-parent-agent.labels" -}}
helm.sh/chart: {{ include "dwg-dnssec-parent-agent.chart" . }}
{{ include "dwg-dnssec-parent-agent.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels
*/}}
{{- define "dwg-dnssec-parent-agent.selectorLabels" -}}
app.kubernetes.io/name: {{ include "dwg-dnssec-parent-agent.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Service account name
*/}}
{{- define "dwg-dnssec-parent-agent.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "dwg-dnssec-parent-agent.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Image reference
*/}}
{{- define "dwg-dnssec-parent-agent.image" -}}
{{- $tag := .Values.image.tag | default .Chart.AppVersion }}
{{- printf "%s:%s" .Values.image.repository $tag }}
{{- end }}

{{/*
HTTP listen inside the pod (nonroot, high port).
*/}}
{{- define "dwg-dnssec-parent-agent.listen" -}}
{{- printf "0.0.0.0:%v" .Values.service.http.targetPort }}
{{- end }}

{{/*
DSYNC listen inside the pod.
*/}}
{{- define "dwg-dnssec-parent-agent.dsyncListen" -}}
{{- printf "0.0.0.0:%v" .Values.dsync.targetPort }}
{{- end }}

{{/*
Fail install on missing required agent flags.
*/}}
{{- define "dwg-dnssec-parent-agent.validate" -}}
{{- if gt (int .Values.replicaCount) 1 }}
{{- fail "replicaCount must be 1: run one parent-agent process per release." }}
{{- end }}
{{- if not .Values.agent.parent }}
{{- fail "agent.parent is required (HOST:PORT of the parent authoritative)." }}
{{- end }}
{{- if not .Values.agent.parentZone }}
{{- fail "agent.parentZone is required (parent apex, e.g. example.)." }}
{{- end }}
{{- $mode := .Values.agent.mode | default "pusher" }}
{{- if and (ne $mode "pusher") (ne $mode "parental") }}
{{- fail "agent.mode must be pusher or parental." }}
{{- end }}
{{- if eq $mode "pusher" }}
{{- if not .Values.agent.signerUrl }}
{{- fail "pusher mode requires agent.signerUrl." }}
{{- end }}
{{- if not .Values.secrets.existingSecret }}
{{- fail "pusher mode requires secrets.existingSecret with signer token and hook secret." }}
{{- end }}
{{- if gt (len .Values.agent.children) 1 }}
{{- fail "pusher mode manages at most one child." }}
{{- end }}
{{- if .Values.dsync.enabled }}
{{- fail "dsync.enabled requires agent.mode=parental (pusher does not accept --dsync-listen)." }}
{{- end }}
{{- if or .Values.agent.cdsPoll .Values.agent.csyncPoll }}
{{- fail "agent.cdsPoll / csyncPoll require agent.mode=parental." }}
{{- end }}
{{- end }}
{{- if eq $mode "parental" }}
{{- if and (eq (len .Values.agent.children) 0) (not .Values.childrenConfigMap) }}
{{- fail "parental mode needs agent.children or childrenConfigMap." }}
{{- end }}
{{- if and (eq (.Values.agent.childSource | default "dns") "dns") (eq (len .Values.agent.resolvers) 0) }}
{{- fail "parental --child-source dns requires agent.resolvers." }}
{{- end }}
{{- if and (eq .Values.agent.childSource "axfr") (not .Values.agent.childServer) }}
{{- fail "parental --child-source axfr requires agent.childServer." }}
{{- end }}
{{- end }}
{{- if and .Values.secrets.sig0Secret (not .Values.secrets.sig0KeyFile) }}
{{- fail "secrets.sig0Secret requires secrets.sig0KeyFile (filename inside the Secret)." }}
{{- end }}
{{- if and .Values.agent.tsig .Values.secrets.sig0Secret }}
{{- fail "agent.tsig and secrets.sig0Secret are exclusive." }}
{{- end }}
{{- end }}

{{/*
CLI args for dwg-dnssec-parent-agent.
*/}}
{{- define "dwg-dnssec-parent-agent.args" -}}
- --mode
- {{ .Values.agent.mode | default "pusher" | quote }}
- --listen
- {{ include "dwg-dnssec-parent-agent.listen" . | quote }}
- --parent
- {{ .Values.agent.parent | quote }}
- --parent-zone
- {{ .Values.agent.parentZone | quote }}
{{- with .Values.agent.parentPrimary }}
- --parent-primary
- {{ . | quote }}
{{- end }}
{{- range .Values.agent.confirmServers }}
- --confirm-server
- {{ . | quote }}
{{- end }}
{{- range .Values.agent.children }}
- --child
- {{ . | quote }}
{{- end }}
{{- if .Values.childrenConfigMap }}
- --children-file
- /config/children
{{- end }}
{{- if eq (.Values.agent.mode | default "pusher") "pusher" }}
- --signer-url
- {{ .Values.agent.signerUrl | quote }}
- --hook-secret-file
- /secrets/{{ .Values.secrets.hookSecretKey }}
{{- else }}
{{- with .Values.agent.signerUrl }}
- --signer-url
- {{ . | quote }}
{{- end }}
{{- end }}
{{- with .Values.agent.tsig }}
- --tsig
- {{ . | quote }}
{{- end }}
{{- if .Values.secrets.sig0Secret }}
- --sig0-key
- /keys/{{ .Values.secrets.sig0KeyFile }}
{{- end }}
{{- if .Values.secrets.gssSecret }}
- --gss-keytab
- /gss/{{ .Values.secrets.gssKeytabFile }}
{{- with .Values.agent.gssPrincipal }}
- --gss-principal
- {{ . | quote }}
{{- end }}
{{- end }}
{{- if .Values.agent.tsigDsQueries }}
- --tsig-ds-queries
{{- end }}
{{- if eq (.Values.agent.mode | default "pusher") "parental" }}
- --child-source
- {{ .Values.agent.childSource | default "dns" | quote }}
{{- with .Values.agent.childServer }}
- --child-server
- {{ . | quote }}
{{- end }}
{{- range .Values.agent.resolvers }}
- --resolver
- {{ . | quote }}
{{- end }}
{{- if .Values.agent.cdsPoll }}
- --cds-poll
{{- end }}
{{- if .Values.agent.csyncPoll }}
- --csync-poll
{{- end }}
- --poll-interval-secs
- {{ .Values.agent.pollIntervalSecs | quote }}
- --digest-types
- {{ .Values.agent.digestTypes | quote }}
{{- with .Values.agent.algorithms }}
- --algorithms
- {{ . | quote }}
{{- end }}
- --cdnskey-digest
- {{ .Values.agent.cdnskeyDigest | quote }}
- --stable-polls
- {{ .Values.agent.stablePolls | quote }}
{{- if .Values.agent.allowDelete }}
- --allow-delete
{{- end }}
- --delete-hold-down-secs
- {{ .Values.agent.deleteHoldDownSecs | quote }}
{{- range .Values.agent.bootstrapResolvers }}
- --bootstrap-resolver
- {{ . | quote }}
{{- end }}
{{- with .Values.agent.bootstrapAcceptAfterSecs }}
- --bootstrap-accept-after-secs
- {{ . | quote }}
{{- end }}
- --ns-unreachable-secs
- {{ .Values.agent.nsUnreachableSecs | quote }}
{{- with .Values.agent.cdsOwnedTags }}
- --cds-owned-tags
- {{ . | quote }}
{{- end }}
{{- with .Values.agent.csyncTtl }}
- --csync-ttl
- {{ . | quote }}
{{- end }}
{{- if .Values.dsync.enabled }}
- --dsync-listen
- {{ include "dwg-dnssec-parent-agent.dsyncListen" . | quote }}
{{- end }}
{{- end }}
- --confirm-timeout-secs
- {{ .Values.agent.confirmTimeoutSecs | quote }}
- --ds-ttl
- {{ .Values.agent.dsTtl | quote }}
- --hostname-target-dnssec
- {{ .Values.agent.hostnameTargetDnssec | quote }}
{{- with .Values.agent.reportSmtp }}
- --report-smtp
- {{ . | quote }}
{{- end }}
{{- with .Values.agent.reportFrom }}
- --report-from
- {{ . | quote }}
{{- end }}
{{- with .Values.agent.reportWebhook }}
- --report-webhook
- {{ . | quote }}
{{- end }}
{{- range .Values.extraArgs }}
- {{ . | quote }}
{{- end }}
{{- end }}
