{{/*
Expand the name of the chart.
*/}}
{{- define "dwg-dnssec-signer-inline.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "dwg-dnssec-signer-inline.fullname" -}}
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
{{- define "dwg-dnssec-signer-inline.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "dwg-dnssec-signer-inline.labels" -}}
helm.sh/chart: {{ include "dwg-dnssec-signer-inline.chart" . }}
{{ include "dwg-dnssec-signer-inline.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels
*/}}
{{- define "dwg-dnssec-signer-inline.selectorLabels" -}}
app.kubernetes.io/name: {{ include "dwg-dnssec-signer-inline.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Service account name
*/}}
{{- define "dwg-dnssec-signer-inline.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "dwg-dnssec-signer-inline.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Image reference
*/}}
{{- define "dwg-dnssec-signer-inline.image" -}}
{{- $tag := .Values.image.tag | default .Chart.AppVersion }}
{{- printf "%s:%s" .Values.image.repository $tag }}
{{- end }}

{{/*
Fail install unless a ConfigMap name is provided for inline.toml.
*/}}
{{- define "dwg-dnssec-signer-inline.requireConfigMap" -}}
{{- if not .Values.config.existingConfigMap }}
{{- fail "config.existingConfigMap is required. Create a ConfigMap with key inline.toml (see chart README) and set config.existingConfigMap to its name. Helm values do not generate DNSSEC policy." }}
{{- end }}
{{- if gt (int .Values.replicaCount) 1 }}
{{- fail "replicaCount must be 1: the inline signer uses local redb under paths.data_root and is not HA." }}
{{- end }}
{{- end }}
