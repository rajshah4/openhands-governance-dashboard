{{- define "openhands-dashboard-pack.name" -}}
openhands-dashboard-pack
{{- end }}

{{- define "openhands-dashboard-pack.fullname" -}}
{{ .Release.Name | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "openhands-dashboard-pack.labels" -}}
app.kubernetes.io/name: {{ include "openhands-dashboard-pack.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}
