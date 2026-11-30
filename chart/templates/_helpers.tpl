{{- define "freeipa.name" -}}
{{- .Release.Name | trunc 50 | trimSuffix "-" -}}
{{- end -}}
{{- define "freeipa.selector" -}}
app.kubernetes.io/name: freeipa-account-exporter
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}
