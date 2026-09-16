{{- define "omnivigil.name" -}}
omnivigil
{{- end -}}

{{- define "omnivigil.labels" -}}
app.kubernetes.io/name: {{ include "omnivigil.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}
