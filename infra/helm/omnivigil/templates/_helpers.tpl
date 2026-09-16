{{- define "omnivigil.name" -}}
omnivigil
{{- end -}}

{{- define "omnivigil.labels" -}}
app.kubernetes.io/name: {{ include "omnivigil.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "omnivigil.selector.api" -}}
app.kubernetes.io/name: omnivigil-api
app.kubernetes.io/component: api
{{- end -}}

{{- define "omnivigil.selector.web" -}}
app.kubernetes.io/name: omnivigil-web
app.kubernetes.io/component: web
{{- end -}}

{{- define "omnivigil.selector.worker" -}}
app.kubernetes.io/name: omnivigil-worker
app.kubernetes.io/component: worker
{{- end -}}

{{- define "omnivigil.tmpVolume" -}}
- name: tmp
  emptyDir:
    medium: Memory
    sizeLimit: {{ .Values.tmpfs.sizeLimit | default "256Mi" }}
{{- end -}}
