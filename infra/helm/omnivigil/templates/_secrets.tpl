{{- define "omnivigil.secretsVolume" -}}
{{- if .Values.secretProvider.enabled }}
- name: secrets-store
  csi:
    driver: secrets-store.csi.k8s.io
    readOnly: true
    volumeAttributes:
      secretProviderClass: {{ .Values.secretProvider.className | quote }}
{{- end }}
{{- end -}}

{{- define "omnivigil.secretsVolumeMount" -}}
{{- if .Values.secretProvider.enabled }}
- name: secrets-store
  mountPath: /mnt/secrets-store
  readOnly: true
{{- end }}
{{- end -}}
