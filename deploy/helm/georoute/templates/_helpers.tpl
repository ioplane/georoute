{{- define "georoute.name" -}}
{{- if eq .Release.Name "georoute" -}}
georoute
{{- else if gt (len .Release.Name) 43 -}}
georoute-{{ .Release.Name | trunc 34 }}-{{ .Release.Name | sha256sum | trunc 8 }}
{{- else -}}
georoute-{{ .Release.Name }}
{{- end -}}
{{- end -}}

{{- define "georoute.selector" -}}
app.kubernetes.io/name: georoute
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}

{{- define "georoute.metadata" -}}
name: {{ include "georoute.name" . }}
labels:
  {{- include "georoute.selector" . | nindent 2 }}
  app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
  helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | quote }}
{{- end -}}

{{- define "georoute.pod" -}}
metadata:
  labels:
    {{- include "georoute.selector" . | nindent 4 }}
  annotations:
    checksum/config: {{ include (print .Template.BasePath "/configmap.yaml") . | sha256sum | quote }}
spec:
  serviceAccountName: {{ include "georoute.name" . }}
  automountServiceAccountToken: false
  terminationGracePeriodSeconds: 600
  {{- if eq .Values.mode "cronjob" }}
  restartPolicy: Never
  {{- end }}
  securityContext:
    {{- toYaml .Values.securityContext | nindent 4 }}
  containers:
    - name: georoute
      image: {{ printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) | quote }}
      imagePullPolicy: {{ .Values.image.pullPolicy }}
      securityContext:
        readOnlyRootFilesystem: true
        allowPrivilegeEscalation: false
        capabilities:
          drop: ["ALL"]
      resources:
        {{- toYaml .Values.resources | nindent 8 }}
      envFrom:
        - configMapRef:
            name: {{ include "georoute.name" . }}
      {{- with .Values.georoute.manifestSecret }}
      env:
        - name: GEOROUTE_MANIFEST_KEY_HEX
          valueFrom:
            secretKeyRef:
              name: {{ . | quote }}
              key: GEOROUTE_MANIFEST_KEY_HEX
      {{- end }}
      {{- if eq .Values.mode "deployment" }}
      ports:
        - name: http
          containerPort: {{ .Values.service.port }}
      livenessProbe:
        httpGet:
          path: /live
          port: http
      readinessProbe:
        httpGet:
          path: /ready
          port: http
      {{- end }}
      volumeMounts:
        - name: state
          mountPath: /var/lib/georoute
        - name: tmp
          mountPath: /tmp
  volumes:
    - name: state
      {{- with .Values.existingClaim }}
      persistentVolumeClaim:
        claimName: {{ . | quote }}
      {{- else }}
      emptyDir: {}
      {{- end }}
    - name: tmp
      emptyDir: {}
{{- end -}}
