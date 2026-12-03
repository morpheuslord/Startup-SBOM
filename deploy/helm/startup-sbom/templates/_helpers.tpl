{{/* Chart name, truncated to the 63-character label limit. */}}
{{- define "startup-sbom.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/* Release-scoped resource name. */}}
{{- define "startup-sbom.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else if contains (include "startup-sbom.name" .) .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name (include "startup-sbom.name" .) | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}

{{- define "startup-sbom.selectorLabels" -}}
app.kubernetes.io/name: {{ include "startup-sbom.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "startup-sbom.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{ include "startup-sbom.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "startup-sbom.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "startup-sbom.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/* Scanner image: the digest wins over the tag. */}}
{{- define "startup-sbom.image" -}}
{{- $img := .Values.image -}}
{{- if $img.digest }}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" $img.digest) }}
{{- fail "image.digest must look like sha256:<64 hex>" }}
{{- end }}
{{- printf "%s@%s" $img.repository $img.digest }}
{{- else }}
{{- printf "%s:%s" $img.repository (default .Chart.AppVersion $img.tag) }}
{{- end }}
{{- end }}

{{- define "startup-sbom.outputClaim" -}}
{{- default (printf "%s-output" (include "startup-sbom.fullname" .)) .Values.output.pvc.existingClaim }}
{{- end }}

{{/* True ("true") when reports leave the pod through an uploader container. */}}
{{- define "startup-sbom.hasUploader" -}}
{{- if or .Values.output.s3.enabled .Values.output.dependencyTrack.enabled }}true{{ end }}
{{- end }}

{{/* Fail early on settings that would render a broken or unsafe workload. */}}
{{- define "startup-sbom.validate" -}}
{{- $o := .Values.output -}}
{{- if and (not $o.pvc.enabled) (not (include "startup-sbom.hasUploader" .)) }}
{{- fail "enable at least one output: output.pvc, output.s3 or output.dependencyTrack" }}
{{- end }}
{{- if and $o.s3.enabled (not $o.s3.bucket) (not $o.s3.command) }}
{{- fail "output.s3.bucket is required (or set output.s3.command)" }}
{{- end }}
{{- if $o.dependencyTrack.enabled }}
{{- if not (regexMatch "^https?://[^\\s]+$" $o.dependencyTrack.url) }}
{{- fail "output.dependencyTrack.url must be an http(s) URL" }}
{{- end }}
{{- if not $o.dependencyTrack.apiKeySecret.name }}
{{- fail "output.dependencyTrack.apiKeySecret.name is required" }}
{{- end }}
{{- if not (has "cyclonedx" .Values.formats) }}
{{- fail "output.dependencyTrack needs \"cyclonedx\" in formats" }}
{{- end }}
{{- end }}
{{- if and .Values.intel.bundle.enabled (not .Values.intel.bundle.claimName) }}
{{- fail "intel.bundle.claimName is required when intel.bundle.enabled" }}
{{- end }}
{{- if and .Values.intel.bundle.enabled .Values.intel.existingClaim }}
{{- fail "use either intel.bundle or intel.existingClaim, not both (the claim is mounted read-only)" }}
{{- end }}
{{- end }}

{{/* Arguments shared by every scan: formats, then extraScanArgs. */}}
{{- define "startup-sbom.scanArgs" -}}
{{- range .Values.formats }}
- "-f"
- {{ . | quote }}
{{- end }}
{{- range .Values.extraScanArgs }}
- {{ . | quote }}
{{- end }}
{{- end }}

{{- define "startup-sbom.podSecurityContext" -}}
runAsNonRoot: true
runAsUser: 65532
runAsGroup: 65532
fsGroup: 65532
fsGroupChangePolicy: OnRootMismatch
seccompProfile:
  type: RuntimeDefault
{{- end }}

{{- define "startup-sbom.containerSecurityContext" -}}
allowPrivilegeEscalation: false
privileged: false
readOnlyRootFilesystem: true
capabilities:
  drop:
    - ALL
seccompProfile:
  type: RuntimeDefault
{{- end }}

{{/* Environment every scanner container gets. */}}
{{- define "startup-sbom.scanEnv" -}}
- name: OUT_DIR
  value: /out
- name: KEEP_RUNS
  value: {{ .Values.keepRuns | quote }}
- name: TMPDIR
  value: /tmp
- name: HOME
  value: /home/nonroot
- name: STARTUP_SBOM_CACHE_DIR
  value: /cache
{{- end }}

{{/* Volumes shared by the CronJob and DaemonSet pods. */}}
{{- define "startup-sbom.volumes" -}}
- name: scripts
  configMap:
    name: {{ include "startup-sbom.fullname" . }}-scripts
    defaultMode: 0555
- name: tmp
  emptyDir:
    sizeLimit: {{ .Values.tmp.sizeLimit }}
- name: home
  emptyDir:
    sizeLimit: 64Mi
- name: out
{{- if .Values.output.pvc.enabled }}
  persistentVolumeClaim:
    claimName: {{ include "startup-sbom.outputClaim" . }}
{{- else }}
  emptyDir:
    sizeLimit: 2Gi
{{- end }}
- name: cache
{{- if .Values.intel.existingClaim }}
  persistentVolumeClaim:
    claimName: {{ .Values.intel.existingClaim }}
    readOnly: true
{{- else }}
  emptyDir:
    sizeLimit: 4Gi
{{- end }}
{{- if .Values.intel.bundle.enabled }}
- name: bundle
  persistentVolumeClaim:
    claimName: {{ .Values.intel.bundle.claimName }}
    readOnly: true
{{- end }}
{{- if .Values.output.dependencyTrack.caConfigMap }}
- name: dtrack-ca
  configMap:
    name: {{ .Values.output.dependencyTrack.caConfigMap }}
{{- end }}
{{- end }}

{{- define "startup-sbom.scanMounts" -}}
- name: scripts
  mountPath: /scripts
  readOnly: true
- name: tmp
  mountPath: /tmp
- name: home
  mountPath: /home/nonroot
- name: out
  mountPath: /out
- name: cache
  mountPath: /cache
  readOnly: {{ ne .Values.intel.existingClaim "" }}
{{- end }}

{{/* Imports the intel bundle into the pod's own cache (needs `db import`). */}}
{{- define "startup-sbom.bundleInit" -}}
{{- if .Values.intel.bundle.enabled }}
- name: import-intel
  image: {{ include "startup-sbom.image" . }}
  imagePullPolicy: {{ .Values.image.pullPolicy }}
  args: ["db", "import", {{ printf "/bundle/%s" .Values.intel.bundle.file | quote }}]
  env:
    {{- include "startup-sbom.scanEnv" . | nindent 4 }}
  securityContext:
    {{- include "startup-sbom.containerSecurityContext" . | nindent 4 }}
  volumeMounts:
    - name: tmp
      mountPath: /tmp
    - name: home
      mountPath: /home/nonroot
    - name: cache
      mountPath: /cache
    - name: bundle
      mountPath: /bundle
      readOnly: true
{{- end }}
{{- end }}

{{/*
Uploader containers. Pass a dict: root (top context), mode ("once" or "loop") and
s3Source (folder under /out that this pod syncs).
*/}}
{{- define "startup-sbom.uploaders" -}}
{{- $ := .root -}}
{{- $o := $.Values.output -}}
{{- if $o.s3.enabled }}
{{- $sync := printf "aws s3 sync %s \"s3://${S3_BUCKET}/${S3_PREFIX}/%s\" --only-show-errors --exclude '*.partial/*' --exclude '*/UPLOADED'" (printf "/out/%s" .s3Source | trimSuffix "/") .s3Source }}
- name: upload-s3
  image: {{ $o.s3.image }}
  imagePullPolicy: IfNotPresent
  command: ["/bin/sh", "-c"]
  args:
    - {{ default (ternary (printf "set -u; while :; do %s; sleep \"$INTERVAL\"; done" $sync) $sync (eq .mode "loop")) $o.s3.command | quote }}
  env:
    - name: S3_BUCKET
      value: {{ $o.s3.bucket | quote }}
    - name: S3_PREFIX
      value: {{ $o.s3.prefix | quote }}
    - name: INTERVAL
      value: {{ $o.s3.interval | quote }}
    - name: HOME
      value: /tmp
    {{- if eq .mode "loop" }}
    - name: NODE_NAME
      valueFrom:
        fieldRef:
          fieldPath: spec.nodeName
    {{- end }}
    {{- with $o.s3.extraEnv }}
    {{- toYaml . | nindent 4 }}
    {{- end }}
  {{- with $o.s3.envFrom }}
  envFrom:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  securityContext:
    {{- include "startup-sbom.containerSecurityContext" $ | nindent 4 }}
  resources:
    requests:
      cpu: 50m
      memory: 128Mi
    limits:
      memory: 512Mi
  volumeMounts:
    - name: out
      mountPath: /out
      readOnly: true
    - name: tmp
      mountPath: /tmp
{{- end }}
{{- if $o.dependencyTrack.enabled }}
- name: upload-dependency-track
  image: {{ $o.dependencyTrack.image }}
  imagePullPolicy: IfNotPresent
  command: ["/bin/sh", "/scripts/upload-dtrack.sh", {{ .mode | quote }}]
  env:
    - name: OUT_DIR
      value: /out
    - name: DT_URL
      value: {{ $o.dependencyTrack.url | quote }}
    - name: INTERVAL
      value: {{ $o.dependencyTrack.interval | quote }}
    - name: DT_API_KEY
      valueFrom:
        secretKeyRef:
          name: {{ $o.dependencyTrack.apiKeySecret.name }}
          key: {{ $o.dependencyTrack.apiKeySecret.key }}
    {{- if $o.dependencyTrack.caConfigMap }}
    - name: DT_CA
      value: /etc/dtrack-ca/ca.crt
    {{- end }}
  securityContext:
    {{- include "startup-sbom.containerSecurityContext" $ | nindent 4 }}
  resources:
    requests:
      cpu: 20m
      memory: 32Mi
    limits:
      memory: 128Mi
  volumeMounts:
    - name: scripts
      mountPath: /scripts
      readOnly: true
    - name: out
      mountPath: /out
    {{- if $o.dependencyTrack.caConfigMap }}
    - name: dtrack-ca
      mountPath: /etc/dtrack-ca
      readOnly: true
    {{- end }}
{{- end }}
{{- end }}
