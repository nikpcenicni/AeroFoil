{{/*
Resource names default to the release name. Earlier chart versions used the
release name directly, so keeping it avoids renaming (and orphaning) existing
Deployments, Services and PersistentVolumeClaims on upgrade.
*/}}
{{- define "aerofoil.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "aerofoil.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Selector labels. These must not change between chart versions: Deployment
selectors are immutable, and earlier versions used exactly these three labels.
*/}}
{{- define "aerofoil.selectorLabels" -}}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/name: {{ .Release.Name }}
{{- end -}}

{{- define "aerofoil.labels" -}}
{{ include "aerofoil.selectorLabels" . }}
helm.sh/chart: {{ include "aerofoil.chart" . }}
app.kubernetes.io/version: {{ include "aerofoil.imageTag" . | quote }}
app.kubernetes.io/part-of: aerofoil
{{- end -}}

{{- define "aerofoil.imageTag" -}}
{{- .Values.image.tag | default .Chart.AppVersion -}}
{{- end -}}

{{- define "aerofoil.secretName" -}}
{{- .Values.secretKey.existingSecret | default (printf "%s-secret-key" (include "aerofoil.fullname" .)) -}}
{{- end -}}

{{/*
Claim name for a persistence entry. The games library keeps the "-data" suffix
used by earlier chart versions so upgrades reuse the existing volume.
*/}}
{{- define "aerofoil.claimName" -}}
{{- $root := index . 0 -}}
{{- $key := index . 1 -}}
{{- $vol := index . 2 -}}
{{- if $vol.existingClaim -}}
{{- $vol.existingClaim -}}
{{- else -}}
{{- $suffix := dict "games" "data" "config" "config" "data" "appdata" "conversionTmp" "conversion-tmp" -}}
{{- printf "%s-%s" (include "aerofoil.fullname" $root) (get $suffix $key | default $key) -}}
{{- end -}}
{{- end -}}

{{/* Public origin for the same-origin check, derived from the ingress. */}}
{{- define "aerofoil.ingressOrigin" -}}
{{- if and .Values.ingress.enabled .Values.ingress.host -}}
{{- printf "%s://%s" (ternary "https" "http" .Values.ingress.tls.enabled) .Values.ingress.host -}}
{{- end -}}
{{- end -}}
