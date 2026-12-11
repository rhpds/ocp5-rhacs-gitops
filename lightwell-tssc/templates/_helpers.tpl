{{/*
Common labels for ArgoCD Applications managed by this App-of-Apps chart.
*/}}
{{- define "root-app.labels" -}}
demo.redhat.com/application: "lightwell-tssc-workshop"
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: lightwell-tssc-workshop
{{- end -}}

{{/*
OpenShift, Pipelines, and a second Helm release rewrite these namespace
fields after sync. Ignore them so shared namespaces stay Synced.
*/}}
{{- define "root-app.openshiftNamespaceIgnore" -}}
- kind: Namespace
  jqPathExpressions:
    - .metadata.labels["kubernetes.io/metadata.name"]
    - .metadata.labels["pod-security.kubernetes.io/enforce"]
    - .metadata.labels["pod-security.kubernetes.io/enforce-version"]
    - .metadata.labels["pod-security.kubernetes.io/audit"]
    - .metadata.labels["pod-security.kubernetes.io/audit-version"]
    - .metadata.labels["pod-security.kubernetes.io/warn"]
    - .metadata.labels["pod-security.kubernetes.io/warn-version"]
    - .metadata.labels["security.openshift.io/scc.podSecurityLabelSync"]
    - .metadata.labels["openshift-pipelines.tekton.dev/namespace-reconcile-version"]
    - .metadata.labels["openshift-pipelines.tekton.dev/namespace-trusted-configmaps-version"]
    - .metadata.labels["app.kubernetes.io/name"]
    - .metadata.labels["app.kubernetes.io/instance"]
    - .metadata.labels["app.kubernetes.io/managed-by"]
    - .metadata.labels["app.kubernetes.io/part-of"]
    - .metadata.labels["app.kubernetes.io/component"]
    - .metadata.labels["demo.redhat.com/application"]
    - .metadata.labels["lightwell.workshop/role"]
    - .metadata.annotations["openshift.io/sa.scc.mcs"]
    - .metadata.annotations["openshift.io/sa.scc.supplemental-groups"]
    - .metadata.annotations["openshift.io/sa.scc.uid-range"]
    - .metadata.annotations["security.openshift.io/MinimallySufficientPodSecurityStandard"]
    - .metadata.annotations["argocd.argoproj.io/tracking-id"]
    - .metadata.annotations["argocd.argoproj.io/sync-wave"]
    - .metadata.annotations["kubectl.kubernetes.io/last-applied-configuration"]
{{- end -}}
