# unifi-policy-operator

![Version](https://img.shields.io/static/v1?label=Version&message=0.4.0&color=informational&style=flat-square) <!-- x-release-please-version -->
![Type: application](https://img.shields.io/badge/Type-application-informational?style=flat-square)
![AppVersion](https://img.shields.io/static/v1?label=AppVersion&message=0.4.0&color=informational&style=flat-square) <!-- x-release-please-version -->

Manage UniFi port forwards and firewall policies from Kubernetes

**Homepage:** <https://github.com/kashalls/unifi-policy-operator>

## Usage

The chart includes the CRDs:

```sh
helm install unifi-policy-operator oci://ghcr.io/kashalls/charts/unifi-policy-operator \
  --namespace unifi-policy-operator --create-namespace
```

Then create a `Console`. Its credentials Secret must be in the release namespace. If that
namespace holds other Secrets, list the credentials Secret in `rbac.secretNames`.

## Maintainers

| Name | Email | URL |
| ---- | ------ | --- |
| kashalls |  |  |

## Source Code

* <https://github.com/kashalls/unifi-policy-operator>

## Requirements

Kubernetes: `>=1.25.0-0`

## Values

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| affinity | object | `{}` | Affinity rules for pod scheduling. |
| controller.leaderElection.enabled | bool | `true` | Enable leader election (recommended; only one controller is active at a time). |
| controller.logFormat | string | `"logfmt"` | Controller log output format. |
| controller.logLevel | string | `"info"` | Controller log level. |
| controller.metrics.annotations | object | `{}` | Annotations for the metrics Service. |
| controller.metrics.port | int | `8081` | Operational port: /metrics plus the /healthz and /readyz probes (plain HTTP; always on — restrict with a NetworkPolicy rather than disabling). |
| deploymentAnnotations | object | `{}` | Annotations added to the Deployment (e.g. for reloader). |
| env | list | `[]` | Extra environment variables passed to the container. |
| fullnameOverride | string | `""` | Override the full release name. |
| image.digest | string | `""` | Pin the image by digest (sha256:…); when set, overrides the tag. |
| image.pullPolicy | string | `"IfNotPresent"` | Image pull policy. |
| image.repository | string | `"ghcr.io/kashalls/unifi-policy-operator"` | Image repository. |
| image.tag | string | `""` | Overrides the image tag; defaults to the chart appVersion. |
| imagePullSecrets | list | `[]` | Image pull secrets for private registries. |
| livenessProbe | object | `{"httpGet":{"path":"/healthz","port":"metrics"},"initialDelaySeconds":15,"periodSeconds":20}` | Liveness probe. |
| monitoring.serviceMonitor.annotations | object | `{}` | ServiceMonitor annotations. |
| monitoring.serviceMonitor.enabled | bool | `false` | Create a Prometheus Operator ServiceMonitor (requires its CRDs). |
| monitoring.serviceMonitor.interval | string | `"30s"` | Scrape interval. |
| monitoring.serviceMonitor.labels | object | `{}` | ServiceMonitor labels. |
| monitoring.serviceMonitor.metricRelabelings | list | `[]` | Prometheus metric relabelings. |
| monitoring.serviceMonitor.path | string | `"/metrics"` | Metrics path. |
| monitoring.serviceMonitor.podTargetLabels | list | `[]` | Pod target labels to copy from pods. |
| monitoring.serviceMonitor.relabelings | list | `[]` | Prometheus relabelings (applied before scraping). |
| monitoring.serviceMonitor.scrapeTimeout | string | `"10s"` | Scrape timeout. |
| monitoring.serviceMonitor.targetLabels | list | `[]` | Target labels to copy from the Service. |
| nameOverride | string | `""` | Override the chart name used in resource names. |
| nodeSelector | object | `{}` | Node selector for pod scheduling. |
| podAnnotations | object | `{}` | Annotations added to the pod. |
| podLabels | object | `{}` | Labels added to the pod. |
| podSecurityContext | object | `{"fsGroup":65532,"runAsGroup":65532,"runAsNonRoot":true,"runAsUser":65532,"seccompProfile":{"type":"RuntimeDefault"}}` | Pod-level securityContext (runs as non-root uid/gid 65532). |
| priorityClassName | string | `""` | Priority class name for pod scheduling. |
| rbac.annotations | object | `{}` | Annotations for the RBAC resources. |
| rbac.create | bool | `true` | Create the RBAC resources that the controller needs. |
| rbac.secretNames | list | `[]` | Names of the credentials Secrets that Consoles refer to. The controller only gets the Secret that a Console names; listing them here makes Kubernetes refuse any other. Empty allows any name in the release namespace. |
| readinessProbe | object | `{"httpGet":{"path":"/readyz","port":"metrics"},"initialDelaySeconds":5,"periodSeconds":10}` | Readiness probe. |
| replicaCount | int | `1` | Number of controller replicas (only one is active at a time via leader election). |
| resources | object | `{}` | Pod resource requests/limits. |
| revisionHistoryLimit | int | `10` | Number of old ReplicaSets to retain for rollback. |
| securityContext | object | `{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"readOnlyRootFilesystem":true,"runAsNonRoot":true,"runAsUser":65532}` | Container securityContext (no privilege escalation, read-only root filesystem, drops ALL capabilities). |
| serviceAccount.annotations | object | `{}` | Annotations for the ServiceAccount (e.g. workload-identity bindings). |
| serviceAccount.automount | bool | `true` | Automount the API token (on by default: the controller talks to the cluster API). |
| serviceAccount.create | bool | `true` | Create a ServiceAccount. |
| serviceAccount.name | string | `""` | ServiceAccount name; generated from the release name if empty. |
| tolerations | list | `[]` | Tolerations for pod scheduling. |
| volumeMounts | list | `[]` | Additional volume mounts on the container. |
| volumes | list | `[]` | Additional volumes on the Deployment. |

---

_This README is generated by [helm-docs](https://github.com/norwoodj/helm-docs) from `Chart.yaml` and `values.yaml`. Edit those (or `README.md.gotmpl`) and run `mise run helm-docs`._
