# UniFi Policy Operator

Manage UniFi port forwards and firewall policies from Kubernetes.

> **Status: early development.** The operator only reports what it would change until you set
> `mode: Enforce` on the `Console`. Writing firewall policies has not been tested against a real console
> yet, see [UniFi API support](#unifi-api-support).

The network stays yours, and the cluster gets control of a slice you define.

## Why

A UniFi console often does two jobs: it runs the home internet, and it serves a homelab. The homelab needs a few settings on it, mainly port forwards and firewall policies. It should not control the rest.

Managed by hand, those settings outlive the services they were made for. A forward to a deleted Service stays enabled, and whichever Service gets that IP next is exposed to the internet.

The operator ties each port forward to its Service. When the Service goes away, so does the forward.

## Principles

1. **Only touch what it created.** Everything else on the console is read-only.
2. **Deny by default.** An empty allowlist permits nothing.
3. **Fail closed.** If a target is missing or no longer allowed, access is removed.
4. **Never adopt silently.** A conflict with an existing object is an error, not an overwrite.

## Scope

All kinds are in the `unifi.ok8.sh` API group.

| Kind             | Scope      | UniFi API           | Status                       |
| ---------------- | ---------- | ------------------- | ---------------------------- |
| `Console`        | Cluster    | Both                | Works                        |
| `PortForward`    | Namespaced | Older, undocumented | Works                        |
| `FirewallPolicy` | Namespaced | Official            | Not tested on a real console |

Not in scope: networks, Wi-Fi, devices, DNS (use ExternalDNS), the legacy non-zone firewall, and the UniFi cloud connector.

## Resources

### Console

Owned by the network admin. It holds the connection details and defines what the cluster may do on each site.

```yaml
apiVersion: unifi.ok8.sh/v1alpha1
kind: Console
metadata:
  name: home
spec:
  url: https://192.168.1.1
  insecureSkipTLSVerify: true
  mode: Observe
  clusterID: homelab
  credentialsSecretRef:
    name: unifi
  sites:
    - name: Default
      allow:
        namespaces:
          matchLabels:
            unifi.ok8.sh/port-forwards: "true"
        portForwards:
          targets: [10.50.0.0/24]
          ports: ["25565", "30000-30100"]
          reservedPorts: ["51820"]
        zonePairs:
          - from: Dmz
            to: IoT
            destinations: [10.60.0.0/24]
            ports: ["80", "9000-9100"]
```

- `insecureSkipTLSVerify`: consoles ship with a self-signed certificate, so most need this. Anyone who can intercept the connection can then read the API key. Leave it out if your console has a trusted certificate.
- `mode`: `Observe` (default) reports planned changes in status and never writes to the console. `Enforce` makes them. Before you switch, check that every planned change is one you want, and that `StaleForwards` and `StalePolicies` list no leftovers you want to keep.
- `clusterID`: must be unique among clusters sharing a console, because it is part of the ownership marker. In `Enforce` mode, two clusters with the same ID remove each other's forwards and policies. If you change it, the operator no longer recognizes those it made under the old one.
- `credentialsSecretRef`: a Secret in the operator's namespace holding a local UniFi API key, under `apiKey` unless `key` says otherwise. The operator gets only the Secret named here and never lists or watches others. It cannot read Secrets in other namespaces, so a `Console` cannot be used to send one to a URL of its choosing. A changed key is picked up within five minutes. Username and password login is not supported.
- `sites`: a console can have several. Sites that are not listed are off limits. Names must match UniFi exactly, and a name used twice is an error.
- `namespaces`: a label selector for the namespaces that may use the site. None may if it is left out, and `{}` allows all of them.
- `portForwards.targets`: list only the LoadBalancer pool. A whole VLAN would let a forward expose a node's SSH or the Kubernetes API.
- `portForwards.ports`: the WAN ports that may be forwarded. None may if it is left out.
- `portForwards.reservedPorts`: WAN ports that may never be forwarded, even if `ports` includes them, such as a VPN server on the gateway.
- `zonePairs`: the firewall policies that may exist. Each direction is a separate opt-in. Avoid allowing the `Gateway` zone as a destination, since that can expose the console.
- `zonePairs.destinations` and `zonePairs.ports`: what policies may open in the destination zone. None may be opened if either is left out. A policy must fit within a single entry, and every address and port range in it within a single item. The same two zones can be listed more than once.

The status reports what was found:

| Condition       | True                          | False                                                                                                 | Unknown                                                   |
| --------------- | ----------------------------- | ----------------------------------------------------------------------------------------------------- | --------------------------------------------------------- |
| `Ready`         | Every site and zone was found | See the reason: `ReferenceNotFound`, `CredentialsUnavailable`, `Unauthorized` or `ConsoleUnreachable` |                                                           |
| `StaleForwards` | At least one was found        | None were found                                                                                       | The console could not be read                             |
| `StalePolicies` | At least one was found        | None were found                                                                                       | The console could not be read, or no site has `zonePairs` |

### PortForward

```yaml
apiVersion: unifi.ok8.sh/v1alpha1
kind: PortForward
metadata:
  name: minecraft
  namespace: games
spec:
  consoleRef:
    name: home
    site: Default
  protocol: TCP
  port: 25565
  targetRef:
    kind: Service
    name: minecraft
    port: 25565
```

`targetRef` must name a `LoadBalancer` Service in the same namespace. The IP comes from `status.loadBalancer.ingress`, so the manifest is the same whether the address is announced over BGP or L2.

`target.address` can replace `targetRef` for hosts outside Kubernetes. The operator cannot tell when such a host is gone, so these forwards can go stale.

The forward is always on the primary WAN. `protocol` is `TCP`, `UDP` or `TCP_UDP`, and `targetRef.port` must serve all of it.

```console
$ kubectl get portforward -A
NAMESPACE   NAME        PROTOCOL   PORT    TARGET             ACCEPTED   PLAN     AGE
games       minecraft   TCP        25565   10.50.0.10:25565   Accepted   Create   5s
```

| Condition    | True                                                                | False                                                                                           | Unknown                       |
| ------------ | ------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------- | ----------------------------- |
| `Accepted`   | The request is allowed, its target exists, and the WAN port is free | See the reason: `ConsoleNotFound`, `SiteNotFound`, `NotAllowed`, `TargetNotFound` or `Conflict` |                               |
| `Programmed` | The console matches the request                                     | `ObserveOnly` with the planned change, `ProgrammingFailed` with the error, or `NotAccepted`     | The console could not be read |

### FirewallPolicy

```yaml
apiVersion: unifi.ok8.sh/v1alpha1
kind: FirewallPolicy
metadata:
  name: scrape-iot
  namespace: observability
spec:
  consoleRef:
    name: home
    site: Default
  action: Allow
  protocol: TCP
  source:
    zone: Dmz
    addresses: [10.50.10.40]
  destination:
    zone: IoT
    addresses: [10.60.0.0/24]
    ports: ["80"]
```

`source.addresses` can be left out to match the whole zone. Destination addresses and ports are required. Addresses are IPv4, and `protocol` is `TCP`, `UDP` or `TCP_UDP`. UniFi sees the address that the traffic leaves the cluster with, which is usually the node's.

`Allow` is the only action. Removing an allow rule closes access, but removing a block rule opens it, which would break the fail-closed principle.

```console
$ kubectl get firewallpolicy -A
NAMESPACE       NAME         PROTOCOL   FROM   TO    ACCEPTED   PLAN     AGE
observability   scrape-iot   TCP        Dmz    IoT   Accepted   Create   5s
```

| Condition    | True                                       | False                                                                                       | Unknown                       |
| ------------ | ------------------------------------------ | ------------------------------------------------------------------------------------------- | ----------------------------- |
| `Accepted`   | The request is allowed and its zones exist | See the reason: `ConsoleNotFound`, `SiteNotFound`, `NotAllowed` or `ZoneNotFound`           |                               |
| `Programmed` | The console matches the request            | `ObserveOnly` with the planned change, `ProgrammingFailed` with the error, or `NotAccepted` | The console could not be read |

`Programmed` does not mean that the traffic gets through, because one of your own block rules may still stop it.

A policy matches if everything that affects traffic is the same, including its schedule. Its description and logging settings are ignored. An existing policy without the ownership marker is not reported, even if it blocks or already allows the same traffic.

For both kinds, `site` is optional when the console lists only one, and `consoleRef` is immutable.

## Behavior

### PortForward lifecycle

In `Observe` mode, these actions are only reported, as `status.plannedAction`.

| Event                              | Action                                          |
| ---------------------------------- | ----------------------------------------------- |
| Service gets an IP                 | Create the forward                              |
| Service IP changes                 | Update the forward                              |
| Service is deleted or loses its IP | Remove the forward, set `TargetNotFound`        |
| Service returns                    | Recreate the forward                            |
| Request is no longer allowed       | Remove the forward, set `NotAllowed`            |
| `PortForward` is deleted           | Remove the forward, then release the finalizer  |
| Console refuses a change           | Retry every minute, set `ProgrammingFailed`     |
| Console is unreachable             | Change nothing, retry, set `ConsoleUnreachable` |

While the console is unreachable, existing forwards stay active and deletions wait on the finalizer. The same goes for a `PortForward` whose `Console` or site entry is gone, because the operator can no longer remove its forward. So delete the `PortForward`s before the `Console` or the operator. To give up on one that is stuck, remove its forward in UniFi and then its finalizer.

In `Observe` mode, a deleted `PortForward` goes away at once and its forward stays on the console, listed in `staleForwards`.

An update changes only the name, state, protocol, ports, target and WAN of a forward. Other settings, such as a source restriction added in UniFi, are kept.

### FirewallPolicy lifecycle

The same goes for firewall policies: a policy is removed when its request is deleted or no longer allowed, a refused change is retried every minute, and a deletion waits until the console can be reached. An update keeps only the description and the logging settings. A policy that moves to other zones is removed and created again.

### Ownership

Objects are marked by name, because the official firewall API has no labels and cannot filter on description:

```
k8s:<clusterID>/<namespace>/<name>
```

The marker survives a cluster rebuild, which status does not.

Every five minutes, and whenever something changes, the operator compares marked forwards and policies with the `PortForward`s and `FirewallPolicy`s in the cluster. In `Enforce` mode it reverts drift, and it removes those that nothing in the cluster asks for, but only with its own `clusterID`. Just before each update or removal it reads the forward again, and leaves it alone if it was renamed.

To hand an existing forward over to the operator, rename it to its marker. To take one back, delete the `PortForward` in `Observe` mode, then rename the forward.

After a cluster rebuild, `Enforce` mode removes forwards and policies until the resources that ask for them are back. To avoid that, start with `Observe`.

UniFi generates an `Allow Port Forward <name>` firewall policy for each forward, and one for the return traffic of an allow policy. The operator ignores these and any other system or derived policy.

### Conflicts

- **WAN port already forwarded by someone else:** set `Conflict` and change nothing. This counts forwards that are disabled or on another WAN too.
- **Two `PortForward` resources want the same port:** the oldest wins, and the other gets `Conflict`. It keeps the port while its Service is missing.
- **Port used by a service on the gateway:** not detected. List it in `reservedPorts`.

### Firewall ordering

In `Enforce` mode, the operator places its policies after your own, so an existing block rule still wins, and before UniFi's own. Your policies keep their order. It checks the order whenever it checks the policies, but in `Observe` mode it does not report a wrong one.

A new policy is created disabled, and is only enabled once it is in order. If the console does not list it in the order, it stays disabled with `ProgrammingFailed`.

The UniFi API reorders a zone pair by replacing the full list, and its spec shows no version check. The operator re-reads the list just before writing and writes only if the order is wrong. This narrows the race with a simultaneous UI edit but does not remove it.

### Stale forwards

`Console` status lists port forwards that the operator did not create, that point into `portForwards.targets`, and whose IP no `LoadBalancer` Service holds. It checks every five minutes and never changes them. The list also has forwards with this cluster's marker but no `PortForward`, which `Enforce` mode removes.

It compares IPs only, not ports. If another Service has already taken over the IP, the forward no longer counts as stale.

### Stale policies

`Console` status also lists firewall policies with this cluster's marker but no `FirewallPolicy`. `Enforce` mode removes them. Policies without the marker are never listed. The operator reads policies only if a site has `zonePairs` or a `FirewallPolicy` uses the `Console`, so that consoles without zone-based firewalls keep working.

## Security

- UniFi credentials may allow far more than the `Console` allowlist does. Treat the operator as the security boundary, and restrict access to its namespace and Secret.
- If the operator shares its namespace with other Secrets, set `rbac.secretNames` in the chart. Without it, anyone who can edit a `Console` can point it at any Secret in that namespace.
- `target.address` can name any address in `portForwards.targets`, including one that a Service in another namespace holds. Select only namespaces that you trust with the whole range.
- Only network admins should be able to edit `Console` or label namespaces.
- Give app teams RBAC for `PortForward` and `FirewallPolicy` separately. Permission to open a WAN port is worth granting on its own.

## UniFi API support

Based on the [UniFi Network 11.1.65 OpenAPI spec](https://developer.ui.com/network/v11.1.65/openapi.json):

- **Firewall policies:** create, read, update, delete and ordering are all available. The writes follow the spec, but have only been tested against a fake console. On a real one, a new disabled policy was listed last in the order and could be moved.
- **Port forwards:** there are no endpoints, so `PortForward` depends on the older undocumented API (`/proxy/network/api/s/<site>/rest/portforward`). A UniFi update could break it. Create, read, update and delete were tested by hand with an API key on Network 11.1.67, using a disabled forward named with the ownership marker.

Both sit behind a small internal client interface so that an API change stays contained.

## Open questions

- [ ] How should a `PortForward` choose a WAN other than the primary? The API takes a `pfwd_interface` value.
- [ ] How does UniFi assign a zone to a BGP address outside every UniFi network?
- [ ] Does UniFi return a firewall policy the way it was sent? The spec lists protocol names in both upper and lower case.
- [ ] What is the minimum supported UniFi Network version?

## Roadmap

- [x] **`Console`, read-only:** connect, resolve sites and zones, and report stale forwards.
- [x] **`PortForward` in `Observe` mode:** resolve targets, check the allowlist, and report planned changes.
- [x] **`PortForward` in `Enforce` mode:** writes, finalizers, drift correction and orphan cleanup.
- [x] **`FirewallPolicy` in `Observe` mode:** check the allowlist, resolve zones, and report planned changes.
- [x] **`FirewallPolicy` in `Enforce` mode:** writes, finalizers, orphan cleanup and ordering.
- [ ] **Test `FirewallPolicy` writes on a real console.**

Later, if needed: cross-namespace targets through `ReferenceGrant`, and `ACLRule`, which the official API already supports.

## Development

The toolchain is pinned with [mise](https://mise.jdx.dev). `mise tasks` lists everything.

```sh
mise install
mise run test
mise run test-integration
mise run lint
```

To try it against a real console without installing it in the cluster, apply the CRD and run the operator from your machine. It uses your current kubeconfig context.

```sh
kubectl create namespace unifi-policy-operator
kubectl apply -f config/crd/bases/
read -rs UNIFI_API_KEY
kubectl -n unifi-policy-operator create secret generic unifi --from-literal=apiKey="$UNIFI_API_KEY"
mise run run
```

The repository layout and CI are adapted from [home-operations](https://github.com/home-operations). Publishing a GitHub release builds and signs the image and chart. For release-please to open release pull requests, the repository needs a `BOT_CLIENT_ID` variable and a `BOT_APP_PRIVATE_KEY` secret.

## License

[AGPL-3.0](LICENSE).

## Trademark

UniFi is a trademark of Ubiquiti Inc. This project is not affiliated with or endorsed by Ubiquiti.
