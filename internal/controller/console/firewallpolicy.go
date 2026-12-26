package console

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	unifiv1alpha1 "github.com/kashalls/unifi-policy-operator/api/v1alpha1"
	"github.com/kashalls/unifi-policy-operator/internal/unifi"
)

// Values in the official UniFi API.
const (
	policyAllow       = "ALLOW"
	policyIPv4        = "IPV4"
	protocolNamed     = "NAMED_PROTOCOL"
	protocolPreset    = "PRESET"
	filterIPAddress   = "IP_ADDRESS"
	filterIPAddresses = "IP_ADDRESSES"
	filterPorts       = "PORTS"
	matchIPAddress    = "IP_ADDRESS"
	matchSubnet       = "SUBNET"
	matchPortNumber   = "PORT_NUMBER"
	matchPortRange    = "PORT_NUMBER_RANGE"
)

// portRange is an inclusive range of ports.
type portRange struct{ first, last int }

// policyDecision is the outcome for one FirewallPolicy.
type policyDecision struct {
	outcome
	// name is the marked name of the policy on the console.
	name string
	// have is the policy on the console, or nil if there is none.
	have *unifi.FirewallPolicy
	// want is the policy to create, or the one to change have into.
	want unifi.FirewallPolicy
}

// policySet is the FirewallPolicies that matter to one console.
type policySet struct {
	active   []unifiv1alpha1.FirewallPolicy
	deleting []unifiv1alpha1.FirewallPolicy
	// names holds the namespace/name of every FirewallPolicy in the cluster, apart
	// from those in deleting, for the same reason as in forwardSet.
	names map[string]bool
}

func (r *Reconciler) loadPolicies(ctx context.Context, consoleName string) (*policySet, error) {
	var list unifiv1alpha1.FirewallPolicyList
	if err := r.List(ctx, &list); err != nil {
		return nil, fmt.Errorf("console: listing FirewallPolicies: %w", err)
	}
	set := &policySet{names: map[string]bool{}}
	for _, policy := range list.Items {
		mine := policy.Spec.ConsoleRef.Name == consoleName
		if mine && !policy.DeletionTimestamp.IsZero() {
			set.deleting = append(set.deleting, policy)
			continue
		}
		set.names[policy.Namespace+"/"+policy.Name] = true
		if mine {
			set.active = append(set.active, policy)
		}
	}
	return set, nil
}

// planPolicies decides what each FirewallPolicy needs. The results are in the same
// order.
func (r *Reconciler) planPolicies(
	ctx context.Context, console *unifiv1alpha1.Console, seen *observation, policies []unifiv1alpha1.FirewallPolicy,
) ([]policyDecision, error) {
	decisions := make([]policyDecision, 0, len(policies))
	for i := range policies {
		policy := &policies[i]
		var namespace corev1.Namespace
		if err := r.Get(ctx, types.NamespacedName{Name: policy.Namespace}, &namespace); err != nil {
			return nil, fmt.Errorf("console: reading Namespace %s: %w", policy.Namespace, err)
		}
		d, err := decidePolicy(console, seen, policy, namespace.Labels)
		if err != nil {
			return nil, err
		}
		decisions = append(decisions, d)
	}
	return decisions, nil
}

// findStalePolicies returns the policies with this cluster's marker that no
// FirewallPolicy accounts for, by site name.
func findStalePolicies(
	clusterID string, seen *observation, set *policySet, decisions []policyDecision,
) map[string][]unifi.FirewallPolicy {
	type key struct{ site, name string }
	kept := map[key]string{}
	for _, d := range decisions {
		if d.have != nil {
			kept[key{d.site, d.name}] = d.have.ID
		}
	}
	stale := map[string][]unifi.FirewallPolicy{}
	for site, existing := range seen.policies {
		for _, policy := range existing {
			owner, owned := strings.CutPrefix(policy.Name, markerPrefix(clusterID))
			if !owned || policy.Metadata.Origin != unifi.OriginUser {
				continue
			}
			id, decided := kept[key{site, policy.Name}]
			if (decided && id != policy.ID) || (!decided && !set.names[owner]) {
				stale[site] = append(stale[site], policy)
			}
		}
	}
	return stale
}

func policyStatuses(policies []unifi.FirewallPolicy) []unifiv1alpha1.PolicyStatus {
	statuses := make([]unifiv1alpha1.PolicyStatus, 0, len(policies))
	for _, policy := range policies {
		statuses = append(statuses, unifiv1alpha1.PolicyStatus{ID: policy.ID, Name: policy.Name, Enabled: policy.Enabled})
	}
	slices.SortFunc(statuses, func(a, b unifiv1alpha1.PolicyStatus) int { return cmp.Compare(a.ID, b.ID) })
	return statuses
}

func (r *Reconciler) setPolicyOutcome(ctx context.Context, policy *unifiv1alpha1.FirewallPolicy, o outcome) error {
	return r.updatePolicy(ctx, policy, func(status *unifiv1alpha1.FirewallPolicyStatus) {
		status.ObservedGeneration = policy.Generation
		status.Site = o.site
		status.PlannedAction = o.action
		setConditions(&status.Conditions, policy.Generation, o)
	})
}

// rejectPolicies reports that the console of the policies does not exist.
func (r *Reconciler) rejectPolicies(ctx context.Context, name string, set *policySet) error {
	missing := consoleNotFound(name)
	for i := range set.active {
		if err := r.setPolicyOutcome(ctx, &set.active[i], missing); err != nil {
			return err
		}
	}
	for i := range set.deleting {
		if err := r.blockPolicyDeletion(ctx, &set.deleting[i], missing.message); err != nil {
			return err
		}
	}
	return nil
}

// suspendPolicies reports that the console could not be read, and keeps the last
// decision.
func (r *Reconciler) suspendPolicies(ctx context.Context, set *policySet, reason string) error {
	policies := slices.Concat(set.active, set.deleting)
	for i := range policies {
		policy := &policies[i]
		if err := r.updatePolicy(ctx, policy, func(status *unifiv1alpha1.FirewallPolicyStatus) {
			meta.SetStatusCondition(&status.Conditions, notRead(reason, policy.Generation))
		}); err != nil {
			return err
		}
	}
	return nil
}

func (r *Reconciler) updatePolicy(
	ctx context.Context, policy *unifiv1alpha1.FirewallPolicy, change func(*unifiv1alpha1.FirewallPolicyStatus),
) error {
	original := policy.DeepCopy()
	change(&policy.Status)
	if equality.Semantic.DeepEqual(original.Status, policy.Status) {
		return nil
	}
	if err := r.Status().Patch(ctx, policy, client.MergeFrom(original)); client.IgnoreNotFound(err) != nil {
		return fmt.Errorf("console: updating FirewallPolicy %s/%s: %w", policy.Namespace, policy.Name, err)
	}
	return nil
}

func consoleOfPolicy(_ context.Context, object client.Object) []reconcile.Request {
	policy, ok := object.(*unifiv1alpha1.FirewallPolicy)
	if !ok {
		return nil
	}
	return []reconcile.Request{{NamespacedName: types.NamespacedName{Name: policy.Spec.ConsoleRef.Name}}}
}

// decidePolicy checks one policy and works out the change that would bring the
// console in line with it.
func decidePolicy(
	console *unifiv1alpha1.Console, seen *observation, policy *unifiv1alpha1.FirewallPolicy,
	namespaceLabels map[string]string,
) (policyDecision, error) {
	d := policyDecision{outcome: outcome{action: unifiv1alpha1.ActionNone}}
	site, message := findSite(console, seen, policy.Spec.ConsoleRef.Site)
	if site == nil {
		d.reason, d.message = unifiv1alpha1.ReasonSiteNotFound, message
		return d, nil
	}
	d.site = site.Name

	name := markerPrefix(console.Spec.ClusterID) + policy.Namespace + "/" + policy.Name
	d.name, d.have = name, findPolicy(seen.policies[site.Name], name)

	want, err := admitPolicy(seen, site, policy, namespaceLabels, &d.outcome)
	if err != nil {
		return d, err
	}
	if d.reason != unifiv1alpha1.ReasonAccepted {
		if d.have != nil {
			d.action = unifiv1alpha1.ActionDelete
			d.plan = fmt.Sprintf("Would delete %q", name)
		}
		return d, nil
	}

	want.Name = name
	// The API rejects a filter with duplicates, which addresses and ports that are
	// written in different ways can lead to.
	d.want = canonical(want)
	if d.have == nil {
		d.action = unifiv1alpha1.ActionCreate
		d.plan = fmt.Sprintf("Would create %q: %s", name, describePolicy(policy))
		return d, nil
	}
	d.want.ID, d.want.Metadata = d.have.ID, d.have.Metadata
	if !matches(*d.have, d.want) {
		d.action = unifiv1alpha1.ActionUpdate
		d.plan = fmt.Sprintf("Would update %q to: %s", name, describePolicy(policy))
	}
	return d, nil
}

// findPolicy returns a copy of the policy with the name, or nil. UniFi derives policies
// from others, for example for return traffic. Those are not the operator's, whatever
// they are called.
func findPolicy(policies []unifi.FirewallPolicy, name string) *unifi.FirewallPolicy {
	for _, policy := range policies {
		if policy.Name == name && policy.Metadata.Origin == unifi.OriginUser {
			return &policy
		}
	}
	return nil
}

// matches reports whether two policies do the same to the same traffic.
func matches(a, b unifi.FirewallPolicy) bool {
	return equality.Semantic.DeepEqual(canonical(a), canonical(b))
}

// admitPolicy checks a policy against the allowlist and sets the reason and
// message of o. If it is accepted, the result is the policy to have on the console.
func admitPolicy(
	seen *observation, site *unifiv1alpha1.Site, policy *unifiv1alpha1.FirewallPolicy,
	namespaceLabels map[string]string, o *outcome,
) (unifi.FirewallPolicy, error) {
	var want unifi.FirewallPolicy
	spec := policy.Spec
	reject := func(reason, format string, args ...any) (unifi.FirewallPolicy, error) {
		o.reason, o.message = reason, fmt.Sprintf(format, args...)
		return want, nil
	}

	if message := checkNamespace(site, policy.Namespace, namespaceLabels); message != "" {
		return reject(unifiv1alpha1.ReasonNotAllowed, "%s", message)
	}
	sources, err := parseAddresses(spec.Source.Addresses)
	if err != nil {
		return want, err
	}
	destinations, err := parseAddresses(spec.Destination.Addresses)
	if err != nil {
		return want, err
	}
	ports, err := parsePorts(spec.Destination.Ports)
	if err != nil {
		return want, err
	}

	from, to := spec.Source.Zone, spec.Destination.Zone
	pairs := slices.DeleteFunc(slices.Clone(site.Allow.ZonePairs), func(pair unifiv1alpha1.ZonePair) bool {
		return pair.From != from || pair.To != to
	})
	if len(pairs) == 0 {
		return reject(unifiv1alpha1.ReasonNotAllowed,
			"Site %q does not allow policies from zone %q to zone %q", site.Name, from, to)
	}
	allowed := false
	for _, pair := range pairs {
		fits, err := pairAllows(pair, destinations, ports)
		if err != nil {
			return want, err
		}
		allowed = allowed || fits
	}
	if !allowed {
		return reject(unifiv1alpha1.ReasonNotAllowed,
			"Site %q does not allow all of these destination addresses and ports from zone %q to zone %q",
			site.Name, from, to)
	}
	for _, zone := range []struct {
		name string
		id   *string
	}{{from, &want.Source.ZoneID}, {to, &want.Destination.ZoneID}} {
		if *zone.id = seen.zoneID(site.Name, zone.name); *zone.id == "" {
			return reject(unifiv1alpha1.ReasonZoneNotFound,
				"Zone %q was not found on the console, or its name is not unique", zone.name)
		}
	}

	want.Enabled = true
	want.Action.Type, want.Action.AllowReturnTraffic = policyAllow, true
	want.Scope = unifi.PolicyScope{IPVersion: policyIPv4, ProtocolFilter: protocolFilter(spec.Protocol)}
	if len(sources) > 0 {
		want.Source.TrafficFilter = &unifi.TrafficFilter{Type: filterIPAddress, IPAddressFilter: ipFilter(sources)}
	}
	want.Destination.TrafficFilter = &unifi.TrafficFilter{
		Type: filterIPAddress, IPAddressFilter: ipFilter(destinations), PortFilter: portFilter(ports),
	}
	return reject(unifiv1alpha1.ReasonAccepted, "The request is allowed and its zones exist")
}

// pairAllows reports whether every destination and port is within one entry of pair.
func pairAllows(pair unifiv1alpha1.ZonePair, destinations []netip.Prefix, ports []portRange) (bool, error) {
	allowedAddresses, err := parsePrefixes(pair.Destinations)
	if err != nil {
		return false, err
	}
	allowedPorts, err := parsePorts(pair.Ports)
	if err != nil {
		return false, err
	}
	for _, destination := range destinations {
		if !slices.ContainsFunc(allowedAddresses, func(p netip.Prefix) bool {
			return p.Bits() <= destination.Bits() && p.Contains(destination.Addr())
		}) {
			return false, nil
		}
	}
	for _, port := range ports {
		if !slices.ContainsFunc(allowedPorts, func(p portRange) bool {
			return p.first <= port.first && port.last <= p.last
		}) {
			return false, nil
		}
	}
	return true, nil
}

func parseAddresses(addresses []unifiv1alpha1.IPv4Range) ([]netip.Prefix, error) {
	prefixes := make([]netip.Prefix, 0, len(addresses))
	for _, address := range addresses {
		prefix, err := parseAddress(string(address))
		if err != nil {
			return nil, fmt.Errorf("console: %w", err)
		}
		prefixes = append(prefixes, prefix)
	}
	return prefixes, nil
}

// parseAddress reads an address, or a CIDR without its host bits.
func parseAddress(text string) (netip.Prefix, error) {
	if addr, err := netip.ParseAddr(text); err == nil {
		return addr.Prefix(addr.BitLen())
	}
	prefix, err := netip.ParsePrefix(text)
	return prefix.Masked(), err
}

func parsePorts(ranges []unifiv1alpha1.PortRange) ([]portRange, error) {
	ports := make([]portRange, 0, len(ranges))
	for _, r := range ranges {
		first, last, err := parsePortRange(string(r))
		if err != nil {
			return nil, fmt.Errorf("console: %w", err)
		}
		ports = append(ports, portRange{first, last})
	}
	return ports, nil
}

func protocolFilter(protocol unifiv1alpha1.Protocol) *unifi.ProtocolFilter {
	name := &unifi.ProtocolName{Name: string(cmp.Or(protocol, unifiv1alpha1.ProtocolTCP))}
	if protocol == unifiv1alpha1.ProtocolTCPUDP {
		return &unifi.ProtocolFilter{Type: protocolPreset, Preset: name}
	}
	return &unifi.ProtocolFilter{Type: protocolNamed, MatchOpposite: new(false), Protocol: name}
}

func ipFilter(prefixes []netip.Prefix) *unifi.IPFilter {
	filter := &unifi.IPFilter{Type: filterIPAddresses}
	for _, prefix := range prefixes {
		filter.Items = append(filter.Items, ipMatcher(prefix))
	}
	return filter
}

func ipMatcher(prefix netip.Prefix) unifi.IPMatcher {
	if prefix.IsSingleIP() {
		return unifi.IPMatcher{Type: matchIPAddress, Value: prefix.Addr().String()}
	}
	return unifi.IPMatcher{Type: matchSubnet, Value: prefix.String()}
}

func portFilter(ports []portRange) *unifi.PortFilter {
	filter := &unifi.PortFilter{Type: filterPorts}
	for _, port := range ports {
		if port.first == port.last {
			filter.Items = append(filter.Items, unifi.PortMatcher{Type: matchPortNumber, Value: port.first})
		} else {
			filter.Items = append(filter.Items,
				unifi.PortMatcher{Type: matchPortRange, Start: port.first, Stop: port.last})
		}
	}
	return filter
}

// canonical returns policy with everything that can be written in several ways
// written in one, so that two policies can be compared.
func canonical(policy unifi.FirewallPolicy) unifi.FirewallPolicy {
	if filter := policy.Scope.ProtocolFilter; filter != nil {
		copied := *filter
		copied.Protocol, copied.Preset = upperName(filter.Protocol), upperName(filter.Preset)
		policy.Scope.ProtocolFilter = &copied
	}
	policy.Source.TrafficFilter = canonicalFilter(policy.Source.TrafficFilter)
	policy.Destination.TrafficFilter = canonicalFilter(policy.Destination.TrafficFilter)
	return policy
}

// upperName exists because the API spec lists protocol names in both cases.
func upperName(name *unifi.ProtocolName) *unifi.ProtocolName {
	if name == nil {
		return nil
	}
	return &unifi.ProtocolName{Name: strings.ToUpper(name.Name)}
}

func canonicalFilter(filter *unifi.TrafficFilter) *unifi.TrafficFilter {
	if filter == nil {
		return nil
	}
	copied := *filter
	if filter.IPAddressFilter != nil {
		addresses := *filter.IPAddressFilter
		addresses.Items = slices.Clone(addresses.Items)
		for i, item := range addresses.Items {
			if prefix, err := parseAddress(item.Value); err == nil {
				addresses.Items[i] = ipMatcher(prefix)
			}
		}
		slices.SortFunc(addresses.Items, func(a, b unifi.IPMatcher) int {
			return cmp.Or(cmp.Compare(a.Value, b.Value), cmp.Compare(a.Start, b.Start), cmp.Compare(a.Stop, b.Stop))
		})
		addresses.Items = slices.Compact(addresses.Items)
		copied.IPAddressFilter = &addresses
	}
	if filter.PortFilter != nil {
		ports := *filter.PortFilter
		ports.Items = slices.Clone(ports.Items)
		for i, item := range ports.Items {
			if item.Type == matchPortRange && item.Start == item.Stop {
				ports.Items[i] = unifi.PortMatcher{Type: matchPortNumber, Value: item.Start}
			}
		}
		slices.SortFunc(ports.Items, func(a, b unifi.PortMatcher) int {
			return cmp.Or(cmp.Compare(a.Value, b.Value), cmp.Compare(a.Start, b.Start), cmp.Compare(a.Stop, b.Stop))
		})
		ports.Items = slices.Compact(ports.Items)
		copied.PortFilter = &ports
	}
	return &copied
}

func describePolicy(policy *unifiv1alpha1.FirewallPolicy) string {
	spec := policy.Spec
	source := strconv.Quote(spec.Source.Zone)
	if len(spec.Source.Addresses) > 0 {
		source += " " + join(spec.Source.Addresses)
	}
	return fmt.Sprintf("allow %s from %s to %q %s port %s", cmp.Or(spec.Protocol, unifiv1alpha1.ProtocolTCP),
		source, spec.Destination.Zone, join(spec.Destination.Addresses), join(spec.Destination.Ports))
}

func join[T ~string](items []T) string {
	texts := make([]string, 0, len(items))
	for _, item := range items {
		texts = append(texts, string(item))
	}
	return strings.Join(texts, ",")
}

// notRead is the Programmed condition while the console cannot be read.
func notRead(reason string, generation int64) metav1.Condition {
	return metav1.Condition{
		Type: unifiv1alpha1.ConditionProgrammed, Status: metav1.ConditionUnknown, Reason: reason,
		Message:            "The console could not be read, see the Console's status",
		ObservedGeneration: generation,
	}
}
