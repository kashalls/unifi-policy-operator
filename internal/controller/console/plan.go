package console

import (
	"cmp"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"

	unifiv1alpha1 "github.com/kashalls/unifi-policy-operator/api/v1alpha1"
	"github.com/kashalls/unifi-policy-operator/internal/unifi"
)

// request is a PortForward and the cluster state it depends on.
type request struct {
	forward         *unifiv1alpha1.PortForward
	namespaceLabels map[string]string
	// service is the Service that targetRef names, or nil if there is none.
	service *corev1.Service
}

// outcome is what was decided for a request of any kind.
type outcome struct {
	reason  string
	message string
	site    string
	action  unifiv1alpha1.PlannedAction
	// plan describes the action.
	plan string
	// err is why the action could not be carried out.
	err error
}

// decision is the outcome for one PortForward.
type decision struct {
	outcome
	target string
	// name is the marked name of the forward on the console.
	name string
	// have is the forward on the console, or nil if there is none.
	have *unifi.PortForward
	// want is the forward to create, or the one to change have into.
	want unifi.PortForward
}

// claim is a WAN port that a request in this cluster holds.
type claim struct {
	site     string
	protocol string
	port     int
	owner    string
}

// plan decides every request against the console, in the order returned by
// sortRequests. It makes no changes.
func plan(console *unifiv1alpha1.Console, seen *observation, requests []request) ([]decision, error) {
	decisions := make([]decision, 0, len(requests))
	var claims []claim
	for _, req := range requests {
		d, held, err := decide(console, seen, req, claims)
		if err != nil {
			return nil, err
		}
		if held != nil {
			claims = append(claims, *held)
		}
		planAction(&d, req.forward, console.Spec.ClusterID, seen.forwards[d.site])
		decisions = append(decisions, d)
	}
	return decisions, nil
}

// sortRequests puts the oldest first, so that it wins a contested port.
func sortRequests(requests []request) {
	slices.SortFunc(requests, func(a, b request) int {
		return cmp.Or(
			a.forward.CreationTimestamp.Compare(b.forward.CreationTimestamp.Time),
			cmp.Compare(a.forward.Namespace, b.forward.Namespace),
			cmp.Compare(a.forward.Name, b.forward.Name),
		)
	})
}

// decide checks one request. It also returns the port that the request holds. A
// permitted request keeps its port while its target is missing, so that another
// request cannot take the port over during an outage.
func decide(
	console *unifiv1alpha1.Console, seen *observation, req request, claims []claim,
) (decision, *claim, error) {
	forward := req.forward
	site, message := findSite(console, seen, forward.Spec.ConsoleRef.Site)
	if site == nil {
		return decision{outcome: outcome{reason: unifiv1alpha1.ReasonSiteNotFound, message: message}}, nil, nil
	}
	d := decision{outcome: outcome{site: site.Name}}
	reject := func(reason, format string, args ...any) decision {
		d.reason, d.message = reason, fmt.Sprintf(format, args...)
		return d
	}

	if message := checkNamespace(site, forward.Namespace, req.namespaceLabels); message != "" {
		return reject(unifiv1alpha1.ReasonNotAllowed, "%s", message), nil, nil
	}
	port := int(forward.Spec.Port)
	reserved, err := anyContains(site.Allow.PortForwards.ReservedPorts, port)
	if err != nil {
		return d, nil, err
	}
	if reserved {
		return reject(unifiv1alpha1.ReasonNotAllowed, "Site %q reserves port %d", site.Name, port), nil, nil
	}
	allowed, err := anyContains(site.Allow.PortForwards.Ports, port)
	if err != nil {
		return d, nil, err
	}
	if !allowed {
		return reject(unifiv1alpha1.ReasonNotAllowed, "Site %q does not allow port %d", site.Name, port), nil, nil
	}

	held := &claim{
		site: site.Name, protocol: apiProtocol(forward.Spec.Protocol), port: port,
		owner: forward.Namespace + "/" + forward.Name,
	}
	for _, other := range claims {
		if other.site == held.site && other.port == port && protocolsOverlap(other.protocol, held.protocol) {
			return reject(unifiv1alpha1.ReasonConflict, "PortForward %s is older and holds port %d", other.owner, port), nil, nil
		}
	}

	target, message := resolveTarget(req)
	if !target.IsValid() {
		return reject(unifiv1alpha1.ReasonTargetNotFound, "%s", message), held, nil
	}
	d.target = target.String()
	prefixes, err := parsePrefixes(site.Allow.PortForwards.Targets)
	if err != nil {
		return d, nil, err
	}
	if !prefixesContain(prefixes, target.Addr()) {
		return reject(unifiv1alpha1.ReasonNotAllowed, "Site %q does not allow target %s", site.Name, target.Addr()), held, nil
	}

	for _, existing := range seen.forwards[site.Name] {
		if isOwned(existing.Name, console.Spec.ClusterID) || !protocolsOverlap(existing.Protocol, held.protocol) {
			continue
		}
		if wanPortsContain(existing.Port, port) {
			return reject(unifiv1alpha1.ReasonConflict,
				"Port forward %q already uses port %d on the console", existing.Name, port), held, nil
		}
	}
	return reject(unifiv1alpha1.ReasonAccepted, "The request is allowed and its target exists"), held, nil
}

// checkNamespace returns why site does not allow the namespace, or "" if it does.
func checkNamespace(site *unifiv1alpha1.Site, namespace string, namespaceLabels map[string]string) string {
	// A nil selector converts to one that matches nothing.
	selector, err := metav1.LabelSelectorAsSelector(site.Allow.Namespaces)
	if err != nil {
		return fmt.Sprintf("Site %q has an invalid namespaces selector: %s", site.Name, err)
	}
	if !selector.Matches(labels.Set(namespaceLabels)) {
		return fmt.Sprintf("Site %q does not allow namespace %q", site.Name, namespace)
	}
	return ""
}

// planAction works out the change that would bring the console in line with d.
func planAction(d *decision, forward *unifiv1alpha1.PortForward, clusterID string, existing []unifi.PortForward) {
	name := markerPrefix(clusterID) + forward.Namespace + "/" + forward.Name
	owned := slices.IndexFunc(existing, func(f unifi.PortForward) bool { return f.Name == name })

	d.action, d.name = unifiv1alpha1.ActionNone, name
	if owned >= 0 {
		have := existing[owned]
		d.have = &have
	}
	if d.reason != unifiv1alpha1.ReasonAccepted {
		if d.have != nil {
			d.action = unifiv1alpha1.ActionDelete
			d.plan = fmt.Sprintf("Would delete %q", name)
		}
		return
	}

	host, port, _ := net.SplitHostPort(d.target) //nolint:errcheck // formatted by netip.AddrPort
	d.want = unifi.PortForward{
		Name: name, Enabled: true, Protocol: apiProtocol(forward.Spec.Protocol),
		Port: strconv.Itoa(int(forward.Spec.Port)), TargetAddress: host, TargetPort: port,
		Interface: primaryWAN,
	}
	if d.have == nil {
		d.action = unifiv1alpha1.ActionCreate
		d.plan = fmt.Sprintf("Would create %q: %s", name, describe(d.want))
		return
	}
	d.want.ID = d.have.ID
	if *d.have != d.want {
		d.action = unifiv1alpha1.ActionUpdate
		d.plan = fmt.Sprintf("Would update %q from %s to %s", name, describe(*d.have), describe(d.want))
	}
}

func describe(f unifi.PortForward) string {
	text := fmt.Sprintf("%s %s to %s", f.Protocol, f.Port, net.JoinHostPort(f.TargetAddress, f.TargetPort))
	if f.Interface != primaryWAN {
		text += fmt.Sprintf(" on %q", f.Interface)
	}
	if !f.Enabled {
		text += " (disabled)"
	}
	return text
}

// findSite returns the site that a request means, or why there is none.
func findSite(console *unifiv1alpha1.Console, seen *observation, name string) (*unifiv1alpha1.Site, string) {
	sites := console.Spec.Sites
	if name == "" {
		if len(sites) != 1 {
			return nil, fmt.Sprintf("Console %q lists %d sites, so consoleRef.site is required", console.Name, len(sites))
		}
		name = sites[0].Name
	}
	index := slices.IndexFunc(sites, func(s unifiv1alpha1.Site) bool { return s.Name == name })
	if index < 0 {
		return nil, fmt.Sprintf("Console %q does not list site %q", console.Name, name)
	}
	if !slices.ContainsFunc(seen.sites, func(s unifiv1alpha1.SiteStatus) bool { return s.Name == name }) {
		return nil, fmt.Sprintf("Site %q was not found on the console", name)
	}
	return &sites[index], ""
}

// resolveTarget returns the address that a request points at, or why there is none.
func resolveTarget(req request) (netip.AddrPort, string) {
	spec := req.forward.Spec
	if spec.Target != nil {
		addr, err := netip.ParseAddr(spec.Target.Address)
		if err != nil {
			return netip.AddrPort{}, fmt.Sprintf("Target address: %s", err)
		}
		return netip.AddrPortFrom(addr, uint16(spec.Target.Port)), "" //nolint:gosec // the CRD limits it to 65535
	}

	ref, service := spec.TargetRef, req.service
	if service == nil {
		return netip.AddrPort{}, fmt.Sprintf("Service %q was not found", ref.Name)
	}
	if service.Spec.Type != corev1.ServiceTypeLoadBalancer {
		return netip.AddrPort{}, fmt.Sprintf("Service %q is not of type LoadBalancer", ref.Name)
	}
	for _, protocol := range serviceProtocols(spec.Protocol) {
		if !slices.ContainsFunc(service.Spec.Ports, func(p corev1.ServicePort) bool {
			return p.Port == ref.Port && cmp.Or(p.Protocol, corev1.ProtocolTCP) == protocol
		}) {
			return netip.AddrPort{}, fmt.Sprintf("Service %q has no %s port %d", ref.Name, protocol, ref.Port)
		}
	}
	for _, ingress := range service.Status.LoadBalancer.Ingress {
		if addr, err := netip.ParseAddr(ingress.IP); err == nil && addr.Is4() {
			return netip.AddrPortFrom(addr, uint16(ref.Port)), "" //nolint:gosec // the CRD limits it to 65535
		}
	}
	return netip.AddrPort{}, fmt.Sprintf("Service %q has no IPv4 load balancer address", ref.Name)
}

func serviceProtocols(protocol unifiv1alpha1.Protocol) []corev1.Protocol {
	switch protocol {
	case unifiv1alpha1.ProtocolUDP:
		return []corev1.Protocol{corev1.ProtocolUDP}
	case unifiv1alpha1.ProtocolTCPUDP:
		return []corev1.Protocol{corev1.ProtocolTCP, corev1.ProtocolUDP}
	default:
		return []corev1.Protocol{corev1.ProtocolTCP}
	}
}

// Values in the undocumented UniFi API.
const (
	primaryWAN = "wan"

	apiTCP = "tcp"
	apiUDP = "udp"
)

func apiProtocol(protocol unifiv1alpha1.Protocol) string {
	return strings.ToLower(string(cmp.Or(protocol, unifiv1alpha1.ProtocolTCP)))
}

// protocolsOverlap treats anything but plain TCP against plain UDP as an overlap.
func protocolsOverlap(a, b string) bool {
	return a == b || (a != apiTCP && a != apiUDP) || (b != apiTCP && b != apiUDP)
}

func anyContains(ranges []unifiv1alpha1.PortRange, port int) (bool, error) {
	found := false
	for _, r := range ranges {
		first, last, err := parsePortRange(string(r))
		if err != nil {
			return false, fmt.Errorf("console: %w", err)
		}
		found = found || (first <= port && port <= last)
	}
	return found, nil
}

// wanPortsContain reports whether a UniFi port list such as "80,8000-8010"
// contains port. A list that cannot be read counts as containing it.
func wanPortsContain(list string, port int) bool {
	for item := range strings.SplitSeq(list, ",") {
		first, last, err := parsePortRange(strings.TrimSpace(item))
		if err != nil || (first <= port && port <= last) {
			return true
		}
	}
	return false
}

func parsePortRange(text string) (first, last int, err error) {
	low, high, isRange := strings.Cut(text, "-")
	if !isRange {
		high = low
	}
	first, errFirst := strconv.Atoi(low)
	last, errLast := strconv.Atoi(high)
	if errFirst != nil || errLast != nil || first < 1 || last > 65535 || first > last {
		return 0, 0, fmt.Errorf("invalid port range %q", text)
	}
	return first, last, nil
}
