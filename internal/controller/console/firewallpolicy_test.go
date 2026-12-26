package console

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	unifiv1alpha1 "github.com/kashalls/unifi-policy-operator/api/v1alpha1"
	"github.com/kashalls/unifi-policy-operator/internal/unifi"
)

// syncedPolicy is what the policy of newPolicyFixture looks like on the console,
// written differently from how the operator would.
const syncedPolicy = `{
	"id": "p1", "index": 10000, "name": "k8s:lab/observability/scrape", "enabled": true,
	"description": "edited in UniFi", "loggingEnabled": true, "reportFlowEnabled": true,
	"metadata": {"origin": "USER_DEFINED"},
	"action": {"type": "ALLOW", "allowReturnTraffic": true},
	"ipProtocolScope": {"ipVersion": "IPV4", "protocolFilter": {
		"type": "NAMED_PROTOCOL", "matchOpposite": false, "protocol": {"name": "tcp"}}},
	"source": {"zoneId": "zone-dmz"},
	"destination": {"zoneId": "zone-iot", "trafficFilter": {
		"type": "IP_ADDRESS",
		"ipAddressFilter": {"type": "IP_ADDRESSES", "matchOpposite": false, "items": [
			{"type": "SUBNET", "value": "10.60.1.5/32"}, {"type": "SUBNET", "value": "10.60.0.0/25"}]},
		"portFilter": {"type": "PORTS", "matchOpposite": false, "items": [
			{"type": "PORT_NUMBER_RANGE", "start": 9000, "stop": 9010},
			{"type": "PORT_NUMBER_RANGE", "start": 80, "stop": 80}]}}}
}`

// policyFixture is a policy that is accepted unless a test changes something.
type policyFixture struct {
	console  *unifiv1alpha1.Console
	existing []unifi.FirewallPolicy
	policy   *unifiv1alpha1.FirewallPolicy
	labels   map[string]string
	zones    []unifiv1alpha1.ZoneStatus
}

func newPolicyFixture() *policyFixture {
	return &policyFixture{
		console: &unifiv1alpha1.Console{
			ObjectMeta: metav1.ObjectMeta{Name: "home"},
			Spec: unifiv1alpha1.ConsoleSpec{ClusterID: "lab", Sites: []unifiv1alpha1.Site{{
				Name: "Default",
				Allow: unifiv1alpha1.Allow{
					Namespaces: &metav1.LabelSelector{MatchLabels: map[string]string{"policies": "yes"}},
					ZonePairs: []unifiv1alpha1.ZonePair{{
						From: "Dmz", To: "IoT",
						Destinations: []string{"10.60.0.0/23"},
						Ports:        []unifiv1alpha1.PortRange{"80", "9000-9100"},
					}},
				},
			}}},
		},
		policy: &unifiv1alpha1.FirewallPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: "observability", Name: "scrape"},
			Spec: unifiv1alpha1.FirewallPolicySpec{
				ConsoleRef: unifiv1alpha1.ConsoleReference{Name: "home"},
				Action:     unifiv1alpha1.PolicyActionAllow,
				Protocol:   unifiv1alpha1.ProtocolTCP,
				Source:     unifiv1alpha1.PolicySource{Zone: "Dmz"},
				Destination: unifiv1alpha1.PolicyDestination{
					Zone:      "IoT",
					Addresses: []unifiv1alpha1.IPv4Range{"10.60.0.7/25", "10.60.1.5"},
					Ports:     []unifiv1alpha1.PortRange{"80", "9000-9010"},
				},
			},
		},
		labels: map[string]string{"policies": "yes"},
		zones:  []unifiv1alpha1.ZoneStatus{{Name: "Dmz", ID: "zone-dmz"}, {Name: "IoT", ID: "zone-iot"}},
	}
}

func (f *policyFixture) decide(t *testing.T) policyDecision {
	t.Helper()
	got, err := decidePolicy(f.console, &observation{
		sites:    []unifiv1alpha1.SiteStatus{{Name: "Default", Zones: f.zones}},
		policies: map[string][]unifi.FirewallPolicy{"Default": f.existing},
	}, f.policy, f.labels)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func (f *policyFixture) pair() *unifiv1alpha1.ZonePair {
	return &f.console.Spec.Sites[0].Allow.ZonePairs[0]
}

func consolePolicy(t *testing.T, replacements ...string) unifi.FirewallPolicy {
	t.Helper()
	text := strings.NewReplacer(replacements...).Replace(syncedPolicy)
	if len(replacements) > 0 && text == syncedPolicy {
		t.Fatalf("%q changed nothing", replacements)
	}
	var policy unifi.FirewallPolicy
	if err := json.Unmarshal([]byte(text), &policy); err != nil {
		t.Fatal(err)
	}
	return policy
}

func TestDecidePolicy(t *testing.T) {
	const (
		accepted   = unifiv1alpha1.ReasonAccepted
		notAllowed = unifiv1alpha1.ReasonNotAllowed
		none       = unifiv1alpha1.ActionNone
		create     = unifiv1alpha1.ActionCreate
	)
	destination := func(f *policyFixture) *unifiv1alpha1.PolicyDestination { return &f.policy.Spec.Destination }

	tests := map[string]struct {
		change func(*policyFixture)
		reason string
		action unifiv1alpha1.PlannedAction
	}{
		"nothing on the console yet": {func(*policyFixture) {}, accepted, create},
		"already in sync": {
			func(f *policyFixture) { f.existing = []unifi.FirewallPolicy{consolePolicy(t)} }, accepted, none,
		},
		"derived policy with the same name": {
			func(f *policyFixture) {
				f.existing = []unifi.FirewallPolicy{consolePolicy(t, "USER_DEFINED", "DERIVED")}
			}, accepted, create,
		},
		"no longer allowed": {
			func(f *policyFixture) {
				f.existing = []unifi.FirewallPolicy{consolePolicy(t)}
				f.pair().Ports = nil
			}, notAllowed, unifiv1alpha1.ActionDelete,
		},
		"namespace not selected":  {func(f *policyFixture) { f.labels = nil }, notAllowed, none},
		"no namespaces allowed":   {func(f *policyFixture) { f.console.Spec.Sites[0].Allow.Namespaces = nil }, notAllowed, none},
		"no zone pairs":           {func(f *policyFixture) { f.console.Spec.Sites[0].Allow.ZonePairs = nil }, notAllowed, none},
		"only the other way":      {func(f *policyFixture) { f.pair().From, f.pair().To = "IoT", "Dmz" }, notAllowed, none},
		"pair without addresses":  {func(f *policyFixture) { f.pair().Destinations = nil }, notAllowed, none},
		"pair without ports":      {func(f *policyFixture) { f.pair().Ports = nil }, notAllowed, none},
		"address outside":         {func(f *policyFixture) { destination(f).Addresses[1] = "10.60.2.1" }, notAllowed, none},
		"wider than allowed":      {func(f *policyFixture) { destination(f).Addresses[0] = "10.60.0.0/16" }, notAllowed, none},
		"port outside":            {func(f *policyFixture) { destination(f).Ports[0] = "81" }, notAllowed, none},
		"range partly outside":    {func(f *policyFixture) { destination(f).Ports[1] = "9000-9101" }, notAllowed, none},
		"split over two entries":  {splitPair, notAllowed, none},
		"zone not on the console": {func(f *policyFixture) { f.zones = f.zones[:1] }, unifiv1alpha1.ReasonZoneNotFound, none},
		"site not listed": {
			func(f *policyFixture) { f.policy.Spec.ConsoleRef.Site = "Cabin" }, unifiv1alpha1.ReasonSiteNotFound, none,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			f := newPolicyFixture()
			tt.change(f)
			got := f.decide(t)
			if got.reason != tt.reason || got.action != tt.action {
				t.Errorf("got %s and %s, want %s and %s; message: %s", got.reason, got.action, tt.reason, tt.action, got.message)
			}
			if (got.plan != "") != (tt.action != none) {
				t.Errorf("plan = %q for action %s", got.plan, got.action)
			}
		})
	}
}

// splitPair allows the addresses in one entry and the ports in another.
func splitPair(f *policyFixture) {
	ports := *f.pair()
	ports.Destinations = []string{"10.70.0.0/24"}
	f.pair().Ports = []unifiv1alpha1.PortRange{"443"}
	pairs := &f.console.Spec.Sites[0].Allow.ZonePairs
	*pairs = append(*pairs, ports)
}

func TestDecidePolicyNoticesDrift(t *testing.T) {
	tests := map[string][]string{
		"disabled":          {`"enabled": true`, `"enabled": false`},
		"blocks":            {`"ALLOW"`, `"BLOCK"`},
		"no return traffic": {`"allowReturnTraffic": true`, `"allowReturnTraffic": false`},
		"IP version":        {`"IPV4"`, `"IPV4_AND_IPV6"`},
		"protocol":          {`"tcp"`, `"udp"`},
		"any protocol": {`, "protocolFilter": {
		"type": "NAMED_PROTOCOL", "matchOpposite": false, "protocol": {"name": "tcp"}}`, ``},
		"source zone":       {"zone-dmz", "zone-lan"},
		"destination zone":  {"zone-iot", "zone-lan"},
		"address":           {"10.60.1.5/32", "10.60.1.6/32"},
		"wider subnet":      {"10.60.0.0/25", "10.60.0.0/24"},
		"opposite address":  {`"IP_ADDRESSES", "matchOpposite": false`, `"IP_ADDRESSES", "matchOpposite": true`},
		"address list":      {`"IP_ADDRESSES"`, `"TRAFFIC_MATCHING_LIST"`},
		"port":              {`"start": 80, "stop": 80`, `"start": 81, "stop": 81`},
		"opposite port":     {`"PORTS", "matchOpposite": false`, `"PORTS", "matchOpposite": true`},
		"other filter type": {`"type": "IP_ADDRESS",`, `"type": "NETWORK",`},
		"source filter":     {`{"zoneId": "zone-dmz"}`, `{"zoneId": "zone-dmz", "trafficFilter": {"type": "MAC_ADDRESS"}}`},
		"schedule":          {`"enabled": true`, `"enabled": true, "schedule": {"mode": "EVERY_DAY"}`},
		"connection states": {`"enabled": true`, `"enabled": true, "connectionStateFilter": ["NEW"]`},
		"IPsec":             {`"enabled": true`, `"enabled": true, "ipsecFilter": "MATCH_ENCRYPTED"`},
	}
	for name, replacements := range tests {
		t.Run(name, func(t *testing.T) {
			f := newPolicyFixture()
			f.existing = []unifi.FirewallPolicy{consolePolicy(t, replacements...)}
			if got := f.decide(t); got.action != unifiv1alpha1.ActionUpdate {
				t.Errorf("action = %s, want Update", got.action)
			}
		})
	}
}

func TestDecidePolicyMatchesOtherShapes(t *testing.T) {
	f := newPolicyFixture()
	f.policy.Spec.Protocol = unifiv1alpha1.ProtocolTCPUDP
	f.policy.Spec.Source.Addresses = []unifiv1alpha1.IPv4Range{"10.50.0.5"}
	f.existing = []unifi.FirewallPolicy{consolePolicy(t,
		`"type": "NAMED_PROTOCOL", "matchOpposite": false, "protocol": {"name": "tcp"}`,
		`"type": "PRESET", "preset": {"name": "TCP_UDP"}`,
		`{"zoneId": "zone-dmz"}`,
		`{"zoneId": "zone-dmz", "trafficFilter": {"type": "IP_ADDRESS", "ipAddressFilter": {
			"type": "IP_ADDRESSES", "matchOpposite": false, "items": [{"type": "IP_ADDRESS", "value": "10.50.0.5"}]}}}`,
	)}
	if got := f.decide(t); got.action != unifiv1alpha1.ActionNone {
		t.Errorf("action = %s, want None; plan: %s", got.action, got.plan)
	}

	f.policy.Spec.Source.Addresses = nil
	if got := f.decide(t); got.action != unifiv1alpha1.ActionUpdate {
		t.Errorf("without the source addresses: action = %s, want Update", got.action)
	}
}

func TestFindStalePolicies(t *testing.T) {
	const marker = "k8s:lab/observability/scrape"
	tests := map[string]struct {
		replacements []string
		names        map[string]bool
		kept         string
		want         bool
	}{
		"no FirewallPolicy":         {want: true},
		"FirewallPolicy exists":     {names: map[string]bool{"observability/scrape": true}},
		"FirewallPolicy uses it":    {names: map[string]bool{"observability/scrape": true}, kept: "p1"},
		"FirewallPolicy uses other": {names: map[string]bool{"observability/scrape": true}, kept: "p2", want: true},
		"no marker":                 {replacements: []string{marker, "scrape"}},
		"marker of another cluster": {replacements: []string{"k8s:lab/", "k8s:lab2/"}},
		"derived policy":            {replacements: []string{"USER_DEFINED", "DERIVED"}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			var decisions []policyDecision
			if tt.kept != "" {
				decisions = []policyDecision{{
					outcome: outcome{site: "Default"}, name: marker, have: &unifi.FirewallPolicy{ID: tt.kept},
				}}
			}
			got := findStalePolicies("lab", &observation{policies: map[string][]unifi.FirewallPolicy{
				"Default": {consolePolicy(t, tt.replacements...)},
			}}, &policySet{names: tt.names}, decisions)
			if (len(got["Default"]) == 1) != tt.want {
				t.Errorf("stale = %+v, want %v", got, tt.want)
			}
		})
	}
}

func TestDecidePolicyWantsNoDuplicates(t *testing.T) {
	f := newPolicyFixture()
	f.policy.Spec.Destination.Addresses = []unifiv1alpha1.IPv4Range{"10.60.0.7/25", "10.60.0.0/25"}
	f.policy.Spec.Destination.Ports = []unifiv1alpha1.PortRange{"80", "80-80"}
	filter := f.decide(t).want.Destination.TrafficFilter
	if len(filter.IPAddressFilter.Items) != 1 || len(filter.PortFilter.Items) != 1 {
		t.Errorf("addresses = %+v, ports = %+v, want one of each", filter.IPAddressFilter.Items, filter.PortFilter.Items)
	}
}

func TestOrderPolicies(t *testing.T) {
	names := map[string]string{
		"block": "Block all", "allow": "Allow some",
		"mine": "k8s:lab/ns/a", "mine2": "k8s:lab/ns/b", "theirs": "k8s:lab2/ns/a",
	}
	tests := map[string]struct {
		before, after         []string
		wantBefore, wantAfter []string
	}{
		"none":                  {},
		"in order":              {before: []string{"block", "mine"}, wantBefore: []string{"block", "mine"}},
		"in front of a block":   {before: []string{"mine", "block", "allow"}, wantBefore: []string{"block", "allow", "mine"}},
		"keeps relative orders": {before: []string{"mine2", "allow", "mine", "block"}, wantBefore: []string{"allow", "block", "mine2", "mine"}},
		"unknown policy":        {before: []string{"mine", "new"}, wantBefore: []string{"new", "mine"}},
		"after UniFi's own": {
			before: []string{"block"}, after: []string{"allow", "mine", "theirs"},
			wantBefore: []string{"block", "mine"}, wantAfter: []string{"allow", "theirs"},
		},
		"leaves the other cluster in front": {before: []string{"block", "theirs", "mine"}, wantBefore: []string{"block", "theirs", "mine"}},
		"leaves the other cluster behind":   {before: []string{"block", "mine", "theirs"}, wantBefore: []string{"block", "mine", "theirs"}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			got := orderPolicies(unifi.PolicyOrder{BeforeSystem: tt.before, AfterSystem: tt.after}, names, "lab")
			if !slices.Equal(got.BeforeSystem, tt.wantBefore) || !slices.Equal(got.AfterSystem, tt.wantAfter) {
				t.Errorf("got %+v, want %v and %v", got, tt.wantBefore, tt.wantAfter)
			}
		})
	}
}
