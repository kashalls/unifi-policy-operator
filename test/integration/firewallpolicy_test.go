package integration

import (
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	unifiv1alpha1 "github.com/kashalls/unifi-policy-operator/api/v1alpha1"
)

func newFirewallPolicy(name, consoleName string) *unifiv1alpha1.FirewallPolicy {
	return &unifiv1alpha1.FirewallPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
		Spec: unifiv1alpha1.FirewallPolicySpec{
			ConsoleRef: unifiv1alpha1.ConsoleReference{Name: consoleName},
			Source:     unifiv1alpha1.PolicySource{Zone: "Dmz"},
			Destination: unifiv1alpha1.PolicyDestination{
				Zone: "IoT", Addresses: []unifiv1alpha1.IPv4Range{"10.60.0.0/24"}, Ports: []unifiv1alpha1.PortRange{"80"},
			},
		},
	}
}

func newPolicyConsole(name, url string) *unifiv1alpha1.Console {
	object := newConsole(name, url)
	allow := &object.Spec.Sites[0].Allow
	allow.Namespaces = &metav1.LabelSelector{MatchLabels: map[string]string{corev1.LabelMetadataName: "default"}}
	allow.ZonePairs[0].Destinations = []string{"10.60.0.0/16"}
	allow.ZonePairs[0].Ports = []unifiv1alpha1.PortRange{"80"}
	return object
}

// waitForPolicy waits until the condition has the reason.
func waitForPolicy(t *testing.T, name, condition, reason string) *unifiv1alpha1.FirewallPolicy {
	t.Helper()
	var got unifiv1alpha1.FirewallPolicy
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if err := k8s.Get(t.Context(), client.ObjectKey{Namespace: "default", Name: name}, &got); err != nil {
			t.Fatal(err)
		}
		found := meta.FindStatusCondition(got.Status.Conditions, condition)
		if found != nil && found.Reason == reason && found.ObservedGeneration == got.Generation {
			return &got
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("%s never got reason %q; status: %+v", condition, reason, got.Status)
	return nil
}

// The fake console fails the test on any write to a firewall policy.
func TestFirewallPolicyOnlyReportsInEnforceMode(t *testing.T) {
	fake := newFakeConsole(t)
	fake.writable.Store(true)
	createSecret(t, goodKey)
	create(t, newFirewallPolicy("reports", "reports"))
	waitForPolicy(t, "reports", unifiv1alpha1.ConditionAccepted, unifiv1alpha1.ReasonConsoleNotFound)

	object := newPolicyConsole("reports", fake.URL)
	object.Spec.Mode = unifiv1alpha1.ModeEnforce
	create(t, object)
	got := waitForPolicy(t, "reports", unifiv1alpha1.ConditionProgrammed, unifiv1alpha1.ReasonObserveOnly)
	if got.Spec.Action != unifiv1alpha1.PolicyActionAllow || got.Spec.Protocol != unifiv1alpha1.ProtocolTCP ||
		got.Status.Site != "Default" || got.Status.PlannedAction != unifiv1alpha1.ActionCreate ||
		!meta.IsStatusConditionTrue(got.Status.Conditions, unifiv1alpha1.ConditionAccepted) {
		t.Errorf("spec = %+v, status = %+v", got.Spec, got.Status)
	}
	message := meta.FindStatusCondition(got.Status.Conditions, unifiv1alpha1.ConditionProgrammed).Message
	if !strings.Contains(message, `"k8s:lab/default/reports"`) {
		t.Errorf("message = %q", message)
	}

	patch := client.MergeFrom(got.DeepCopy())
	got.Spec.Destination.Ports = []unifiv1alpha1.PortRange{"22"}
	if err := k8s.Patch(t.Context(), got, patch); err != nil {
		t.Fatal(err)
	}
	got = waitForPolicy(t, "reports", unifiv1alpha1.ConditionAccepted, unifiv1alpha1.ReasonNotAllowed)
	if got.Status.PlannedAction != unifiv1alpha1.ActionNone {
		t.Errorf("status = %+v", got.Status)
	}
	if err := k8s.Delete(t.Context(), got); err != nil {
		t.Fatal(err)
	}
	if err := k8s.Get(t.Context(), client.ObjectKeyFromObject(got), got); !apierrors.IsNotFound(err) {
		t.Errorf("err = %v, want the policy gone at once", err)
	}
}

func TestFirewallPolicyInSyncThenUnreachable(t *testing.T) {
	fake := newFakeConsole(t)
	fake.policies = []map[string]any{{
		"id": "p1", "name": "k8s:lab/default/synced", "enabled": true,
		"metadata": map[string]any{"origin": "USER_DEFINED"},
		"action":   map[string]any{"type": "ALLOW", "allowReturnTraffic": true},
		"ipProtocolScope": map[string]any{"ipVersion": "IPV4", "protocolFilter": map[string]any{
			"type": "NAMED_PROTOCOL", "matchOpposite": false, "protocol": map[string]any{"name": "tcp"},
		}},
		"source": map[string]any{"zoneId": "zone-1"},
		"destination": map[string]any{"zoneId": "zone-2", "trafficFilter": map[string]any{
			"type": "IP_ADDRESS",
			"ipAddressFilter": map[string]any{"type": "IP_ADDRESSES", "matchOpposite": false, "items": []any{
				map[string]any{"type": "SUBNET", "value": "10.60.0.0/24"},
			}},
			"portFilter": map[string]any{"type": "PORTS", "matchOpposite": false, "items": []any{
				map[string]any{"type": "PORT_NUMBER", "value": 80},
			}},
		}},
	}}
	createSecret(t, goodKey)
	create(t, newPolicyConsole("synced", fake.URL))
	create(t, newFirewallPolicy("synced", "synced"))
	waitForPolicy(t, "synced", unifiv1alpha1.ConditionProgrammed, unifiv1alpha1.ReasonInSync)

	fake.down.Store(true)
	reconcileNow(t, "synced", "lab2")
	got := waitForPolicy(t, "synced", unifiv1alpha1.ConditionProgrammed, unifiv1alpha1.ReasonConsoleUnreachable)
	if !meta.IsStatusConditionTrue(got.Status.Conditions, unifiv1alpha1.ConditionAccepted) {
		t.Errorf("status = %+v, want the last decision", got.Status)
	}
}

func TestConsoleReportsStalePolicies(t *testing.T) {
	const orphan, other = "k8s:lab/default/orphan", "k8s:lab2/default/orphan"
	fake := newFakeConsole(t)
	for id, name := range map[string]string{"p1": orphan, "p2": other, "p3": "by hand"} {
		fake.policies = append(fake.policies, map[string]any{
			"id": id, "name": name, "enabled": true, "metadata": map[string]any{"origin": "USER_DEFINED"},
		})
	}
	createSecret(t, goodKey)
	create(t, newPolicyConsole("stale-policies", fake.URL))

	got := waitForReady(t, "stale-policies", unifiv1alpha1.ReasonResolved)
	stale := got.Status.Sites[0].StalePolicies
	if len(stale) != 1 || stale[0].Name != orphan || stale[0].ID != "p1" || !stale[0].Enabled {
		t.Errorf("stalePolicies = %+v, want only this cluster's", stale)
	}
	condition := meta.FindStatusCondition(got.Status.Conditions, unifiv1alpha1.ConditionStalePolicies)
	if condition.Status != metav1.ConditionTrue || !strings.Contains(condition.Message, orphan) {
		t.Errorf("condition = %+v", condition)
	}
}

// Consoles without zone-based firewalls must keep working for port forwards.
func TestPoliciesAreNotReadWithoutZonePairs(t *testing.T) {
	fake := newFakeConsole(t)
	fake.noPolicies.Store(true)
	createSecret(t, goodKey)
	object := newConsole("no-zone-pairs", fake.URL)
	object.Spec.Sites[0].Allow.ZonePairs = nil
	create(t, object)

	got := waitForReady(t, "no-zone-pairs", unifiv1alpha1.ReasonResolved)
	condition := meta.FindStatusCondition(got.Status.Conditions, unifiv1alpha1.ConditionStalePolicies)
	if condition.Status != metav1.ConditionUnknown || condition.Reason != unifiv1alpha1.ReasonNotChecked {
		t.Errorf("condition = %+v, want it to say that nothing was checked", condition)
	}
}

func TestFirewallPolicyValidation(t *testing.T) {
	source := func(address unifiv1alpha1.IPv4Range) func(*unifiv1alpha1.FirewallPolicySpec) {
		return func(s *unifiv1alpha1.FirewallPolicySpec) { s.Source.Addresses = []unifiv1alpha1.IPv4Range{address} }
	}
	tests := map[string]func(*unifiv1alpha1.FirewallPolicySpec){
		"block":               func(s *unifiv1alpha1.FirewallPolicySpec) { s.Action = "Block" },
		"bad protocol":        func(s *unifiv1alpha1.FirewallPolicySpec) { s.Protocol = "ICMP" },
		"no source zone":      func(s *unifiv1alpha1.FirewallPolicySpec) { s.Source.Zone = "" },
		"no addresses":        func(s *unifiv1alpha1.FirewallPolicySpec) { s.Destination.Addresses = nil },
		"no ports":            func(s *unifiv1alpha1.FirewallPolicySpec) { s.Destination.Ports = nil },
		"IPv6 address":        func(s *unifiv1alpha1.FirewallPolicySpec) { s.Destination.Addresses[0] = "fd00::1" },
		"IPv6 CIDR":           func(s *unifiv1alpha1.FirewallPolicySpec) { s.Destination.Addresses[0] = "fd00::/64" },
		"host name":           func(s *unifiv1alpha1.FirewallPolicySpec) { s.Destination.Addresses[0] = "printer" },
		"bad source address":  source("10.0.0.0/33"),
		"empty source filter": source(""),
		"bad port":            func(s *unifiv1alpha1.FirewallPolicySpec) { s.Destination.Ports[0] = "65536" },
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			object := newFirewallPolicy("invalid", "none")
			change(&object.Spec)
			if err := k8s.Create(t.Context(), object); !apierrors.IsInvalid(err) {
				t.Errorf("err = %v, want Invalid", err)
				_ = k8s.Delete(t.Context(), object) // Only exists if the assertion failed.
			}
		})
	}
}
