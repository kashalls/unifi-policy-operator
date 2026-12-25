package console

import (
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	unifiv1alpha1 "github.com/kashalls/unifi-policy-operator/api/v1alpha1"
	"github.com/kashalls/unifi-policy-operator/internal/unifi"
)

// planFixture is a request that is accepted unless a test changes something.
type planFixture struct {
	console  *unifiv1alpha1.Console
	existing []unifi.PortForward
	requests []request
}

func newRequest(name string) request {
	return request{
		forward: &unifiv1alpha1.PortForward{
			ObjectMeta: metav1.ObjectMeta{Namespace: "games", Name: name, CreationTimestamp: metav1.Unix(1000, 0)},
			Spec: unifiv1alpha1.PortForwardSpec{
				ConsoleRef: unifiv1alpha1.ConsoleReference{Name: "home"},
				Protocol:   unifiv1alpha1.ProtocolTCP,
				Port:       25565,
				TargetRef:  &unifiv1alpha1.ServiceReference{Name: "minecraft", Port: 25566},
			},
		},
		namespaceLabels: map[string]string{"forwards": "yes"},
		service: &corev1.Service{
			Spec: corev1.ServiceSpec{
				Type:  corev1.ServiceTypeLoadBalancer,
				Ports: []corev1.ServicePort{{Port: 25566, Protocol: corev1.ProtocolTCP}},
			},
			Status: corev1.ServiceStatus{LoadBalancer: corev1.LoadBalancerStatus{
				Ingress: []corev1.LoadBalancerIngress{{IP: "fd00::10"}, {IP: "10.50.0.10"}},
			}},
		},
	}
}

func newPlanFixture() *planFixture {
	return &planFixture{
		console: &unifiv1alpha1.Console{
			ObjectMeta: metav1.ObjectMeta{Name: "home"},
			Spec: unifiv1alpha1.ConsoleSpec{ClusterID: "lab", Sites: []unifiv1alpha1.Site{{
				Name: "Default",
				Allow: unifiv1alpha1.Allow{
					Namespaces: &metav1.LabelSelector{MatchLabels: map[string]string{"forwards": "yes"}},
					PortForwards: unifiv1alpha1.PortForwardAllow{
						Targets:       []string{"10.50.0.0/24"},
						Ports:         []unifiv1alpha1.PortRange{"443", "25000-26000"},
						ReservedPorts: []unifiv1alpha1.PortRange{"25900"},
					},
				},
			}}},
		},
		requests: []request{newRequest("minecraft")},
	}
}

func (f *planFixture) plan(t *testing.T) []decision {
	t.Helper()
	sortRequests(f.requests)
	decisions, err := plan(f.console, &observation{
		sites:    []unifiv1alpha1.SiteStatus{{Name: "Default"}},
		forwards: map[string][]unifi.PortForward{"Default": f.existing},
	}, f.requests)
	if err != nil {
		t.Fatal(err)
	}
	return decisions
}

func ownedForward() unifi.PortForward {
	return unifi.PortForward{
		ID: "f1", Name: "k8s:lab/games/minecraft", Enabled: true, Protocol: "tcp", Port: "25565",
		TargetAddress: "10.50.0.10", TargetPort: "25566", Interface: "wan",
	}
}

func TestPlan(t *testing.T) {
	foreign := func(name, protocol, port string) unifi.PortForward {
		return unifi.PortForward{Name: name, Protocol: protocol, Port: port, Interface: "wan"}
	}
	allow := func(f *planFixture) *unifiv1alpha1.Allow { return &f.console.Spec.Sites[0].Allow }
	spec := func(f *planFixture) *unifiv1alpha1.PortForwardSpec { return &f.requests[0].forward.Spec }

	tests := map[string]struct {
		change func(*planFixture)
		reason string
		action unifiv1alpha1.PlannedAction
	}{
		"nothing on the console yet": {
			change: func(*planFixture) {},
			reason: unifiv1alpha1.ReasonAccepted, action: unifiv1alpha1.ActionCreate,
		},
		"already in sync": {
			change: func(f *planFixture) { f.existing = []unifi.PortForward{ownedForward()} },
			reason: unifiv1alpha1.ReasonAccepted, action: unifiv1alpha1.ActionNone,
		},
		"Service IP changed": {
			change: func(f *planFixture) {
				f.existing = []unifi.PortForward{ownedForward()}
				f.requests[0].service.Status.LoadBalancer.Ingress[1].IP = "10.50.0.11"
			},
			reason: unifiv1alpha1.ReasonAccepted, action: unifiv1alpha1.ActionUpdate,
		},
		"moved to another WAN by hand": {
			change: func(f *planFixture) {
				f.existing = []unifi.PortForward{ownedForward()}
				f.existing[0].Interface = "wan2"
			},
			reason: unifiv1alpha1.ReasonAccepted, action: unifiv1alpha1.ActionUpdate,
		},
		"Service deleted": {
			change: func(f *planFixture) {
				f.existing = []unifi.PortForward{ownedForward()}
				f.requests[0].service = nil
			},
			reason: unifiv1alpha1.ReasonTargetNotFound, action: unifiv1alpha1.ActionDelete,
		},
		"Service without an address": {
			change: func(f *planFixture) { f.requests[0].service.Status = corev1.ServiceStatus{} },
			reason: unifiv1alpha1.ReasonTargetNotFound, action: unifiv1alpha1.ActionNone,
		},
		"Service is not a LoadBalancer": {
			change: func(f *planFixture) { f.requests[0].service.Spec.Type = corev1.ServiceTypeClusterIP },
			reason: unifiv1alpha1.ReasonTargetNotFound, action: unifiv1alpha1.ActionNone,
		},
		"Service port has another protocol": {
			change: func(f *planFixture) { spec(f).Protocol = unifiv1alpha1.ProtocolTCPUDP },
			reason: unifiv1alpha1.ReasonTargetNotFound, action: unifiv1alpha1.ActionNone,
		},
		"namespace not selected": {
			change: func(f *planFixture) { f.requests[0].namespaceLabels = nil },
			reason: unifiv1alpha1.ReasonNotAllowed, action: unifiv1alpha1.ActionNone,
		},
		"no namespaces selector": {
			change: func(f *planFixture) { allow(f).Namespaces = nil },
			reason: unifiv1alpha1.ReasonNotAllowed, action: unifiv1alpha1.ActionNone,
		},
		"empty namespaces selector": {
			change: func(f *planFixture) {
				allow(f).Namespaces = &metav1.LabelSelector{}
				f.requests[0].namespaceLabels = nil
			},
			reason: unifiv1alpha1.ReasonAccepted, action: unifiv1alpha1.ActionCreate,
		},
		"invalid namespaces selector": {
			change: func(f *planFixture) {
				allow(f).Namespaces.MatchExpressions = []metav1.LabelSelectorRequirement{{Key: "a", Operator: "Nope"}}
			},
			reason: unifiv1alpha1.ReasonNotAllowed, action: unifiv1alpha1.ActionNone,
		},
		"port not allowed": {
			change: func(f *planFixture) { spec(f).Port = 22 },
			reason: unifiv1alpha1.ReasonNotAllowed, action: unifiv1alpha1.ActionNone,
		},
		"reserved port": {
			change: func(f *planFixture) { spec(f).Port = 25900 },
			reason: unifiv1alpha1.ReasonNotAllowed, action: unifiv1alpha1.ActionNone,
		},
		"targets emptied after the forward was made": {
			change: func(f *planFixture) {
				f.existing = []unifi.PortForward{ownedForward()}
				allow(f).PortForwards.Targets = nil
			},
			reason: unifiv1alpha1.ReasonNotAllowed, action: unifiv1alpha1.ActionDelete,
		},
		"fixed address outside the targets": {
			change: func(f *planFixture) {
				spec(f).TargetRef = nil
				spec(f).Target = &unifiv1alpha1.AddressTarget{Address: "192.168.1.5", Port: 22}
			},
			reason: unifiv1alpha1.ReasonNotAllowed, action: unifiv1alpha1.ActionNone,
		},
		"site not listed": {
			change: func(f *planFixture) { spec(f).ConsoleRef.Site = "Cabin" },
			reason: unifiv1alpha1.ReasonSiteNotFound, action: unifiv1alpha1.ActionNone,
		},
		"site left out when there are two": {
			change: func(f *planFixture) {
				f.console.Spec.Sites = append(f.console.Spec.Sites, unifiv1alpha1.Site{Name: "Cabin"})
			},
			reason: unifiv1alpha1.ReasonSiteNotFound, action: unifiv1alpha1.ActionNone,
		},
		"port in a range forwarded by hand": {
			change: func(f *planFixture) {
				f.existing = []unifi.PortForward{foreign("mine", "tcp_udp", "80,25500-25600")}
			},
			reason: unifiv1alpha1.ReasonConflict, action: unifiv1alpha1.ActionNone,
		},
		"port held by another cluster": {
			change: func(f *planFixture) {
				f.existing = []unifi.PortForward{foreign("k8s:lab2/games/minecraft", "tcp", "25565")}
			},
			reason: unifiv1alpha1.ReasonConflict, action: unifiv1alpha1.ActionNone,
		},
		"same port on the other protocol": {
			change: func(f *planFixture) { f.existing = []unifi.PortForward{foreign("mine", "udp", "25565")} },
			reason: unifiv1alpha1.ReasonAccepted, action: unifiv1alpha1.ActionCreate,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			f := newPlanFixture()
			tt.change(f)
			got := f.plan(t)[0]
			if got.reason != tt.reason || got.action != tt.action {
				t.Errorf("got %s/%s (%s), want %s/%s", got.reason, got.action, got.message, tt.reason, tt.action)
			}
			if (got.plan == "") != (got.action == unifiv1alpha1.ActionNone) {
				t.Errorf("action %s has plan %q", got.action, got.plan)
			}
		})
	}
}

func TestPlanOldestRequestWins(t *testing.T) {
	f := newPlanFixture()
	older := newRequest("older")
	older.forward.CreationTimestamp = metav1.NewTime(time.Unix(500, 0))
	// It keeps the port even while its Service is gone.
	older.service = nil
	f.requests = append(f.requests, older)

	got := f.plan(t)
	if got[0].reason != unifiv1alpha1.ReasonTargetNotFound || got[1].reason != unifiv1alpha1.ReasonConflict {
		t.Fatalf("reasons = %s, %s", got[0].reason, got[1].reason)
	}
	if !strings.Contains(got[1].message, "games/older") {
		t.Errorf("message %q does not name the holder", got[1].message)
	}
}

func TestPlanDisallowedRequestDoesNotHoldThePort(t *testing.T) {
	f := newPlanFixture()
	older := newRequest("older")
	older.forward.CreationTimestamp = metav1.NewTime(time.Unix(500, 0))
	older.namespaceLabels = nil
	f.requests = append(f.requests, older)

	if got := f.plan(t); got[1].reason != unifiv1alpha1.ReasonAccepted {
		t.Errorf("reason = %s (%s), want Accepted", got[1].reason, got[1].message)
	}
}
