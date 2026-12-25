package integration

import (
	"context"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	unifiv1alpha1 "github.com/kashalls/unifi-policy-operator/api/v1alpha1"
)

func newPortForward(name, consoleName string, port int32) *unifiv1alpha1.PortForward {
	return &unifiv1alpha1.PortForward{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
		Spec: unifiv1alpha1.PortForwardSpec{
			ConsoleRef: unifiv1alpha1.ConsoleReference{Name: consoleName},
			Port:       port,
			TargetRef:  &unifiv1alpha1.ServiceReference{Name: name, Port: 25565},
		},
	}
}

func newForwardingConsole(name, url string) *unifiv1alpha1.Console {
	object := newConsole(name, url)
	allow := &object.Spec.Sites[0].Allow
	allow.Namespaces = &metav1.LabelSelector{MatchLabels: map[string]string{corev1.LabelMetadataName: "default"}}
	allow.PortForwards.Ports = []unifiv1alpha1.PortRange{"25000-26000"}
	return object
}

// waitForForward waits until the condition has the reason.
func waitForForward(t *testing.T, name, condition, reason string) *unifiv1alpha1.PortForward {
	t.Helper()
	var got unifiv1alpha1.PortForward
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

func TestPortForwardFollowsItsService(t *testing.T) {
	fake := newFakeConsole(t)
	createSecret(t, goodKey)
	create(t, newPortForward("follows", "follows", 25570))
	waitForForward(t, "follows", unifiv1alpha1.ConditionAccepted, unifiv1alpha1.ReasonConsoleNotFound)

	create(t, newForwardingConsole("follows", fake.URL))
	waitForForward(t, "follows", unifiv1alpha1.ConditionAccepted, unifiv1alpha1.ReasonTargetNotFound)

	service := createLoadBalancer(t, "follows", "10.50.0.20")
	got := waitForForward(t, "follows", unifiv1alpha1.ConditionAccepted, unifiv1alpha1.ReasonAccepted)
	if got.Spec.Protocol != unifiv1alpha1.ProtocolTCP || got.Status.Site != "Default" ||
		got.Status.Target != "10.50.0.20:25565" || got.Status.PlannedAction != unifiv1alpha1.ActionCreate {
		t.Errorf("spec = %+v, status = %+v", got.Spec, got.Status)
	}
	programmed := meta.FindStatusCondition(got.Status.Conditions, unifiv1alpha1.ConditionProgrammed)
	if programmed.Reason != unifiv1alpha1.ReasonObserveOnly ||
		!strings.Contains(programmed.Message, `"k8s:lab/default/follows"`) {
		t.Errorf("Programmed = %+v", programmed)
	}

	if err := k8s.Delete(t.Context(), service); err != nil {
		t.Fatal(err)
	}
	got = waitForForward(t, "follows", unifiv1alpha1.ConditionAccepted, unifiv1alpha1.ReasonTargetNotFound)
	if got.Status.PlannedAction != unifiv1alpha1.ActionNone || got.Status.Target != "" {
		t.Errorf("status = %+v", got.Status)
	}
}

func TestPortForwardConflictsWithAnExistingForward(t *testing.T) {
	fake := newFakeConsole(t)
	createSecret(t, goodKey)
	createLoadBalancer(t, "conflict", "10.50.0.21")
	create(t, newForwardingConsole("conflict", fake.URL))
	create(t, newPortForward("conflict", "conflict", 25565))
	waitForForward(t, "conflict", unifiv1alpha1.ConditionAccepted, unifiv1alpha1.ReasonConflict)
}

func TestPortForwardFollowsNamespaceLabels(t *testing.T) {
	fake := newFakeConsole(t)
	createSecret(t, goodKey)
	createLoadBalancer(t, "labels", "10.50.0.22")
	object := newForwardingConsole("labels", fake.URL)
	object.Spec.Sites[0].Allow.Namespaces.MatchLabels = map[string]string{"forwards": "yes"}
	create(t, object)
	create(t, newPortForward("labels", "labels", 25571))
	waitForForward(t, "labels", unifiv1alpha1.ConditionAccepted, unifiv1alpha1.ReasonNotAllowed)

	namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "default"}}
	labeled := namespace.DeepCopy()
	labeled.Labels = map[string]string{"forwards": "yes"}
	if err := k8s.Patch(t.Context(), labeled, client.MergeFrom(namespace)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		unlabel := client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"labels":{"forwards":null}}}`))
		if err := k8s.Patch(context.Background(), namespace, unlabel); err != nil {
			t.Error(err)
		}
	})
	waitForForward(t, "labels", unifiv1alpha1.ConditionAccepted, unifiv1alpha1.ReasonAccepted)
}

func TestPortForwardKeepsLastDecisionWhileUnreachable(t *testing.T) {
	fake := newFakeConsole(t)
	createSecret(t, goodKey)
	createLoadBalancer(t, "offline", "10.50.0.23")
	create(t, newForwardingConsole("offline", fake.URL))
	create(t, newPortForward("offline", "offline", 25572))
	waitForForward(t, "offline", unifiv1alpha1.ConditionAccepted, unifiv1alpha1.ReasonAccepted)

	fake.down.Store(true)
	reconcileNow(t, "offline", "lab2")
	got := waitForForward(t, "offline", unifiv1alpha1.ConditionProgrammed, unifiv1alpha1.ReasonConsoleUnreachable)
	if got.Status.PlannedAction != unifiv1alpha1.ActionCreate ||
		!meta.IsStatusConditionTrue(got.Status.Conditions, unifiv1alpha1.ConditionAccepted) {
		t.Errorf("status = %+v, want the last decision", got.Status)
	}
}

func TestPortForwardValidation(t *testing.T) {
	address := &unifiv1alpha1.AddressTarget{Address: "10.50.0.10", Port: 80}
	tests := map[string]func(*unifiv1alpha1.PortForwardSpec){
		"no target":    func(s *unifiv1alpha1.PortForwardSpec) { s.TargetRef = nil },
		"two targets":  func(s *unifiv1alpha1.PortForwardSpec) { s.Target = address },
		"bad protocol": func(s *unifiv1alpha1.PortForwardSpec) { s.Protocol = "SCTP" },
		"bad port":     func(s *unifiv1alpha1.PortForwardSpec) { s.Port = 65536 },
		"IPv6 target": func(s *unifiv1alpha1.PortForwardSpec) {
			s.TargetRef = nil
			s.Target = &unifiv1alpha1.AddressTarget{Address: "fd00::1", Port: 80}
		},
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			object := newPortForward("invalid", "none", 80)
			change(&object.Spec)
			if err := k8s.Create(t.Context(), object); !apierrors.IsInvalid(err) {
				t.Errorf("err = %v, want Invalid", err)
				_ = k8s.Delete(t.Context(), object) // Only exists if the assertion failed.
			}
		})
	}

	object := newPortForward("immutable", "none", 80)
	create(t, object)
	patch := client.MergeFrom(object.DeepCopy())
	object.Spec.ConsoleRef.Name = "other"
	if err := k8s.Patch(t.Context(), object, patch); !apierrors.IsInvalid(err) {
		t.Errorf("changing consoleRef: err = %v, want Invalid", err)
	}
}
