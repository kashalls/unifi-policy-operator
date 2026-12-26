package integration

import (
	"context"
	"strings"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"sigs.k8s.io/controller-runtime/pkg/client"

	unifiv1alpha1 "github.com/kashalls/unifi-policy-operator/api/v1alpha1"
)

func eventually(t *testing.T, what string, check func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if check() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out: %s", what)
}

func isGone(t *testing.T, object client.Object) bool {
	t.Helper()
	found, ok := object.DeepCopyObject().(client.Object)
	if !ok {
		t.Fatalf("%T is not an object", object)
	}
	// The context of a test is already canceled during its cleanup.
	err := k8s.Get(context.Background(), client.ObjectKeyFromObject(object), found)
	if client.IgnoreNotFound(err) != nil {
		t.Fatal(err)
	}
	return apierrors.IsNotFound(err)
}

func newEnforcingConsole(name, url string) *unifiv1alpha1.Console {
	object := newForwardingConsole(name, url)
	object.Spec.Mode = unifiv1alpha1.ModeEnforce
	return object
}

// setMode changes the mode, which also triggers a pass.
func setMode(t *testing.T, name string, mode unifiv1alpha1.Mode) {
	t.Helper()
	var object unifiv1alpha1.Console
	if err := k8s.Get(t.Context(), client.ObjectKey{Name: name}, &object); err != nil {
		t.Fatal(err)
	}
	patch := client.MergeFrom(object.DeepCopy())
	object.Spec.Mode = mode
	if err := k8s.Patch(t.Context(), &object, patch); err != nil {
		t.Fatal(err)
	}
}

func deleteForward(t *testing.T, forward *unifiv1alpha1.PortForward) {
	t.Helper()
	if err := k8s.Delete(t.Context(), forward); err != nil {
		t.Fatal(err)
	}
}

func TestEnforceFollowsTheService(t *testing.T) {
	const marker = "k8s:lab/default/enforce"
	fake := newFakeConsole(t)
	fake.writable.Store(true)
	createSecret(t, goodKey)
	service := createLoadBalancer(t, "enforce", "10.50.0.30")
	create(t, newEnforcingConsole("enforce", fake.URL))
	forward := newPortForward("enforce", "enforce", 25580)
	create(t, forward)

	got := waitForForward(t, "enforce", unifiv1alpha1.ConditionProgrammed, unifiv1alpha1.ReasonInSync)
	if got.Status.PlannedAction != unifiv1alpha1.ActionNone || len(got.Finalizers) != 1 {
		t.Errorf("finalizers = %v, status = %+v", got.Finalizers, got.Status)
	}
	if made := fake.find(marker); made["fwd"] != "10.50.0.30" || made["dst_port"] != "25580" || made["enabled"] != true {
		t.Errorf("forward = %v", made)
	}

	// A source restriction that somebody added by hand has to survive the update.
	fake.change(marker, map[string]any{"src_limiting_enabled": true})
	service.Status.LoadBalancer.Ingress[0].IP = "10.50.0.31"
	if err := k8s.Status().Update(t.Context(), service); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the forward follows the new IP", func() bool { return fake.find(marker)["fwd"] == "10.50.0.31" })
	if fake.find(marker)["src_limiting_enabled"] != true {
		t.Errorf("forward = %v, want the other fields kept", fake.find(marker))
	}

	if err := k8s.Delete(t.Context(), service); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the forward is removed with its Service", func() bool { return fake.find(marker) == nil })
	waitForForward(t, "enforce", unifiv1alpha1.ConditionAccepted, unifiv1alpha1.ReasonTargetNotFound)

	createLoadBalancer(t, "enforce", "10.50.0.32")
	eventually(t, "the forward returns with its Service", func() bool { return fake.find(marker)["fwd"] == "10.50.0.32" })

	deleteForward(t, forward)
	eventually(t, "the PortForward is gone", func() bool { return isGone(t, forward) })
	if left := fake.find(marker); left != nil {
		t.Errorf("forward = %v, want it removed before the PortForward", left)
	}
	for _, name := range []string{"live", "stale", "elsewhere"} {
		if fake.find(name) == nil {
			t.Errorf("forward %q was removed, but the operator does not own it", name)
		}
	}
}

func TestDeletionWaitsForTheConsole(t *testing.T) {
	const marker = "k8s:lab/default/waits"
	fake := newFakeConsole(t)
	fake.writable.Store(true)
	createSecret(t, goodKey)
	createLoadBalancer(t, "waits", "10.50.0.33")
	object := newEnforcingConsole("waits", fake.URL)
	create(t, object)
	forward := newPortForward("waits", "waits", 25581)
	create(t, forward)
	waitForForward(t, "waits", unifiv1alpha1.ConditionProgrammed, unifiv1alpha1.ReasonInSync)

	fake.down.Store(true)
	deleteForward(t, forward)
	waitForForward(t, "waits", unifiv1alpha1.ConditionProgrammed, unifiv1alpha1.ReasonConsoleUnreachable)

	// Without its Console, nothing can remove the forward, so it keeps waiting.
	if err := k8s.Delete(t.Context(), object); err != nil {
		t.Fatal(err)
	}
	got := waitForForward(t, "waits", unifiv1alpha1.ConditionProgrammed, unifiv1alpha1.ReasonProgrammingFailed)
	message := meta.FindStatusCondition(got.Status.Conditions, unifiv1alpha1.ConditionProgrammed).Message
	if !strings.Contains(message, `Console "waits" does not exist`) {
		t.Errorf("message = %q", message)
	}

	fake.down.Store(false)
	create(t, newEnforcingConsole("waits", fake.URL))
	eventually(t, "the PortForward is gone", func() bool { return isGone(t, forward) })
	if left := fake.find(marker); left != nil {
		t.Errorf("forward = %v, want it removed", left)
	}
}

func TestLeftoversAreReportedThenRemoved(t *testing.T) {
	const orphan, other = "k8s:lab/default/orphan", "k8s:lab2/default/orphan"
	fake := newFakeConsole(t)
	createSecret(t, goodKey)
	for port, name := range map[string]string{"25582": orphan, "25583": other} {
		fake.add(map[string]any{
			"name": name, "enabled": true, "proto": "tcp", "dst_port": port,
			"fwd": "192.168.9.9", "fwd_port": port, "pfwd_interface": "wan",
		})
	}
	object := newForwardingConsole("leftovers", fake.URL)
	create(t, object)
	got := waitForReady(t, "leftovers", unifiv1alpha1.ReasonResolved)
	message := meta.FindStatusCondition(got.Status.Conditions, unifiv1alpha1.ConditionStaleForwards).Message
	if !strings.Contains(message, orphan) || strings.Contains(message, other) {
		t.Errorf("message = %q, want only this cluster's leftover", message)
	}

	fake.writable.Store(true)
	setMode(t, "leftovers", unifiv1alpha1.ModeEnforce)
	eventually(t, "the leftover is removed", func() bool { return fake.find(orphan) == nil })
	if fake.find(other) == nil {
		t.Error("the forward of another cluster was removed")
	}
}

func TestObserveStopsWrites(t *testing.T) {
	const marker = "k8s:lab/default/paused"
	fake := newFakeConsole(t)
	fake.writable.Store(true)
	createSecret(t, goodKey)
	createLoadBalancer(t, "paused", "10.50.0.34")
	create(t, newEnforcingConsole("paused", fake.URL))
	forward := newPortForward("paused", "paused", 25584)
	create(t, forward)
	waitForForward(t, "paused", unifiv1alpha1.ConditionProgrammed, unifiv1alpha1.ReasonInSync)

	setMode(t, "paused", unifiv1alpha1.ModeObserve)
	waitForReady(t, "paused", unifiv1alpha1.ReasonResolved)
	fake.writable.Store(false)
	deleteForward(t, forward)
	eventually(t, "the PortForward is gone", func() bool { return isGone(t, forward) })
	if fake.find(marker) == nil {
		t.Error("the forward was removed in Observe mode")
	}
	eventually(t, "the leftover is reported", func() bool {
		got := waitForReady(t, "paused", unifiv1alpha1.ReasonResolved)
		stale := meta.FindStatusCondition(got.Status.Conditions, unifiv1alpha1.ConditionStaleForwards)
		return strings.Contains(stale.Message, marker)
	})
}

func TestRefusedChangeDoesNotStopOthers(t *testing.T) {
	fake := newFakeConsole(t)
	fake.writable.Store(true)
	createSecret(t, goodKey)
	createLoadBalancer(t, "refused", "10.50.0.35")
	createLoadBalancer(t, "works", "10.50.0.36")
	create(t, newEnforcingConsole("refusing", fake.URL))
	create(t, newPortForward("refused", "refusing", 25999))
	create(t, newPortForward("works", "refusing", 25585))

	got := waitForForward(t, "refused", unifiv1alpha1.ConditionProgrammed, unifiv1alpha1.ReasonProgrammingFailed)
	programmed := meta.FindStatusCondition(got.Status.Conditions, unifiv1alpha1.ConditionProgrammed)
	if !strings.Contains(programmed.Message, "api.err.Refused") || got.Status.PlannedAction != unifiv1alpha1.ActionCreate {
		t.Errorf("status = %+v", got.Status)
	}
	waitForForward(t, "works", unifiv1alpha1.ConditionProgrammed, unifiv1alpha1.ReasonInSync)
}
