package integration

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	"sigs.k8s.io/controller-runtime/pkg/client"

	unifiv1alpha1 "github.com/kashalls/unifi-policy-operator/api/v1alpha1"
)

const userOrigin = "USER_DEFINED"

// field returns the value at a path in a decoded JSON object, or nil.
func field(object map[string]any, path ...string) any {
	var value any = object
	for _, key := range path {
		fields, ok := value.(map[string]any)
		if !ok {
			return nil
		}
		value = fields[key]
	}
	return value
}

// findPolicy returns a copy of the policy with the name, or nil.
func (f *fakeConsole) findPolicy(name string) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, policy := range f.policies {
		if policy["name"] == name {
			return maps.Clone(policy)
		}
	}
	return nil
}

// changePolicy edits the policy with the name, as somebody could in the UI.
func (f *fakeConsole) changePolicy(name string, fields map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, policy := range f.policies {
		if policy["name"] == name {
			maps.Copy(policy, fields)
		}
	}
}

func (f *fakeConsole) policyNames() []any {
	f.mu.Lock()
	defer f.mu.Unlock()
	names := make([]any, 0, len(f.policies))
	for _, policy := range f.policies {
		names = append(names, policy["name"])
	}
	return names
}

func (f *fakeConsole) reversePolicies() {
	f.mu.Lock()
	defer f.mu.Unlock()
	slices.Reverse(f.policies)
}

// addPolicy adds a policy from zone-1 to zone-2 that the operator did not make.
func (f *fakeConsole) addPolicy(name, action string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextID++
	f.policies = append(f.policies, map[string]any{
		"id": "p" + strconv.Itoa(f.nextID), "name": name, "enabled": true,
		"metadata": map[string]any{"origin": userOrigin},
		"action":   map[string]any{"type": action},
		"source":   map[string]any{"zoneId": "zone-1"}, "destination": map[string]any{"zoneId": "zone-2"},
	})
}

// servePolicies answers like the official API. It puts a new policy first, which is the
// worst place, and fails the test if the operator enables one in front of the user's.
func (f *fakeConsole) servePolicies(t *testing.T, w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, policiesPath), "/")
	reply := func(status int, body any) {
		w.WriteHeader(status)
		if err := json.NewEncoder(w).Encode(body); err != nil {
			t.Error(err)
		}
	}
	var body map[string]any
	if r.Method != http.MethodGet && !f.writable.Load() {
		t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
	}
	if r.Method == http.MethodPost || r.Method == http.MethodPut {
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
	}
	if strings.Contains(fmt.Sprint(field(body, "destination", "trafficFilter", "portFilter")), refusedPort) {
		reply(http.StatusBadRequest, map[string]any{"statusCode": 400, "message": "Port is refused"})
		return
	}

	index := slices.IndexFunc(f.policies, func(policy map[string]any) bool { return policy["id"] == id })
	switch {
	case id == "ordering":
		f.serveOrder(t, reply, r, body)
	case r.Method == http.MethodGet && id == "":
		reply(http.StatusOK, map[string]any{"data": f.policies, "totalCount": len(f.policies)})
	case r.Method == http.MethodPost:
		f.nextID++
		body["id"], body["metadata"] = "p"+strconv.Itoa(f.nextID), map[string]any{"origin": userOrigin}
		f.policies = slices.Insert(f.policies, 0, body)
		f.checkEnabled(t, 0)
		reply(http.StatusCreated, body)
	case index >= 0 && r.Method == http.MethodPut:
		body["id"], body["metadata"] = id, f.policies[index]["metadata"]
		f.policies[index] = body
		f.checkEnabled(t, index)
		reply(http.StatusOK, body)
	case index >= 0 && r.Method == http.MethodDelete:
		f.policies = slices.Delete(f.policies, index, index+1)
	default:
		reply(http.StatusNotFound, map[string]any{"statusCode": 404, "message": "Not found"})
	}
}

func (f *fakeConsole) checkEnabled(t *testing.T, index int) {
	policy := f.policies[index]
	if policy["enabled"] != true {
		return
	}
	for _, later := range f.policies[index+1:] {
		if !strings.HasPrefix(fmt.Sprint(later["name"]), "k8s:") &&
			field(later, "source", "zoneId") == field(policy, "source", "zoneId") &&
			field(later, "destination", "zoneId") == field(policy, "destination", "zoneId") {
			t.Errorf("%q was enabled in front of %q", policy["name"], later["name"])
		}
	}
}

func (f *fakeConsole) serveOrder(t *testing.T, reply func(int, any), r *http.Request, body map[string]any) {
	query := r.URL.Query()
	var slots []int
	ids := []any{}
	for i, policy := range f.policies {
		if field(policy, "source", "zoneId") == query.Get("sourceFirewallZoneId") &&
			field(policy, "destination", "zoneId") == query.Get("destinationFirewallZoneId") &&
			(policy["enabled"] == true || !f.hidesDisabled.Load()) {
			slots = append(slots, i)
			ids = append(ids, policy["id"])
		}
	}
	if r.Method == http.MethodPut {
		want, _ := field(body, "orderedFirewallPolicyIds", "beforeSystemDefined").([]any)
		if len(want) != len(ids) {
			t.Errorf("order = %v, want all of %v", want, ids)
			reply(http.StatusBadRequest, map[string]any{"message": "Incomplete order"})
			return
		}
		before := slices.Clone(f.policies)
		for i, slot := range slots {
			f.policies[slot] = before[slices.IndexFunc(before, func(p map[string]any) bool { return p["id"] == want[i] })]
		}
		ids = want
	}
	reply(http.StatusOK, map[string]any{"orderedFirewallPolicyIds": map[string]any{
		"beforeSystemDefined": ids, "afterSystemDefined": []any{},
	}})
}

func newEnforcingPolicyConsole(name, url string) *unifiv1alpha1.Console {
	object := newPolicyConsole(name, url)
	object.Spec.Mode = unifiv1alpha1.ModeEnforce
	return object
}

func changeSpec(
	t *testing.T, policy *unifiv1alpha1.FirewallPolicy, change func(*unifiv1alpha1.FirewallPolicySpec),
) {
	t.Helper()
	patch := client.MergeFrom(policy.DeepCopy())
	change(&policy.Spec)
	if err := k8s.Patch(t.Context(), policy, patch); err != nil {
		t.Fatal(err)
	}
}

func TestEnforceFirewallPolicy(t *testing.T) {
	const marker = "k8s:lab/default/enforced"
	fake := newFakeConsole(t)
	fake.writable.Store(true)
	fake.addPolicy("block", "BLOCK")
	createSecret(t, goodKey)
	object := newEnforcingPolicyConsole("enforced", fake.URL)
	back := object.Spec.Sites[0].Allow.ZonePairs[0]
	back.From, back.To = back.To, back.From
	object.Spec.Sites[0].Allow.ZonePairs = append(object.Spec.Sites[0].Allow.ZonePairs, back)
	create(t, object)
	policy := newFirewallPolicy("enforced", "enforced")
	create(t, policy)
	inSync := func() *unifiv1alpha1.FirewallPolicy {
		return waitForPolicy(t, "enforced", unifiv1alpha1.ConditionProgrammed, unifiv1alpha1.ReasonInSync)
	}

	got := inSync()
	if got.Status.PlannedAction != unifiv1alpha1.ActionNone || len(got.Finalizers) != 1 {
		t.Errorf("finalizers = %v, status = %+v", got.Finalizers, got.Status)
	}
	made := fake.findPolicy(marker)
	if made["enabled"] != true || field(made, "action", "type") != "ALLOW" {
		t.Errorf("policy = %v", made)
	}
	if names := fake.policyNames(); !slices.Equal(names, []any{"block", marker}) {
		t.Errorf("order = %v, want the user's policy first", names)
	}

	// Everything that somebody did by hand is undone, apart from the description.
	fake.changePolicy(marker, map[string]any{"enabled": false, "description": "by hand", "loggingEnabled": true})
	fake.reversePolicies()
	changeSpec(t, policy, func(s *unifiv1alpha1.FirewallPolicySpec) { s.Protocol = unifiv1alpha1.ProtocolUDP })
	inSync()
	changed := fake.findPolicy(marker)
	if changed["id"] != made["id"] || changed["enabled"] != true ||
		changed["description"] != "by hand" || changed["loggingEnabled"] != true ||
		field(changed, "ipProtocolScope", "protocolFilter", "protocol", "name") != "UDP" {
		t.Errorf("policy = %v", changed)
	}
	if names := fake.policyNames(); !slices.Equal(names, []any{"block", marker}) {
		t.Errorf("order = %v, want the user's policy first", names)
	}

	// The order alone is corrected too.
	fake.reversePolicies()
	setMode(t, "enforced", unifiv1alpha1.ModeObserve)
	setMode(t, "enforced", unifiv1alpha1.ModeEnforce)
	eventually(t, "the order is corrected", func() bool {
		return slices.Equal(fake.policyNames(), []any{"block", marker})
	})

	changeSpec(t, policy, func(s *unifiv1alpha1.FirewallPolicySpec) {
		s.Source.Zone, s.Destination.Zone = s.Destination.Zone, s.Source.Zone
	})
	inSync()
	moved := fake.findPolicy(marker)
	if moved["id"] == made["id"] || moved["enabled"] != true || field(moved, "source", "zoneId") != "zone-2" ||
		len(fake.policyNames()) != 2 {
		t.Errorf("policy = %v, want a new one between the other zones; all: %v", moved, fake.policyNames())
	}

	changeSpec(t, policy, func(s *unifiv1alpha1.FirewallPolicySpec) {
		s.Destination.Ports = []unifiv1alpha1.PortRange{"22"}
	})
	waitForPolicy(t, "enforced", unifiv1alpha1.ConditionProgrammed, unifiv1alpha1.ReasonNotAccepted)
	if left := fake.findPolicy(marker); left != nil {
		t.Errorf("policy = %v, want it removed once it is not allowed", left)
	}
	changeSpec(t, policy, func(s *unifiv1alpha1.FirewallPolicySpec) {
		s.Destination.Ports = []unifiv1alpha1.PortRange{"80"}
	})
	inSync()

	if err := k8s.Delete(t.Context(), policy); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the FirewallPolicy is gone", func() bool { return isGone(t, policy) })
	if names := fake.policyNames(); !slices.Equal(names, []any{"block"}) {
		t.Errorf("policies = %v, want only the user's", names)
	}
}

func TestPolicyDeletionWaitsForTheConsole(t *testing.T) {
	const marker = "k8s:lab/default/policy-waits"
	fake := newFakeConsole(t)
	fake.writable.Store(true)
	createSecret(t, goodKey)
	object := newEnforcingPolicyConsole("policy-waits", fake.URL)
	create(t, object)
	policy := newFirewallPolicy("policy-waits", "policy-waits")
	create(t, policy)
	waitForPolicy(t, "policy-waits", unifiv1alpha1.ConditionProgrammed, unifiv1alpha1.ReasonInSync)

	fake.down.Store(true)
	if err := k8s.Delete(t.Context(), policy); err != nil {
		t.Fatal(err)
	}
	waitForPolicy(t, "policy-waits", unifiv1alpha1.ConditionProgrammed, unifiv1alpha1.ReasonConsoleUnreachable)
	if err := k8s.Delete(t.Context(), object); err != nil {
		t.Fatal(err)
	}
	got := waitForPolicy(t, "policy-waits", unifiv1alpha1.ConditionProgrammed, unifiv1alpha1.ReasonProgrammingFailed)
	message := meta.FindStatusCondition(got.Status.Conditions, unifiv1alpha1.ConditionProgrammed).Message
	if !strings.Contains(message, `Console "policy-waits" does not exist`) {
		t.Errorf("message = %q", message)
	}

	fake.down.Store(false)
	create(t, newEnforcingPolicyConsole("policy-waits", fake.URL))
	eventually(t, "the FirewallPolicy is gone", func() bool { return isGone(t, policy) })
	if left := fake.findPolicy(marker); left != nil {
		t.Errorf("policy = %v, want it removed", left)
	}
}

func TestStalePoliciesAreRemoved(t *testing.T) {
	const orphan, other = "k8s:lab/default/stale", "k8s:lab2/default/stale"
	fake := newFakeConsole(t)
	for _, name := range []string{orphan, other, "by hand"} {
		fake.addPolicy(name, "ALLOW")
	}
	createSecret(t, goodKey)
	create(t, newPolicyConsole("removes-stale", fake.URL))
	waitForReady(t, "removes-stale", unifiv1alpha1.ReasonResolved)

	fake.writable.Store(true)
	setMode(t, "removes-stale", unifiv1alpha1.ModeEnforce)
	eventually(t, "the stale policy is removed", func() bool { return fake.findPolicy(orphan) == nil })
	if names := fake.policyNames(); !slices.Equal(names, []any{other, "by hand"}) {
		t.Errorf("policies = %v, want the others kept", names)
	}
	eventually(t, "the status is updated", func() bool {
		return len(waitForReady(t, "removes-stale", unifiv1alpha1.ReasonResolved).Status.Sites[0].StalePolicies) == 0
	})
}

func TestObserveLeavesTheFirewallPolicy(t *testing.T) {
	const marker = "k8s:lab/default/policy-paused"
	fake := newFakeConsole(t)
	fake.writable.Store(true)
	createSecret(t, goodKey)
	create(t, newEnforcingPolicyConsole("policy-paused", fake.URL))
	policy := newFirewallPolicy("policy-paused", "policy-paused")
	create(t, policy)
	waitForPolicy(t, "policy-paused", unifiv1alpha1.ConditionProgrammed, unifiv1alpha1.ReasonInSync)

	setMode(t, "policy-paused", unifiv1alpha1.ModeObserve)
	waitForReady(t, "policy-paused", unifiv1alpha1.ReasonResolved)
	fake.writable.Store(false)
	if err := k8s.Delete(t.Context(), policy); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the FirewallPolicy is gone", func() bool { return isGone(t, policy) })
	eventually(t, "the policy is reported", func() bool {
		stale := waitForReady(t, "policy-paused", unifiv1alpha1.ReasonResolved).Status.Sites[0].StalePolicies
		return len(stale) == 1 && stale[0].Name == marker
	})
}

func TestRefusedPolicyDoesNotStopOthers(t *testing.T) {
	fake := newFakeConsole(t)
	fake.writable.Store(true)
	createSecret(t, goodKey)
	object := newEnforcingPolicyConsole("policy-refusing", fake.URL)
	object.Spec.Sites[0].Allow.ZonePairs[0].Ports = []unifiv1alpha1.PortRange{"80", refusedPort}
	create(t, object)
	refused := newFirewallPolicy("policy-refused", "policy-refusing")
	refused.Spec.Destination.Ports = []unifiv1alpha1.PortRange{refusedPort}
	create(t, refused)
	create(t, newFirewallPolicy("policy-works", "policy-refusing"))

	got := waitForPolicy(t, "policy-refused", unifiv1alpha1.ConditionProgrammed, unifiv1alpha1.ReasonProgrammingFailed)
	message := meta.FindStatusCondition(got.Status.Conditions, unifiv1alpha1.ConditionProgrammed).Message
	if !strings.Contains(message, "Port is refused") || got.Status.PlannedAction != unifiv1alpha1.ActionCreate {
		t.Errorf("status = %+v", got.Status)
	}
	waitForPolicy(t, "policy-works", unifiv1alpha1.ConditionProgrammed, unifiv1alpha1.ReasonInSync)
}

// It is not known whether UniFi lists disabled policies in the order. If it does not, the
// operator cannot tell where a policy would end up, and must not enable it.
func TestPolicyMissingFromTheOrderStaysDisabled(t *testing.T) {
	fake := newFakeConsole(t)
	fake.writable.Store(true)
	fake.hidesDisabled.Store(true)
	fake.addPolicy("block", "BLOCK")
	createSecret(t, goodKey)
	create(t, newEnforcingPolicyConsole("policy-hidden", fake.URL))
	create(t, newFirewallPolicy("policy-hidden", "policy-hidden"))

	waitForPolicy(t, "policy-hidden", unifiv1alpha1.ConditionProgrammed, unifiv1alpha1.ReasonProgrammingFailed)
	if made := fake.findPolicy("k8s:lab/default/policy-hidden"); made == nil || made["enabled"] != false {
		t.Errorf("policy = %v, want it disabled", made)
	}
}
