package console

import (
	"context"
	"fmt"
	"slices"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	unifiv1alpha1 "github.com/kashalls/unifi-policy-operator/api/v1alpha1"
)

// forwardSet is the PortForwards that matter to one console.
type forwardSet struct {
	active   []unifiv1alpha1.PortForward
	deleting []unifiv1alpha1.PortForward
	// names holds the namespace/name of every PortForward in the cluster, apart
	// from those in deleting. It covers other Consoles too, because two of them
	// can point at the same UniFi console.
	names map[string]bool
}

func (r *Reconciler) loadForwards(ctx context.Context, consoleName string) (*forwardSet, error) {
	var list unifiv1alpha1.PortForwardList
	if err := r.List(ctx, &list); err != nil {
		return nil, fmt.Errorf("console: listing PortForwards: %w", err)
	}
	set := &forwardSet{names: map[string]bool{}}
	for _, forward := range list.Items {
		mine := forward.Spec.ConsoleRef.Name == consoleName
		if mine && !forward.DeletionTimestamp.IsZero() {
			set.deleting = append(set.deleting, forward)
			continue
		}
		set.names[forward.Namespace+"/"+forward.Name] = true
		if mine {
			set.active = append(set.active, forward)
		}
	}
	return set, nil
}

// planForwards decides what each PortForward needs. The results are in the same order.
func (r *Reconciler) planForwards(
	ctx context.Context, console *unifiv1alpha1.Console, seen *observation, forwards []unifiv1alpha1.PortForward,
) ([]request, []decision, error) {
	requests := make([]request, 0, len(forwards))
	for i := range forwards {
		req, err := r.loadRequest(ctx, &forwards[i])
		if err != nil {
			return nil, nil, err
		}
		requests = append(requests, req)
	}
	sortRequests(requests)
	decisions, err := plan(console, seen, requests)
	return requests, decisions, err
}

// rejectForwards reports that the console of the forwards does not exist.
func (r *Reconciler) rejectForwards(ctx context.Context, name string, forwards *forwardSet) error {
	missing := consoleNotFound(name)
	for i := range forwards.active {
		if err := r.updateForward(ctx, &forwards.active[i], func(status *unifiv1alpha1.PortForwardStatus) {
			setDecision(status, forwards.active[i].Generation, decision{outcome: missing})
		}); err != nil {
			return err
		}
	}
	for i := range forwards.deleting {
		if err := r.blockDeletion(ctx, &forwards.deleting[i], missing.message); err != nil {
			return err
		}
	}
	return nil
}

func consoleNotFound(name string) outcome {
	return outcome{
		reason:  unifiv1alpha1.ReasonConsoleNotFound,
		message: fmt.Sprintf("Console %q does not exist", name),
		action:  unifiv1alpha1.ActionNone,
	}
}

// suspendForwards reports that the console could not be read. The last decision
// and its observedGeneration stay, because nothing was decided anew.
func (r *Reconciler) suspendForwards(
	ctx context.Context, set *forwardSet, reason string,
) error {
	forwards := slices.Concat(set.active, set.deleting)
	for i := range forwards {
		if err := r.updateForward(ctx, &forwards[i], func(status *unifiv1alpha1.PortForwardStatus) {
			meta.SetStatusCondition(&status.Conditions, notRead(reason, forwards[i].Generation))
		}); err != nil {
			return err
		}
	}
	return nil
}

func setDecision(status *unifiv1alpha1.PortForwardStatus, generation int64, d decision) {
	status.ObservedGeneration = generation
	status.Site = d.site
	status.Target = d.target
	status.PlannedAction = d.action
	setConditions(&status.Conditions, generation, d.outcome)
}

// setConditions sets Accepted and Programmed.
func setConditions(conditions *[]metav1.Condition, generation int64, o outcome) {
	accepted := metav1.Condition{
		Type: unifiv1alpha1.ConditionAccepted, Status: metav1.ConditionFalse,
		Reason: o.reason, Message: o.message, ObservedGeneration: generation,
	}
	programmed := metav1.Condition{
		Type: unifiv1alpha1.ConditionProgrammed, Status: metav1.ConditionFalse, ObservedGeneration: generation,
	}
	if o.reason == unifiv1alpha1.ReasonAccepted {
		accepted.Status = metav1.ConditionTrue
	}
	switch {
	case o.err != nil:
		programmed.Reason, programmed.Message = unifiv1alpha1.ReasonProgrammingFailed, o.err.Error()
	case o.action != unifiv1alpha1.ActionNone:
		programmed.Reason, programmed.Message = unifiv1alpha1.ReasonObserveOnly, o.plan
	case accepted.Status == metav1.ConditionTrue:
		programmed.Status = metav1.ConditionTrue
		programmed.Reason, programmed.Message = unifiv1alpha1.ReasonInSync, "The console matches the request"
	default:
		programmed.Reason, programmed.Message = unifiv1alpha1.ReasonNotAccepted, "Nothing to change on the console"
	}
	meta.SetStatusCondition(conditions, accepted)
	meta.SetStatusCondition(conditions, programmed)
}

func (r *Reconciler) updateForward(
	ctx context.Context, forward *unifiv1alpha1.PortForward, change func(*unifiv1alpha1.PortForwardStatus),
) error {
	original := forward.DeepCopy()
	change(&forward.Status)
	if equality.Semantic.DeepEqual(original.Status, forward.Status) {
		return nil
	}
	if err := r.Status().Patch(ctx, forward, client.MergeFrom(original)); client.IgnoreNotFound(err) != nil {
		return fmt.Errorf("console: updating PortForward %s/%s: %w", forward.Namespace, forward.Name, err)
	}
	return nil
}

func (r *Reconciler) loadRequest(ctx context.Context, forward *unifiv1alpha1.PortForward) (request, error) {
	req := request{forward: forward}

	var namespace corev1.Namespace
	if err := r.Get(ctx, types.NamespacedName{Name: forward.Namespace}, &namespace); err != nil {
		return req, fmt.Errorf("console: reading Namespace %s: %w", forward.Namespace, err)
	}
	req.namespaceLabels = namespace.Labels

	if ref := forward.Spec.TargetRef; ref != nil {
		var service corev1.Service
		err := r.Get(ctx, types.NamespacedName{Namespace: forward.Namespace, Name: ref.Name}, &service)
		switch {
		case err == nil && service.DeletionTimestamp.IsZero():
			req.service = &service
		case err != nil && !apierrors.IsNotFound(err):
			return req, fmt.Errorf("console: reading Service %s/%s: %w", forward.Namespace, ref.Name, err)
		}
	}
	return req, nil
}

// forwardsOf lists the PortForwards that match, leaving out any being deleted.
func (r *Reconciler) forwardsOf(
	ctx context.Context, match func(*unifiv1alpha1.PortForward) bool, opts ...client.ListOption,
) ([]unifiv1alpha1.PortForward, error) {
	var list unifiv1alpha1.PortForwardList
	if err := r.List(ctx, &list, opts...); err != nil {
		return nil, fmt.Errorf("console: listing PortForwards: %w", err)
	}
	var matches []unifiv1alpha1.PortForward
	for _, forward := range list.Items {
		if forward.DeletionTimestamp.IsZero() && match(&forward) {
			matches = append(matches, forward)
		}
	}
	return matches, nil
}

func consoleOfForward(_ context.Context, object client.Object) []reconcile.Request {
	forward, ok := object.(*unifiv1alpha1.PortForward)
	if !ok {
		return nil
	}
	return []reconcile.Request{{NamespacedName: types.NamespacedName{Name: forward.Spec.ConsoleRef.Name}}}
}

// consolesOfService maps a Service to the consoles of the PortForwards that target it.
func (r *Reconciler) consolesOfService(ctx context.Context, service client.Object) []reconcile.Request {
	return r.consolesOf(ctx, service.GetNamespace(), func(forward *unifiv1alpha1.PortForward) bool {
		return forward.Spec.TargetRef != nil && forward.Spec.TargetRef.Name == service.GetName()
	})
}

// consolesOfNamespace maps a Namespace to the consoles that anything in it uses.
func (r *Reconciler) consolesOfNamespace(ctx context.Context, namespace client.Object) []reconcile.Request {
	requests := r.consolesOf(ctx, namespace.GetName(), func(*unifiv1alpha1.PortForward) bool { return true })
	var policies unifiv1alpha1.FirewallPolicyList
	if err := r.List(ctx, &policies, client.InNamespace(namespace.GetName())); err != nil {
		log.FromContext(ctx).Error(err, "mapping an event to consoles", "namespace", namespace.GetName())
		return requests
	}
	for i := range policies.Items {
		requests = append(requests, consoleOfPolicy(ctx, &policies.Items[i])...)
	}
	return requests
}

func (r *Reconciler) consolesOf(
	ctx context.Context, namespace string, match func(*unifiv1alpha1.PortForward) bool,
) []reconcile.Request {
	forwards, err := r.forwardsOf(ctx, match, client.InNamespace(namespace))
	if err != nil {
		log.FromContext(ctx).Error(err, "mapping an event to consoles", "namespace", namespace)
		return nil
	}
	var requests []reconcile.Request
	for i := range forwards {
		requests = append(requests, consoleOfForward(ctx, &forwards[i])...)
	}
	return requests
}

// serviceTargetChanged drops Service updates that cannot affect a forward, since
// each one that passes costs several requests to the console.
var serviceTargetChanged = predicate.Funcs{
	UpdateFunc: func(e event.UpdateEvent) bool {
		before, okBefore := e.ObjectOld.(*corev1.Service)
		after, okAfter := e.ObjectNew.(*corev1.Service)
		return !okBefore || !okAfter ||
			before.Spec.Type != after.Spec.Type ||
			before.DeletionTimestamp.IsZero() != after.DeletionTimestamp.IsZero() ||
			!equality.Semantic.DeepEqual(before.Spec.Ports, after.Spec.Ports) ||
			!equality.Semantic.DeepEqual(before.Status.LoadBalancer, after.Status.LoadBalancer)
	},
}
