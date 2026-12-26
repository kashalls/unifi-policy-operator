package console

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"

	unifiv1alpha1 "github.com/kashalls/unifi-policy-operator/api/v1alpha1"
	"github.com/kashalls/unifi-policy-operator/internal/unifi"
)

// finalizer keeps a deleted PortForward until its forward is off the console.
const finalizer = "unifi.ok8.sh/port-forward"

// enforce makes the planned changes and removes the leftovers. A change that the
// console refuses is recorded in its decision and does not stop the others. The
// result is false if anything has to be tried again.
func (r *Reconciler) enforce(
	ctx context.Context, api *unifi.Client, seen *observation, leftovers map[string][]unifi.PortForward,
	requests []request, decisions []decision,
) (bool, error) {
	logger := log.FromContext(ctx)
	done := true
	for site, forwards := range leftovers {
		for _, forward := range forwards {
			if err := api.DeletePortForward(ctx, seen.unifiSites[site], forward); err != nil {
				logger.Error(err, "removing a leftover port forward", "site", site, "forward", forward.Name)
				done = false
				continue
			}
			seen.remove(site, forward.ID)
			logger.Info("removed a leftover port forward", "site", site, "forward", forward.Name, "id", forward.ID)
		}
	}

	// Removals come first, so that a port is free before another forward takes it.
	for _, action := range []unifiv1alpha1.PlannedAction{
		unifiv1alpha1.ActionDelete, unifiv1alpha1.ActionUpdate, unifiv1alpha1.ActionCreate, unifiv1alpha1.ActionNone,
	} {
		for i := range decisions {
			d := &decisions[i]
			if d.action != action || d.err != nil {
				continue
			}
			if d.reason == unifiv1alpha1.ReasonAccepted {
				if err := r.addFinalizer(ctx, requests[i].forward, finalizer); err != nil {
					return false, err
				}
			}
			site := seen.unifiSites[d.site]
			switch action {
			case unifiv1alpha1.ActionDelete:
				d.err = api.DeletePortForward(ctx, site, *d.have)
			case unifiv1alpha1.ActionUpdate:
				d.err = api.UpdatePortForward(ctx, site, d.want)
			case unifiv1alpha1.ActionCreate:
				d.err = api.CreatePortForward(ctx, site, d.want)
			default:
				continue
			}
			if d.err != nil {
				logger.Error(d.err, "changing a port forward", "site", d.site, "action", action, "forward", d.name)
				done = false
				continue
			}
			if action == unifiv1alpha1.ActionDelete {
				seen.remove(d.site, d.have.ID)
			}
			logger.Info("changed a port forward", "site", d.site, "action", action, "forward", d.name)
			d.action = unifiv1alpha1.ActionNone
		}
	}
	return done, nil
}

// findLeftovers returns the forwards with this cluster's marker that no
// PortForward accounts for, by site name.
func findLeftovers(
	clusterID string, seen *observation, forwards *forwardSet, decisions []decision,
) map[string][]unifi.PortForward {
	type key struct{ site, name string }
	kept := map[key]string{}
	for _, d := range decisions {
		if d.have != nil {
			kept[key{d.site, d.name}] = d.have.ID
		}
	}
	leftovers := map[string][]unifi.PortForward{}
	for site, existing := range seen.forwards {
		for _, forward := range existing {
			owner, owned := strings.CutPrefix(forward.Name, markerPrefix(clusterID))
			if !owned {
				continue
			}
			id, decided := kept[key{site, forward.Name}]
			if (decided && id != forward.ID) || (!decided && !forwards.names[owner]) {
				leftovers[site] = append(leftovers[site], forward)
			}
		}
	}
	return leftovers
}

// release lets go of deleted PortForwards. While enforcing, that waits until the
// forward is off the console. The result is false if any are still waiting.
func (r *Reconciler) release(
	ctx context.Context, console *unifiv1alpha1.Console, seen *observation, deleting []unifiv1alpha1.PortForward,
) (bool, error) {
	done := true
	for i := range deleting {
		forward := &deleting[i]
		if console.Spec.Mode == unifiv1alpha1.ModeEnforce {
			site, blocked := findSite(console, seen, forward.Spec.ConsoleRef.Site)
			name := markerPrefix(console.Spec.ClusterID) + forward.Namespace + "/" + forward.Name
			if site != nil && slices.ContainsFunc(seen.forwards[site.Name], func(f unifi.PortForward) bool {
				return f.Name == name
			}) {
				blocked = fmt.Sprintf("%q is still on the console", name)
			}
			if blocked != "" {
				done = false
				if err := r.blockDeletion(ctx, forward, blocked); err != nil {
					return false, err
				}
				continue
			}
		}
		if err := r.removeFinalizer(ctx, forward, finalizer); err != nil {
			return false, err
		}
	}
	return done, nil
}

// blockDeletion reports why a deleted PortForward has to wait.
func (r *Reconciler) blockDeletion(ctx context.Context, forward *unifiv1alpha1.PortForward, why string) error {
	return r.updateForward(ctx, forward, func(status *unifiv1alpha1.PortForwardStatus) {
		status.PlannedAction = unifiv1alpha1.ActionDelete
		meta.SetStatusCondition(&status.Conditions, deletionWaits("forward", why, forward.Generation))
	})
}

// deletionWaits is the Programmed condition of a deleted request whose object, a forward
// or a policy, is not off the console yet.
func deletionWaits(object, why string, generation int64) metav1.Condition {
	return metav1.Condition{
		Type: unifiv1alpha1.ConditionProgrammed, Status: metav1.ConditionFalse,
		Reason:             unifiv1alpha1.ReasonProgrammingFailed,
		Message:            fmt.Sprintf("Deletion is waiting for the %s to be removed: %s", object, why),
		ObservedGeneration: generation,
	}
}

func (r *Reconciler) addFinalizer(ctx context.Context, object client.Object, name string) error {
	return r.patchFinalizers(ctx, object, name, controllerutil.AddFinalizer)
}

func (r *Reconciler) removeFinalizer(ctx context.Context, object client.Object, name string) error {
	return client.IgnoreNotFound(r.patchFinalizers(ctx, object, name, controllerutil.RemoveFinalizer))
}

func (r *Reconciler) patchFinalizers(
	ctx context.Context, object client.Object, name string, change func(client.Object, string) bool,
) error {
	original, ok := object.DeepCopyObject().(client.Object)
	if !ok || !change(object, name) {
		return nil
	}
	// A merge patch replaces the whole list, so it must not be based on an old one.
	patch := client.MergeFromWithOptions(original, client.MergeFromWithOptimisticLock{})
	if err := r.Patch(ctx, object, patch); err != nil {
		return fmt.Errorf("console: finalizer %s of %s/%s: %w", name, object.GetNamespace(), object.GetName(), err)
	}
	return nil
}
