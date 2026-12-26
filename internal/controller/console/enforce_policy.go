package console

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/api/meta"
	"sigs.k8s.io/controller-runtime/pkg/log"

	unifiv1alpha1 "github.com/kashalls/unifi-policy-operator/api/v1alpha1"
	"github.com/kashalls/unifi-policy-operator/internal/unifi"
)

// policyFinalizer keeps a deleted FirewallPolicy until its policy is off the console.
const policyFinalizer = "unifi.ok8.sh/firewall-policy"

// enforcePolicies makes the planned changes and removes the stale policies. A change
// that the console refuses is recorded in its decision and does not stop the others.
// The result is false if anything has to be tried again.
func (r *Reconciler) enforcePolicies(
	ctx context.Context, api *unifi.Client, clusterID string, seen *observation,
	stale map[string][]unifi.FirewallPolicy, policies []unifiv1alpha1.FirewallPolicy, decisions []policyDecision,
) (bool, error) {
	logger := log.FromContext(ctx)
	done := true
	for site, items := range stale {
		for _, policy := range items {
			if err := api.DeleteFirewallPolicy(ctx, seen.unifiSites[site], policy); err != nil {
				logger.Error(err, "removing a stale firewall policy", "site", site, "policy", policy.Name)
				done = false
				continue
			}
			seen.removePolicy(site, policy.ID)
			logger.Info("removed a stale firewall policy", "site", site, "policy", policy.Name, "id", policy.ID)
		}
	}

	// Removals come first, so that access closes before anything else can fail.
	for i := range decisions {
		if d := &decisions[i]; d.action == unifiv1alpha1.ActionDelete {
			if d.err = api.DeleteFirewallPolicy(ctx, seen.unifiSites[d.site], *d.have); d.err == nil {
				seen.removePolicy(d.site, d.have.ID)
			}
		}
	}

	var accepted []*policyDecision
	for i := range decisions {
		d := &decisions[i]
		if d.reason != unifiv1alpha1.ReasonAccepted {
			continue
		}
		if err := r.addFinalizer(ctx, &policies[i], policyFinalizer); err != nil {
			return false, err
		}
		d.err = writePolicy(ctx, api, seen, d)
		accepted = append(accepted, d)
	}
	settleOrder(ctx, api, clusterID, seen, accepted)
	for _, d := range accepted {
		if d.err == nil && !d.have.Enabled {
			d.err = api.UpdateFirewallPolicy(ctx, seen.unifiSites[d.site], d.want)
		}
	}

	for i := range decisions {
		d := &decisions[i]
		if d.err != nil {
			logger.Error(d.err, "changing a firewall policy", "site", d.site, "action", d.action, "policy", d.name)
			done = false
			continue
		}
		if d.action != unifiv1alpha1.ActionNone {
			logger.Info("changed a firewall policy", "site", d.site, "action", d.action, "policy", d.name)
			d.action = unifiv1alpha1.ActionNone
		}
	}
	return done, nil
}

// writePolicy brings the policy on the console in line with d.want, and d.have in line
// with the console. A policy that is new or was disabled stays disabled, because until it
// is in order it could let traffic past a block rule.
func writePolicy(ctx context.Context, api *unifi.Client, seen *observation, d *policyDecision) error {
	site := seen.unifiSites[d.site]
	staged := d.want
	staged.Enabled = false

	// A policy that moves to other zones has no place in their order yet, so it is
	// replaced by a new one.
	if d.have != nil && (d.have.Source.ZoneID != d.want.Source.ZoneID ||
		d.have.Destination.ZoneID != d.want.Destination.ZoneID) {
		if err := api.DeleteFirewallPolicy(ctx, site, *d.have); err != nil {
			return err
		}
		seen.removePolicy(d.site, d.have.ID)
		d.have = nil
	}
	if d.have == nil {
		created, err := api.CreateFirewallPolicy(ctx, site, staged)
		if err != nil {
			return err
		}
		staged.ID, staged.Metadata = created.ID, created.Metadata
		d.want.ID, d.want.Metadata = created.ID, created.Metadata
		d.have = &staged
		seen.policies[d.site] = append(seen.policies[d.site], staged)
		return nil
	}

	next := d.want
	if !d.have.Enabled {
		next = staged
	}
	if !matches(*d.have, next) {
		if err := api.UpdateFirewallPolicy(ctx, site, next); err != nil {
			return err
		}
	}
	d.have = &next
	return nil
}

// settleOrder puts the policies in order between each pair of zones. If it cannot, it
// records why in the decisions about those zones.
func settleOrder(
	ctx context.Context, api *unifi.Client, clusterID string, seen *observation, decisions []*policyDecision,
) {
	type pair struct{ site, from, to string }
	pairs := map[pair][]*policyDecision{}
	for _, d := range decisions {
		if d.err == nil {
			key := pair{d.site, d.want.Source.ZoneID, d.want.Destination.ZoneID}
			pairs[key] = append(pairs[key], d)
		}
	}
	for key, members := range pairs {
		names := map[string]string{}
		for _, policy := range seen.policies[key.site] {
			names[policy.ID] = policy.Name
		}
		site := seen.unifiSites[key.site]
		order, err := api.FirewallPolicyOrder(ctx, site, key.from, key.to)
		if err == nil {
			// Nothing may come between reading and writing the order, because the
			// console does not notice if somebody changed it in the meantime.
			if want := orderPolicies(order, names, clusterID); !slices.Equal(want.BeforeSystem, order.BeforeSystem) {
				err = api.SetFirewallPolicyOrder(ctx, site, key.from, key.to, want)
				order = want
				log.FromContext(ctx).Info("ordering firewall policies", "site", key.site, "from", key.from, "to", key.to)
			}
		}
		for _, d := range members {
			d.err = err
			if err == nil && !slices.Contains(order.BeforeSystem, d.want.ID) {
				d.err = fmt.Errorf("console: the order on the console does not list %q", d.name)
			}
		}
	}
}

// orderPolicies puts the policies that this cluster owns after the user's, so that an
// existing block rule still wins, but before UniFi's own, which would block the traffic.
// Those of other clusters count as neither, or two clusters would keep swapping places.
func orderPolicies(order unifi.PolicyOrder, names map[string]string, clusterID string) unifi.PolicyOrder {
	var want unifi.PolicyOrder
	var marked []string
	for _, id := range order.BeforeSystem {
		if strings.HasPrefix(names[id], markerScheme) {
			marked = append(marked, id)
		} else {
			want.BeforeSystem = append(want.BeforeSystem, id)
		}
	}
	for _, id := range order.AfterSystem {
		if isOwned(names[id], clusterID) {
			marked = append(marked, id)
		} else {
			want.AfterSystem = append(want.AfterSystem, id)
		}
	}
	want.BeforeSystem = append(want.BeforeSystem, marked...)
	return want
}

// releasePolicies lets go of deleted FirewallPolicies. While enforcing, that waits until
// the policy is off the console. The result is false if any are still waiting.
func (r *Reconciler) releasePolicies(
	ctx context.Context, console *unifiv1alpha1.Console, seen *observation, deleting []unifiv1alpha1.FirewallPolicy,
) (bool, error) {
	done := true
	for i := range deleting {
		policy := &deleting[i]
		if console.Spec.Mode == unifiv1alpha1.ModeEnforce {
			site, blocked := findSite(console, seen, policy.Spec.ConsoleRef.Site)
			name := markerPrefix(console.Spec.ClusterID) + policy.Namespace + "/" + policy.Name
			if site != nil && findPolicy(seen.policies[site.Name], name) != nil {
				blocked = fmt.Sprintf("%q is still on the console", name)
			}
			if blocked != "" {
				done = false
				if err := r.blockPolicyDeletion(ctx, policy, blocked); err != nil {
					return false, err
				}
				continue
			}
		}
		if err := r.removeFinalizer(ctx, policy, policyFinalizer); err != nil {
			return false, err
		}
	}
	return done, nil
}

// blockPolicyDeletion reports why a deleted FirewallPolicy has to wait.
func (r *Reconciler) blockPolicyDeletion(ctx context.Context, policy *unifiv1alpha1.FirewallPolicy, why string) error {
	return r.updatePolicy(ctx, policy, func(status *unifiv1alpha1.FirewallPolicyStatus) {
		status.PlannedAction = unifiv1alpha1.ActionDelete
		meta.SetStatusCondition(&status.Conditions, deletionWaits("policy", why, policy.Generation))
	})
}
