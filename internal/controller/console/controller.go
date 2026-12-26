// Package console reconciles Consoles and the PortForwards and FirewallPolicies that
// use them.
package console

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	unifiv1alpha1 "github.com/kashalls/unifi-policy-operator/api/v1alpha1"
	"github.com/kashalls/unifi-policy-operator/internal/unifi"
)

const (
	resyncInterval = 5 * time.Minute
	retryInterval  = time.Minute
)

var errCredentials = errors.New("credentials unavailable")

// Reconciler brings a console in line with what uses it, or reports what that
// would change, depending on the mode. One pass covers the whole console, so that
// competing requests are decided together.
type Reconciler struct {
	client.Client
	// SecretReader reads credentials without a cache. A cached client would list
	// and watch every Secret in the namespace instead of getting the one named.
	SecretReader client.Reader
	// Namespace is where credentials Secrets are read from.
	Namespace string
}

// +kubebuilder:rbac:groups=unifi.ok8.sh,resources=consoles,verbs=get;list;watch
// +kubebuilder:rbac:groups=unifi.ok8.sh,resources=consoles/status,verbs=get;patch;update
// +kubebuilder:rbac:groups=unifi.ok8.sh,resources=portforwards,verbs=get;list;patch;watch
// +kubebuilder:rbac:groups=unifi.ok8.sh,resources=portforwards/status,verbs=get;patch;update
// +kubebuilder:rbac:groups=unifi.ok8.sh,resources=firewallpolicies,verbs=get;list;patch;watch
// +kubebuilder:rbac:groups=unifi.ok8.sh,resources=firewallpolicies/status,verbs=get;patch;update
// +kubebuilder:rbac:groups="",resources=namespaces;services,verbs=get;list;watch
// +kubebuilder:rbac:groups="",namespace=unifi-policy-operator,resources=secrets,verbs=get

// Reconcile reads the console, makes any changes, and updates the status.
func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	forwards, err := r.loadForwards(ctx, req.Name)
	if err != nil {
		return ctrl.Result{}, err
	}
	policies, err := r.loadPolicies(ctx, req.Name)
	if err != nil {
		return ctrl.Result{}, err
	}
	var console unifiv1alpha1.Console
	if err := r.Get(ctx, req.NamespacedName, &console); apierrors.IsNotFound(err) {
		return ctrl.Result{}, errors.Join(
			r.rejectForwards(ctx, req.Name, forwards), r.rejectPolicies(ctx, req.Name, policies))
	} else if err != nil {
		return ctrl.Result{}, err
	}
	original := console.DeepCopy()

	done, err := r.sync(ctx, &console, forwards, policies)
	reason := failureReason(err)
	switch {
	case err == nil:
	case reason != "":
		log.FromContext(ctx).Error(err, "reading console", "reason", reason)
		setFailed(&console, reason, err)
	default:
		return ctrl.Result{}, err
	}
	console.Status.ObservedGeneration = console.Generation

	if !equality.Semantic.DeepEqual(original.Status, console.Status) {
		if err := r.Status().Patch(ctx, &console, client.MergeFrom(original)); err != nil {
			return ctrl.Result{}, client.IgnoreNotFound(err)
		}
	}

	if reason != "" {
		return ctrl.Result{RequeueAfter: retryInterval}, errors.Join(
			r.suspendForwards(ctx, forwards, reason), r.suspendPolicies(ctx, policies, reason))
	}
	if !done {
		return ctrl.Result{RequeueAfter: retryInterval}, nil
	}
	return ctrl.Result{RequeueAfter: resyncInterval}, nil
}

// sync makes one pass over the console and what uses it. It sets the status
// of the console, but leaves saving it to the caller. The result is false if a
// change has to be tried again.
func (r *Reconciler) sync(
	ctx context.Context, console *unifiv1alpha1.Console, forwards *forwardSet, policies *policySet,
) (bool, error) {
	apiKey, err := r.apiKey(ctx, console.Spec.CredentialsSecretRef)
	if err != nil {
		return false, err
	}
	serviceIPs, err := r.loadBalancerIPs(ctx)
	if err != nil {
		return false, err
	}
	api := unifi.New(console.Spec.URL, apiKey, console.Spec.InsecureSkipTLSVerify)
	defer api.Close()

	seen, err := observe(ctx, api, console,
		len(forwards.active)+len(forwards.deleting) > 0, len(policies.active)+len(policies.deleting) > 0)
	if err != nil {
		return false, err
	}
	requests, decisions, err := r.planForwards(ctx, console, seen, forwards.active)
	if err != nil {
		return false, err
	}

	done := true
	if console.Spec.Mode == unifiv1alpha1.ModeEnforce {
		leftovers := findLeftovers(console.Spec.ClusterID, seen, forwards, decisions)
		if done, err = r.enforce(ctx, api, seen, leftovers, requests, decisions); err != nil {
			return false, err
		}
	}
	for i, d := range decisions {
		forward := requests[i].forward
		if err := r.updateForward(ctx, forward, func(status *unifiv1alpha1.PortForwardStatus) {
			setDecision(status, forward.Generation, d)
		}); err != nil {
			return false, err
		}
	}
	policyDecisions, err := r.planPolicies(ctx, console, seen, policies.active)
	if err != nil {
		return false, err
	}
	if console.Spec.Mode == unifiv1alpha1.ModeEnforce {
		stale := findStalePolicies(console.Spec.ClusterID, seen, policies, policyDecisions)
		policiesDone, err := r.enforcePolicies(
			ctx, api, console.Spec.ClusterID, seen, stale, policies.active, policyDecisions)
		if err != nil {
			return false, err
		}
		done = done && policiesDone
	}
	for i, d := range policyDecisions {
		if err := r.setPolicyOutcome(ctx, &policies.active[i], d.outcome); err != nil {
			return false, err
		}
	}
	released, err := r.release(ctx, console, seen, forwards.deleting)
	if err != nil {
		return false, err
	}
	policiesReleased, err := r.releasePolicies(ctx, console, seen, policies.deleting)
	if err != nil {
		return false, err
	}

	leftovers := findLeftovers(console.Spec.ClusterID, seen, forwards, decisions)
	stalePolicies := findStalePolicies(console.Spec.ClusterID, seen, policies, policyDecisions)
	for i := range seen.sites {
		site := &seen.sites[i]
		site.StaleForwards, err = staleForwards(seen.forwards[site.Name], leftovers[site.Name],
			console.Spec.ClusterID, seen.targets[site.Name], serviceIPs)
		if err != nil {
			return false, err
		}
		site.StalePolicies = policyStatuses(stalePolicies[site.Name])
	}
	setObserved(console, seen)
	return done && released && policiesReleased, nil
}

// observation is what one pass over the console found.
type observation struct {
	version    string
	sites      []unifiv1alpha1.SiteStatus
	unresolved []string
	// forwards holds every port forward on each site, by site name.
	forwards map[string][]unifi.PortForward
	// policies holds every firewall policy on each site, by site name. Sites where
	// they were not read are missing.
	policies map[string][]unifi.FirewallPolicy
	// targets holds the allowed targets of each site, by site name.
	targets map[string][]string
	// unifiSites holds the sites as the API returned them, by name.
	unifiSites map[string]unifi.Site
}

// remove forgets a forward that was removed from the console.
func (o *observation) remove(site, id string) {
	o.forwards[site] = slices.DeleteFunc(o.forwards[site], func(f unifi.PortForward) bool { return f.ID == id })
}

// removePolicy forgets a policy that was removed from the console.
func (o *observation) removePolicy(site, id string) {
	o.policies[site] = slices.DeleteFunc(o.policies[site], func(p unifi.FirewallPolicy) bool { return p.ID == id })
}

// zoneID returns the ID of a zone that the spec names, or "" if it was not found.
func (o *observation) zoneID(site, zone string) string {
	for _, s := range o.sites {
		if s.Name != site {
			continue
		}
		for _, z := range s.Zones {
			if z.Name == zone {
				return z.ID
			}
		}
	}
	return ""
}

// observe reads the console. It reads port forwards only if something needs them,
// because they come from an undocumented API. Requests need them even without
// allowed targets, so that a forward which is no longer allowed is noticed. The same
// goes for firewall policies, which consoles without zone-based firewalls do not have.
func observe(
	ctx context.Context, api *unifi.Client, console *unifiv1alpha1.Console, hasForwards, hasPolicies bool,
) (*observation, error) {
	version, err := api.Version(ctx)
	if err != nil {
		return nil, &consoleError{err}
	}
	sites, err := api.Sites(ctx)
	if err != nil {
		return nil, &consoleError{err}
	}

	seen := &observation{
		version:    version,
		forwards:   map[string][]unifi.PortForward{},
		policies:   map[string][]unifi.FirewallPolicy{},
		targets:    map[string][]string{},
		unifiSites: map[string]unifi.Site{},
	}
	for _, spec := range console.Spec.Sites {
		site, err := byName(sites, spec.Name, func(s unifi.Site) string { return s.Name })
		if err != nil {
			seen.unresolved = append(seen.unresolved, fmt.Sprintf("site %q: %s", spec.Name, err))
			continue
		}
		status := unifiv1alpha1.SiteStatus{Name: site.Name, ID: site.ID}
		seen.unifiSites[site.Name] = site
		seen.targets[site.Name] = spec.Allow.PortForwards.Targets

		if names := zoneNames(spec.Allow.ZonePairs); len(names) > 0 {
			zones, err := api.Zones(ctx, site)
			if err != nil {
				return nil, &consoleError{err}
			}
			for _, name := range names {
				zone, err := byName(zones, name, func(z unifi.Zone) string { return z.Name })
				if err != nil {
					seen.unresolved = append(seen.unresolved, fmt.Sprintf("site %q: zone %q: %s", spec.Name, name, err))
					continue
				}
				status.Zones = append(status.Zones, unifiv1alpha1.ZoneStatus{Name: zone.Name, ID: zone.ID})
			}
		}

		if hasForwards || console.Spec.Mode == unifiv1alpha1.ModeEnforce || len(spec.Allow.PortForwards.Targets) > 0 {
			forwards, err := api.PortForwards(ctx, site)
			if err != nil {
				return nil, &consoleError{err}
			}
			seen.forwards[site.Name] = forwards
		}
		if hasPolicies || len(spec.Allow.ZonePairs) > 0 {
			policies, err := api.FirewallPolicies(ctx, site)
			if err != nil {
				return nil, &consoleError{err}
			}
			seen.policies[site.Name] = policies
		}
		seen.sites = append(seen.sites, status)
	}
	return seen, nil
}

func (r *Reconciler) apiKey(ctx context.Context, ref unifiv1alpha1.SecretKeyReference) (string, error) {
	var secret corev1.Secret
	name := types.NamespacedName{Namespace: r.Namespace, Name: ref.Name}
	if err := r.SecretReader.Get(ctx, name, &secret); err != nil {
		if apierrors.IsNotFound(err) {
			return "", fmt.Errorf("%w: Secret %s not found", errCredentials, name)
		}
		return "", fmt.Errorf("console: reading Secret %s: %w", name, err)
	}
	key := strings.TrimSpace(string(secret.Data[ref.Key]))
	if key == "" {
		return "", fmt.Errorf("%w: Secret %s has no value for key %q", errCredentials, name, ref.Key)
	}
	return key, nil
}

// consoleError marks a failed request to the console, as opposed to one to the
// Kubernetes API.
type consoleError struct{ error }

func (e *consoleError) Unwrap() error { return e.error }

// failureReason returns the condition reason for err, or "" if err is not about
// the console or its credentials.
func failureReason(err error) string {
	if errors.Is(err, errCredentials) {
		return unifiv1alpha1.ReasonCredentialsUnavailable
	}
	if errors.Is(err, unifi.ErrUnauthorized) {
		return unifiv1alpha1.ReasonUnauthorized
	}
	if _, ok := errors.AsType[*consoleError](err); ok {
		return unifiv1alpha1.ReasonConsoleUnreachable
	}
	return ""
}

func setFailed(console *unifiv1alpha1.Console, reason string, err error) {
	setCondition(console, unifiv1alpha1.ConditionReady, metav1.ConditionFalse, reason, err.Error())
	setCondition(console, unifiv1alpha1.ConditionStaleForwards, metav1.ConditionUnknown,
		unifiv1alpha1.ReasonNotChecked, "Port forwards could not be read")
	setCondition(console, unifiv1alpha1.ConditionStalePolicies, metav1.ConditionUnknown,
		unifiv1alpha1.ReasonNotChecked, "Firewall policies could not be read")
}

func setObserved(console *unifiv1alpha1.Console, seen *observation) {
	console.Status.NetworkVersion = seen.version
	console.Status.Sites = seen.sites

	if len(seen.unresolved) > 0 {
		setCondition(console, unifiv1alpha1.ConditionReady, metav1.ConditionFalse,
			unifiv1alpha1.ReasonReferenceNotFound, strings.Join(seen.unresolved, "; "))
	} else {
		setCondition(console, unifiv1alpha1.ConditionReady, metav1.ConditionTrue,
			unifiv1alpha1.ReasonResolved, "All sites and zones were found")
	}

	var stale []string
	for _, site := range seen.sites {
		for _, forward := range site.StaleForwards {
			stale = append(stale, fmt.Sprintf("%s/%s (%s)", site.Name, forward.Name, forward.Target))
		}
	}
	if len(stale) > 0 {
		setCondition(console, unifiv1alpha1.ConditionStaleForwards, metav1.ConditionTrue,
			unifiv1alpha1.ReasonStaleForwardsFound, "Nothing in the cluster uses: "+strings.Join(stale, ", "))
	} else {
		setCondition(console, unifiv1alpha1.ConditionStaleForwards, metav1.ConditionFalse,
			unifiv1alpha1.ReasonNoStaleForwards, "No stale port forwards were found")
	}

	stale = nil
	for _, site := range seen.sites {
		for _, policy := range site.StalePolicies {
			stale = append(stale, site.Name+"/"+policy.Name)
		}
	}
	switch {
	case len(stale) > 0:
		setCondition(console, unifiv1alpha1.ConditionStalePolicies, metav1.ConditionTrue,
			unifiv1alpha1.ReasonStalePoliciesFound, "No FirewallPolicy accounts for: "+strings.Join(stale, ", "))
	case len(seen.policies) > 0:
		setCondition(console, unifiv1alpha1.ConditionStalePolicies, metav1.ConditionFalse,
			unifiv1alpha1.ReasonNoStalePolicies, "No stale firewall policies were found")
	default:
		setCondition(console, unifiv1alpha1.ConditionStalePolicies, metav1.ConditionUnknown,
			unifiv1alpha1.ReasonNotChecked, "Firewall policies are only read if a site lists zone pairs")
	}
}

// maxConditionMessage is the limit that the CRD schema puts on a message.
const maxConditionMessage = 32768

func setCondition(console *unifiv1alpha1.Console, kind string, status metav1.ConditionStatus, reason, message string) {
	if len(message) > maxConditionMessage {
		message = strings.ToValidUTF8(message[:maxConditionMessage], "")
	}
	meta.SetStatusCondition(&console.Status.Conditions, metav1.Condition{
		Type:               kind,
		Status:             status,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: console.Generation,
	})
}

// byName returns the only item called name. UniFi allows duplicate names, and
// guessing between them could act on the wrong one.
func byName[T any](items []T, name string, nameOf func(T) string) (T, error) {
	var zero T
	matches := slices.DeleteFunc(slices.Clone(items), func(item T) bool { return nameOf(item) != name })
	switch len(matches) {
	case 0:
		return zero, errors.New("not found")
	case 1:
		return matches[0], nil
	default:
		return zero, fmt.Errorf("name is used %d times", len(matches))
	}
}

func zoneNames(pairs []unifiv1alpha1.ZonePair) []string {
	names := make([]string, 0, 2*len(pairs))
	for _, pair := range pairs {
		names = append(names, pair.From, pair.To)
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// SetupWithManager registers the controller.
func (r *Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&unifiv1alpha1.Console{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Watches(&unifiv1alpha1.PortForward{}, handler.EnqueueRequestsFromMapFunc(consoleOfForward),
			builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Watches(&unifiv1alpha1.FirewallPolicy{}, handler.EnqueueRequestsFromMapFunc(consoleOfPolicy),
			builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Watches(&corev1.Service{}, handler.EnqueueRequestsFromMapFunc(r.consolesOfService),
			builder.WithPredicates(serviceTargetChanged)).
		Watches(&corev1.Namespace{}, handler.EnqueueRequestsFromMapFunc(r.consolesOfNamespace),
			builder.WithPredicates(predicate.LabelChangedPredicate{})).
		Complete(r)
}
