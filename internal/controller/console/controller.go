// Package console reconciles Consoles and the PortForwards that use them. It
// only reads from the console.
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

// Reconciler reports the state of a console, and what each PortForward on it
// would change. One pass covers the whole console, so that competing requests
// are decided together.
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
// +kubebuilder:rbac:groups=unifi.ok8.sh,resources=portforwards,verbs=get;list;watch
// +kubebuilder:rbac:groups=unifi.ok8.sh,resources=portforwards/status,verbs=get;patch;update
// +kubebuilder:rbac:groups="",resources=namespaces;services,verbs=get;list;watch
// +kubebuilder:rbac:groups="",namespace=unifi-policy-operator,resources=secrets,verbs=get

// Reconcile reads the console and updates the status.
func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	forwards, err := r.forwardsOf(ctx, func(forward *unifiv1alpha1.PortForward) bool {
		return forward.Spec.ConsoleRef.Name == req.Name
	})
	if err != nil {
		return ctrl.Result{}, err
	}
	var console unifiv1alpha1.Console
	if err := r.Get(ctx, req.NamespacedName, &console); apierrors.IsNotFound(err) {
		return ctrl.Result{}, r.rejectForwards(ctx, req.Name, forwards)
	} else if err != nil {
		return ctrl.Result{}, err
	}
	original := console.DeepCopy()

	seen, err := r.observe(ctx, &console, len(forwards) > 0)
	reason := failureReason(err)
	switch {
	case err == nil:
		setObserved(&console, seen)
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
		return ctrl.Result{RequeueAfter: retryInterval}, r.suspendForwards(ctx, forwards, reason)
	}
	return ctrl.Result{RequeueAfter: resyncInterval}, r.reconcileForwards(ctx, &console, seen, forwards)
}

// observation is what one pass over the console found.
type observation struct {
	version    string
	sites      []unifiv1alpha1.SiteStatus
	unresolved []string
	// forwards holds every port forward on each site, by site name.
	forwards map[string][]unifi.PortForward
}

// observe reads the console. It reads port forwards only if something needs them,
// because they come from an undocumented API. Requests need them even without
// allowed targets, so that a forward which is no longer allowed is noticed.
func (r *Reconciler) observe(
	ctx context.Context, console *unifiv1alpha1.Console, hasRequests bool,
) (*observation, error) {
	apiKey, err := r.apiKey(ctx, console.Spec.CredentialsSecretRef)
	if err != nil {
		return nil, err
	}
	serviceIPs, err := r.loadBalancerIPs(ctx)
	if err != nil {
		return nil, err
	}

	api := unifi.New(console.Spec.URL, apiKey, console.Spec.InsecureSkipTLSVerify)
	defer api.Close()

	version, err := api.Version(ctx)
	if err != nil {
		return nil, &consoleError{err}
	}
	sites, err := api.Sites(ctx)
	if err != nil {
		return nil, &consoleError{err}
	}

	seen := &observation{version: version, forwards: map[string][]unifi.PortForward{}}
	for _, spec := range console.Spec.Sites {
		site, err := byName(sites, spec.Name, func(s unifi.Site) string { return s.Name })
		if err != nil {
			seen.unresolved = append(seen.unresolved, fmt.Sprintf("site %q: %s", spec.Name, err))
			continue
		}
		status := unifiv1alpha1.SiteStatus{Name: site.Name, ID: site.ID}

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

		if hasRequests || len(spec.Allow.PortForwards.Targets) > 0 {
			forwards, err := api.PortForwards(ctx, site)
			if err != nil {
				return nil, &consoleError{err}
			}
			seen.forwards[site.Name] = forwards
			status.StaleForwards, err = staleForwards(forwards, console.Spec.ClusterID, spec.Allow.PortForwards.Targets, serviceIPs)
			if err != nil {
				return nil, err
			}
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
			unifiv1alpha1.ReasonStaleForwardsFound, "No Service holds the target of: "+strings.Join(stale, ", "))
	} else {
		setCondition(console, unifiv1alpha1.ConditionStaleForwards, metav1.ConditionFalse,
			unifiv1alpha1.ReasonNoStaleForwards, "No stale port forwards were found")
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
		Watches(&corev1.Service{}, handler.EnqueueRequestsFromMapFunc(r.consolesOfService),
			builder.WithPredicates(serviceTargetChanged)).
		Watches(&corev1.Namespace{}, handler.EnqueueRequestsFromMapFunc(r.consolesOfNamespace),
			builder.WithPredicates(predicate.LabelChangedPredicate{})).
		Complete(r)
}
