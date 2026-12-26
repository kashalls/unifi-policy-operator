// Package integration runs the controllers against a real API server and a fake console.
package integration

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/yaml"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	unifiv1alpha1 "github.com/kashalls/unifi-policy-operator/api/v1alpha1"
	"github.com/kashalls/unifi-policy-operator/internal/controller/console"
)

const (
	operatorNamespace = "unifi-policy-operator"
	operatorUser      = "operator"
	secretName        = "unifi"
	goodKey           = "good-key"
)

var (
	k8s client.Client
	// operatorCache is what the operator sees, which can lag behind k8s.
	operatorCache client.Reader
)

func TestMain(m *testing.M) {
	os.Exit(run(m))
}

func run(m *testing.M) int {
	ctrl.SetLogger(zap.New(zap.UseDevMode(true)))
	ctx, cancel := context.WithCancel(context.Background())

	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "config", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
	}
	cfg, err := env.Start()
	if err != nil {
		panic(err)
	}
	// The API server waits for open watches, so the manager has to stop first.
	defer func() {
		cancel()
		if err := env.Stop(); err != nil {
			ctrl.Log.Error(err, "stopping envtest")
		}
	}()

	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, unifiv1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			panic(err)
		}
	}
	if k8s, err = client.New(cfg, client.Options{Scheme: scheme}); err != nil {
		panic(err)
	}
	if err := grantOperatorRole(ctx); err != nil {
		panic(err)
	}
	operatorConfig := rest.CopyConfig(cfg)
	operatorConfig.Impersonate.UserName = operatorUser
	mgr, err := ctrl.NewManager(operatorConfig, ctrl.Options{
		Scheme:  scheme,
		Metrics: metricsserver.Options{BindAddress: "0"},
	})
	if err != nil {
		panic(err)
	}
	operatorCache = mgr.GetClient()
	reconciler := &console.Reconciler{
		Client:       mgr.GetClient(),
		SecretReader: mgr.GetAPIReader(),
		Namespace:    operatorNamespace,
	}
	if err := reconciler.SetupWithManager(mgr); err != nil {
		panic(err)
	}
	go func() {
		if err := mgr.Start(ctx); err != nil {
			panic(err)
		}
	}()
	return m.Run()
}

// grantOperatorRole applies the generated RBAC, so that the tests fail if the
// controller needs a permission it does not declare.
func grantOperatorRole(ctx context.Context) error {
	namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: operatorNamespace}}
	if err := k8s.Create(ctx, namespace); err != nil {
		return err
	}
	file, err := os.Open(filepath.Join("..", "..", "config", "rbac", "role.yaml"))
	if err != nil {
		return err
	}
	defer file.Close() //nolint:errcheck // only read from

	subjects := []rbacv1.Subject{{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: operatorUser}}
	decoder := yaml.NewYAMLOrJSONDecoder(file, 4096)
	for {
		role := &unstructured.Unstructured{}
		if err := decoder.Decode(role); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return err
		}
		if err := k8s.Create(ctx, role); err != nil {
			return err
		}
		objectMeta := metav1.ObjectMeta{Name: role.GetName(), Namespace: role.GetNamespace()}
		ref := rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: role.GetKind(), Name: role.GetName()}
		var binding client.Object = &rbacv1.ClusterRoleBinding{ObjectMeta: objectMeta, Subjects: subjects, RoleRef: ref}
		if role.GetKind() == "Role" {
			binding = &rbacv1.RoleBinding{ObjectMeta: objectMeta, Subjects: subjects, RoleRef: ref}
		}
		if err := k8s.Create(ctx, binding); err != nil {
			return err
		}
	}
}

const (
	forwardsPath = "/proxy/network/api/s/default/rest/portforward"
	policiesPath = "/proxy/network/integration/v1/sites/site-1/firewall/policies"
	// refusedPort is a WAN port that the fake console does not accept.
	refusedPort = "25999"
)

// fakeConsole serves one site with two zones and three forwards. It fails the
// test on a write, except to a forward if writable is set.
type fakeConsole struct {
	*httptest.Server
	down     atomic.Bool
	writable atomic.Bool
	// noPolicies makes requests for firewall policies fail.
	noPolicies atomic.Bool

	mu       sync.Mutex
	nextID   int
	forwards []map[string]any
	policies []map[string]any
}

// find returns a copy of the forward with the name, or nil.
func (f *fakeConsole) find(name string) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, forward := range f.forwards {
		if forward["name"] == name {
			return maps.Clone(forward)
		}
	}
	return nil
}

// change edits the forward with the name, as somebody could in the UI.
func (f *fakeConsole) change(name string, fields map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, forward := range f.forwards {
		if forward["name"] == name {
			maps.Copy(forward, fields)
			return
		}
	}
}

func (f *fakeConsole) add(forward map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextID++
	forward["_id"] = "f" + strconv.Itoa(f.nextID)
	f.forwards = append(f.forwards, forward)
}

// serveForwards answers like the undocumented API.
func (f *fakeConsole) serveForwards(t *testing.T, w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, forwardsPath), "/")
	reply := func(status int, code, message string, data any) {
		w.WriteHeader(status)
		body := map[string]any{"meta": map[string]string{"rc": code, "msg": message}, "data": data}
		if err := json.NewEncoder(w).Encode(body); err != nil {
			t.Error(err)
		}
	}
	var body map[string]any
	if r.Method != http.MethodGet {
		if !f.writable.Load() {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		if r.Method != http.MethodDelete {
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
		}
	}
	if body["dst_port"] == refusedPort {
		reply(http.StatusBadRequest, "error", "api.err.Refused", []any{})
		return
	}
	if r.Method == http.MethodPost {
		f.add(body)
		reply(http.StatusOK, "ok", "", []any{body})
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	index := slices.IndexFunc(f.forwards, func(forward map[string]any) bool { return forward["_id"] == id })
	switch {
	case r.Method == http.MethodGet && id == "":
		reply(http.StatusOK, "ok", "", f.forwards)
	case index >= 0 && r.Method == http.MethodPut:
		f.forwards[index] = body
		reply(http.StatusOK, "ok", "", []any{body})
	case index >= 0 && r.Method == http.MethodDelete:
		f.forwards = slices.Delete(f.forwards, index, index+1)
		reply(http.StatusOK, "ok", "", []any{})
	default:
		reply(http.StatusNotFound, "error", "api.err.IdInvalid", []any{})
	}
}

func newFakeConsole(t *testing.T) *fakeConsole {
	t.Helper()
	page := func(items ...map[string]string) map[string]any {
		return map[string]any{"data": items, "totalCount": len(items)}
	}
	forward := func(name, ip string) map[string]any {
		return map[string]any{
			"name": name, "enabled": true, "proto": "tcp",
			"dst_port": "25565", "fwd": ip, "fwd_port": "25565", "pfwd_interface": "wan",
		}
	}
	responses := map[string]any{
		"/proxy/network/integration/v1/info": map[string]string{"applicationVersion": "11.1.67"},
		"/proxy/network/integration/v1/sites": page(
			map[string]string{"id": "site-1", "name": "Default", "internalReference": "default"},
		),
		"/proxy/network/integration/v1/sites/site-1/firewall/zones": page(
			map[string]string{"id": "zone-1", "name": "Dmz"},
			map[string]string{"id": "zone-2", "name": "IoT"},
		),
	}

	fake := &fakeConsole{}
	fake.add(forward("live", "10.50.0.10"))
	fake.add(forward("stale", "10.50.0.38"))
	fake.add(forward("elsewhere", "192.168.1.5"))
	fake.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch body, ok := responses[r.URL.Path]; {
		case fake.down.Load():
			w.WriteHeader(http.StatusBadGateway)
		case r.Header.Get("X-Api-Key") != goodKey:
			w.WriteHeader(http.StatusUnauthorized)
		case strings.HasPrefix(r.URL.Path, forwardsPath):
			fake.serveForwards(t, w, r)
		case r.Method != http.MethodGet:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusMethodNotAllowed)
		case r.URL.Path == policiesPath && !fake.noPolicies.Load():
			fake.mu.Lock()
			defer fake.mu.Unlock()
			body := map[string]any{"data": fake.policies, "totalCount": len(fake.policies)}
			if err := json.NewEncoder(w).Encode(body); err != nil {
				t.Error(err)
			}
		case !ok:
			w.WriteHeader(http.StatusNotFound)
		default:
			if err := json.NewEncoder(w).Encode(body); err != nil {
				t.Error(err)
			}
		}
	}))
	t.Cleanup(fake.Close)
	return fake
}

func newConsole(name, url string) *unifiv1alpha1.Console {
	return &unifiv1alpha1.Console{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: unifiv1alpha1.ConsoleSpec{
			URL:                   url,
			InsecureSkipTLSVerify: true,
			ClusterID:             "lab",
			CredentialsSecretRef:  unifiv1alpha1.SecretKeyReference{Name: secretName},
			Sites: []unifiv1alpha1.Site{{
				Name: "Default",
				Allow: unifiv1alpha1.Allow{
					PortForwards: unifiv1alpha1.PortForwardAllow{Targets: []string{"10.50.0.0/24"}},
					ZonePairs:    []unifiv1alpha1.ZonePair{{From: "Dmz", To: "IoT"}},
				},
			}},
		},
	}
}

func create(t *testing.T, obj client.Object) {
	t.Helper()
	if err := k8s.Create(t.Context(), obj); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := k8s.Delete(context.Background(), obj); client.IgnoreNotFound(err) != nil {
			t.Error(err)
		}
		// A PortForward waits for its Console to remove the forward, so the
		// Console must not be deleted before it is gone.
		if _, ok := obj.(*unifiv1alpha1.PortForward); ok {
			eventually(t, "cleaning up "+obj.GetName(), func() bool { return isGone(t, obj.GetName()) })
		}
	})
}

func createSecret(t *testing.T, key string) *corev1.Secret {
	t.Helper()
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: secretName, Namespace: operatorNamespace},
		StringData: map[string]string{"apiKey": key},
	}
	create(t, secret)
	return secret
}

func createLoadBalancer(t *testing.T, name, ip string) *corev1.Service {
	t.Helper()
	service := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
		Spec: corev1.ServiceSpec{
			Type:  corev1.ServiceTypeLoadBalancer,
			Ports: []corev1.ServicePort{{Port: 25565}},
		},
	}
	create(t, service)
	service.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{IP: ip}}
	if err := k8s.Status().Update(t.Context(), service); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the operator seeing Service "+name, func() bool {
		var seen corev1.Service
		err := operatorCache.Get(t.Context(), client.ObjectKeyFromObject(service), &seen)
		return err == nil && len(seen.Status.LoadBalancer.Ingress) > 0
	})
	return service
}

// reconcileNow changes the spec, which triggers a pass without waiting for the interval.
func reconcileNow(t *testing.T, name, clusterID string) {
	t.Helper()
	patch := client.RawPatch(types.MergePatchType, []byte(`{"spec":{"clusterID":"`+clusterID+`"}}`))
	object := &unifiv1alpha1.Console{ObjectMeta: metav1.ObjectMeta{Name: name}}
	if err := k8s.Patch(t.Context(), object, patch); err != nil {
		t.Fatal(err)
	}
}

// waitForReady waits until the Ready condition has the reason.
func waitForReady(t *testing.T, name, reason string) *unifiv1alpha1.Console {
	t.Helper()
	var got unifiv1alpha1.Console
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if err := k8s.Get(t.Context(), client.ObjectKey{Name: name}, &got); err != nil {
			t.Fatal(err)
		}
		ready := meta.FindStatusCondition(got.Status.Conditions, unifiv1alpha1.ConditionReady)
		if ready != nil && ready.Reason == reason && ready.ObservedGeneration == got.Generation {
			return &got
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("Ready never got reason %q; conditions: %+v", reason, got.Status.Conditions)
	return nil
}

func TestConsoleReportsStaleForwards(t *testing.T) {
	fake := newFakeConsole(t)
	createSecret(t, goodKey)
	createLoadBalancer(t, "live", "10.50.0.10")
	create(t, newConsole("stale", fake.URL))

	got := waitForReady(t, "stale", unifiv1alpha1.ReasonResolved)
	if got.Status.NetworkVersion != "11.1.67" {
		t.Errorf("networkVersion = %q", got.Status.NetworkVersion)
	}
	if len(got.Status.Sites) != 1 {
		t.Fatalf("sites = %+v", got.Status.Sites)
	}
	site := got.Status.Sites[0]
	if site.ID != "site-1" || len(site.Zones) != 2 {
		t.Errorf("site = %+v", site)
	}
	if len(site.StaleForwards) != 1 || site.StaleForwards[0].Target != "10.50.0.38:25565" {
		t.Errorf("staleForwards = %+v, want only the one to 10.50.0.38", site.StaleForwards)
	}
	if !meta.IsStatusConditionTrue(got.Status.Conditions, unifiv1alpha1.ConditionStaleForwards) {
		t.Errorf("conditions = %+v, want StaleForwards=True", got.Status.Conditions)
	}
}

func TestConsoleReportsMissingReferences(t *testing.T) {
	fake := newFakeConsole(t)
	createSecret(t, goodKey)
	object := newConsole("missing", fake.URL)
	object.Spec.Sites[0].Allow.ZonePairs[0].To = "Nope"
	object.Spec.Sites = append(object.Spec.Sites, unifiv1alpha1.Site{Name: "Cabin"})
	create(t, object)

	got := waitForReady(t, "missing", unifiv1alpha1.ReasonReferenceNotFound)
	message := meta.FindStatusCondition(got.Status.Conditions, unifiv1alpha1.ConditionReady).Message
	for _, want := range []string{`zone "Nope"`, `site "Cabin"`} {
		if !strings.Contains(message, want) {
			t.Errorf("message %q does not mention %s", message, want)
		}
	}
	if len(got.Status.Sites) != 1 || len(got.Status.Sites[0].StaleForwards) == 0 {
		t.Errorf("sites = %+v, want the resolved site still reported", got.Status.Sites)
	}
}

func TestConsoleReadsTheCurrentSecret(t *testing.T) {
	fake := newFakeConsole(t)
	create(t, newConsole("credentials", fake.URL))
	waitForReady(t, "credentials", unifiv1alpha1.ReasonCredentialsUnavailable)

	secret := createSecret(t, "bad-key")
	reconcileNow(t, "credentials", "lab2")
	waitForReady(t, "credentials", unifiv1alpha1.ReasonUnauthorized)

	secret.StringData = map[string]string{"apiKey": goodKey + "\n"}
	if err := k8s.Update(t.Context(), secret); err != nil {
		t.Fatal(err)
	}
	reconcileNow(t, "credentials", "lab3")
	waitForReady(t, "credentials", unifiv1alpha1.ReasonResolved)
}

func TestConsoleKeepsLastStateWhileUnreachable(t *testing.T) {
	fake := newFakeConsole(t)
	createSecret(t, goodKey)
	create(t, newConsole("unreachable", fake.URL))
	got := waitForReady(t, "unreachable", unifiv1alpha1.ReasonResolved)

	fake.down.Store(true)
	got.Spec.ClusterID = "lab2"
	if err := k8s.Update(t.Context(), got); err != nil {
		t.Fatal(err)
	}
	got = waitForReady(t, "unreachable", unifiv1alpha1.ReasonConsoleUnreachable)
	if len(got.Status.Sites) != 1 {
		t.Errorf("sites = %+v, want the last known state", got.Status.Sites)
	}
	stale := meta.FindStatusCondition(got.Status.Conditions, unifiv1alpha1.ConditionStaleForwards)
	if stale == nil || stale.Status != metav1.ConditionUnknown {
		t.Errorf("StaleForwards = %+v, want Unknown", stale)
	}
}

func TestConsoleValidation(t *testing.T) {
	tests := map[string]func(*unifiv1alpha1.ConsoleSpec){
		"plain HTTP":     func(s *unifiv1alpha1.ConsoleSpec) { s.URL = "http://192.168.1.1" },
		"URL with path":  func(s *unifiv1alpha1.ConsoleSpec) { s.URL = "https://192.168.1.1/network" },
		"bad cluster ID": func(s *unifiv1alpha1.ConsoleSpec) { s.ClusterID = "a/b" },
		"no sites":       func(s *unifiv1alpha1.ConsoleSpec) { s.Sites = nil },
		"duplicate site": func(s *unifiv1alpha1.ConsoleSpec) { s.Sites = append(s.Sites, s.Sites[0]) },
		"bad CIDR": func(s *unifiv1alpha1.ConsoleSpec) {
			s.Sites[0].Allow.PortForwards.Targets = []string{"10.50.0.0"}
		},
		"port too high": func(s *unifiv1alpha1.ConsoleSpec) {
			s.Sites[0].Allow.PortForwards.Ports = []unifiv1alpha1.PortRange{"70000"}
		},
		"bad CIDR for a zone pair": func(s *unifiv1alpha1.ConsoleSpec) {
			s.Sites[0].Allow.ZonePairs[0].Destinations = []string{"IoT"}
		},
		"bad port for a zone pair": func(s *unifiv1alpha1.ConsoleSpec) {
			s.Sites[0].Allow.ZonePairs[0].Ports = []unifiv1alpha1.PortRange{"0"}
		},
		"descending port range": func(s *unifiv1alpha1.ConsoleSpec) {
			s.Sites[0].Allow.PortForwards.ReservedPorts = []unifiv1alpha1.PortRange{"900-80"}
		},
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			object := newConsole("invalid", "https://192.168.1.1")
			change(&object.Spec)
			if err := k8s.Create(t.Context(), object); !apierrors.IsInvalid(err) {
				t.Errorf("err = %v, want Invalid", err)
				_ = k8s.Delete(t.Context(), object) // Only exists if the assertion failed.
			}
		})
	}
}
