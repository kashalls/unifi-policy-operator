package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	// Import all Kubernetes client auth plugins (e.g. Azure, GCP, OIDC, etc.)
	// to ensure that exec-entrypoint and run can make use of them.

	_ "k8s.io/client-go/plugin/pkg/client/auth"

	uberzap "go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	unifiv1alpha1 "github.com/kashalls/unifi-policy-operator/api/v1alpha1"
	"github.com/kashalls/unifi-policy-operator/internal/controller/console"
)

var (
	scheme   = runtime.NewScheme()
	setupLog = ctrl.Log.WithName("setup")
)

// Populated via -ldflags at build time.
var (
	version = "dev"
	commit  = "unknown"
)

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(unifiv1alpha1.AddToScheme(scheme))
}

func main() {
	var metricsAddr string
	var enableLeaderElection bool
	var logLevel, logFormat string

	flag.StringVar(&metricsAddr, "metrics-bind-address", ":8081", "The address the metrics endpoint binds to "+
		"(plain HTTP). The /healthz and /readyz probes are co-hosted on this same listener, so the "+
		"controller exposes a single operational port.")
	flag.BoolVar(&enableLeaderElection, "leader-elect", false,
		"Enable leader election for controller manager. "+
			"Enabling this will ensure there is only one active controller manager.")
	flag.StringVar(&logLevel, "log-level", "info",
		"Log level for the controller (debug, info, warn, error)")
	flag.StringVar(&logFormat, "log-format", "logfmt",
		"Log output format (logfmt, json)")

	opts := zap.Options{}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()

	if err := applyLogLevel(&opts, logLevel); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := applyLogFormat(&opts, logFormat); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))

	controllerNamespace := os.Getenv("CONTROLLER_NAMESPACE")
	if controllerNamespace == "" {
		controllerNamespace = "unifi-policy-operator"
	}

	setupLog.Info("starting unifi-policy-operator",
		"version", version,
		"commit", commit,
		"namespace", controllerNamespace,
		"leaderElection", enableLeaderElection)

	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme:  scheme,
		Metrics: metricsserver.Options{BindAddress: metricsAddr},
		// The dedicated health-probe server is disabled; probes are co-hosted on
		// the metrics listener above.
		HealthProbeBindAddress:  "0",
		LeaderElection:          enableLeaderElection,
		LeaderElectionID:        "unifi-policy-operator.unifi.ok8.sh",
		LeaderElectionNamespace: controllerNamespace,
		// Credentials only ever live in the controller namespace, so the Secret
		// informer needs only a namespaced Role, not cluster-wide Secret access.
		Cache: cache.Options{
			ByObject: map[client.Object]cache.ByObject{
				&corev1.Secret{}: {Namespaces: map[string]cache.Config{controllerNamespace: {}}},
			},
		},
	})
	if err != nil {
		setupLog.Error(err, "unable to create manager")
		os.Exit(1)
	}

	if err := (&console.Reconciler{
		Client:    mgr.GetClient(),
		Namespace: controllerNamespace,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "Console")
		os.Exit(1)
	}

	// mgr.AddHealthzCheck and AddReadyzCheck only feed controller-runtime's
	// dedicated probe server, which is disabled, so the probes are registered on
	// the metrics server instead.
	for _, path := range []string{"/healthz", "/readyz"} {
		if err := mgr.AddMetricsServerExtraHandler(path, healthz.CheckHandler{Checker: healthz.Ping}); err != nil {
			setupLog.Error(err, "unable to set up probe", "path", path)
			os.Exit(1)
		}
	}

	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		setupLog.Error(err, "problem running manager")
		os.Exit(1)
	}
}

// applyLogLevel maps the --log-level flag onto the zap options. "debug" also
// enables the development preset (verbose object encoding, stack traces from
// warn, no sampling). --log-level takes precedence over --zap-log-level.
func applyLogLevel(opts *zap.Options, level string) error {
	var lvl zapcore.Level
	switch strings.ToLower(level) {
	case "debug":
		opts.Development = true
		lvl = zapcore.DebugLevel
	case "info":
		lvl = zapcore.InfoLevel
	case "warn":
		lvl = zapcore.WarnLevel
	case "error":
		lvl = zapcore.ErrorLevel
	default:
		return fmt.Errorf("invalid --log-level %q: must be one of debug, info, warn, error", level)
	}
	opts.Level = uberzap.NewAtomicLevelAt(lvl)
	return nil
}

// applyLogFormat picks the encoder for --log-format. Setting Encoder directly
// bypasses the flag-driven time encoder default, so RFC3339 is applied here.
// --log-format takes precedence over --zap-encoder.
func applyLogFormat(opts *zap.Options, format string) error {
	rfc3339 := func(ec *zapcore.EncoderConfig) {
		ec.EncodeTime = zapcore.RFC3339TimeEncoder
	}
	switch strings.ToLower(format) {
	case "logfmt":
		zap.ConsoleEncoder(rfc3339)(opts)
	case "json":
		zap.JSONEncoder(rfc3339)(opts)
	default:
		return fmt.Errorf("invalid --log-format %q: must be one of logfmt, json", format)
	}
	return nil
}
