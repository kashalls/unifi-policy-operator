package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	// ConditionReady is True when the console is reachable and every site and
	// zone named in the spec exists on it.
	ConditionReady = "Ready"
	// ConditionStaleForwards is True when at least one port forward has nothing
	// in the cluster behind it.
	ConditionStaleForwards = "StaleForwards"
	// ConditionStalePolicies is True when at least one firewall policy with this
	// cluster's marker has no FirewallPolicy.
	ConditionStalePolicies = "StalePolicies"
)

const (
	// ReasonResolved means every site and zone in the spec was found.
	ReasonResolved = "Resolved"
	// ReasonReferenceNotFound means a site or zone in the spec is missing or ambiguous.
	ReasonReferenceNotFound = "ReferenceNotFound"
	// ReasonCredentialsUnavailable means the credentials Secret or its key is missing.
	ReasonCredentialsUnavailable = "CredentialsUnavailable"
	// ReasonUnauthorized means the console rejected the API key.
	ReasonUnauthorized = "Unauthorized"
	// ReasonConsoleUnreachable means a request to the console failed.
	ReasonConsoleUnreachable = "ConsoleUnreachable"

	// ReasonStaleForwardsFound means stale forwards are listed in status.
	ReasonStaleForwardsFound = "StaleForwardsFound"
	// ReasonNoStaleForwards means no stale forwards were found.
	ReasonNoStaleForwards = "NoStaleForwards"
	// ReasonStalePoliciesFound means stale policies are listed in status.
	ReasonStalePoliciesFound = "StalePoliciesFound"
	// ReasonNoStalePolicies means no stale policies were found.
	ReasonNoStalePolicies = "NoStalePolicies"
	// ReasonNotChecked means the forwards or policies were not read.
	ReasonNotChecked = "NotChecked"
)

// Mode is what the operator does with the changes it plans.
// +kubebuilder:validation:Enum=Observe;Enforce
type Mode string

const (
	// ModeObserve reports planned changes without making them.
	ModeObserve Mode = "Observe"
	// ModeEnforce makes the planned changes.
	ModeEnforce Mode = "Enforce"
)

// ConsoleSpec defines the connection to a UniFi console and what the cluster
// may do on each of its sites.
type ConsoleSpec struct {
	// URL is the local address of the console, for example https://192.168.1.1.
	// +kubebuilder:validation:Pattern=`^https://[^/?#@\s]+/?$`
	URL string `json:"url"`

	// InsecureSkipTLSVerify disables verification of the console's certificate.
	// Anyone able to intercept the connection can then read the API key.
	// +optional
	InsecureSkipTLSVerify bool `json:"insecureSkipTLSVerify,omitempty"`

	// Mode is Observe to only report planned changes, or Enforce to make them.
	// +kubebuilder:default=Observe
	// +optional
	Mode Mode `json:"mode,omitempty"`

	// ClusterID identifies this cluster in the names of the objects it creates.
	// It must be unique among the clusters that share the console: in Enforce
	// mode, two clusters with the same ID remove each other's objects.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	ClusterID string `json:"clusterID"`

	// CredentialsSecretRef names a Secret in the operator's namespace that holds
	// a local UniFi API key.
	CredentialsSecretRef SecretKeyReference `json:"credentialsSecretRef"`

	// Sites lists the sites the cluster may use. Other sites are off limits.
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	Sites []Site `json:"sites"`
}

// SecretKeyReference selects a key of a Secret in the operator's namespace.
type SecretKeyReference struct {
	// Name of the Secret.
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`

	// Key within the Secret.
	// +kubebuilder:default=apiKey
	// +kubebuilder:validation:MinLength=1
	// +optional
	Key string `json:"key,omitempty"`
}

// Site is a UniFi site and what the cluster may do on it.
type Site struct {
	// Name of the site, as shown in UniFi.
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`

	// Allow lists what the cluster may do on the site. Nothing is allowed by default.
	// +optional
	Allow Allow `json:"allow,omitempty,omitzero"`
}

// Allow is an allowlist. Anything it does not name is denied.
type Allow struct {
	// Namespaces selects the namespaces whose resources may use the site. None
	// may if it is left out, and an empty selector allows all of them.
	// +optional
	Namespaces *metav1.LabelSelector `json:"namespaces,omitempty"`

	// PortForwards limits port forwards.
	// +optional
	PortForwards PortForwardAllow `json:"portForwards,omitempty,omitzero"`

	// ZonePairs lists the firewall zone pairs that may have policies. A policy has
	// to fit within a single entry.
	// +listType=atomic
	// +kubebuilder:validation:MaxItems=64
	// +optional
	ZonePairs []ZonePair `json:"zonePairs,omitempty"`
}

// PortForwardAllow limits port forwards.
type PortForwardAllow struct {
	// Targets lists the CIDRs that forwards may point at. List only the
	// LoadBalancer pool: a forward into this range that matches no Service is
	// reported as stale.
	// +listType=set
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:Format=cidr
	// +optional
	Targets []string `json:"targets,omitempty"`

	// Ports lists the WAN ports that may be forwarded.
	// +listType=set
	// +kubebuilder:validation:MaxItems=64
	// +optional
	Ports []PortRange `json:"ports,omitempty"`

	// ReservedPorts lists WAN ports that may never be forwarded, even if ports
	// includes them. Use it for services on the gateway itself, such as a VPN server.
	// +listType=set
	// +kubebuilder:validation:MaxItems=64
	// +optional
	ReservedPorts []PortRange `json:"reservedPorts,omitempty"`
}

// PortRange is a port, such as "443", or an inclusive range, such as "30000-30100".
//
// +kubebuilder:validation:MaxLength=11
// +kubebuilder:validation:Pattern=`^[1-9][0-9]{0,4}(-[1-9][0-9]{0,4})?$`
// +kubebuilder:validation:XValidation:rule="self.split('-').all(p, int(p) <= 65535) && int(self.split('-')[0]) <= int(self.split('-')[size(self.split('-')) - 1])",message="must be a port up to 65535 or an ascending range"
type PortRange string

// ZonePair is a direction of traffic between two firewall zones.
type ZonePair struct {
	// From is the name of the source zone.
	// +kubebuilder:validation:MinLength=1
	From string `json:"from"`

	// To is the name of the destination zone.
	// +kubebuilder:validation:MinLength=1
	To string `json:"to"`

	// Destinations lists the CIDRs in the destination zone that policies may open.
	// None may be opened if it is left out.
	// +listType=set
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:Format=cidr
	// +optional
	Destinations []string `json:"destinations,omitempty"`

	// Ports lists the destination ports that policies may open. None may be opened
	// if it is left out.
	// +listType=set
	// +kubebuilder:validation:MaxItems=16
	// +optional
	Ports []PortRange `json:"ports,omitempty"`
}

// ConsoleStatus is the observed state of a Console.
type ConsoleStatus struct {
	// ObservedGeneration is the generation that this status describes.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// NetworkVersion is the version of UniFi Network on the console.
	// +optional
	NetworkVersion string `json:"networkVersion,omitempty"`

	// Sites lists the sites that were found. It keeps the last known state while
	// the console is unreachable.
	// +listType=map
	// +listMapKey=name
	// +optional
	Sites []SiteStatus `json:"sites,omitempty"`

	// Conditions describe the state of the console.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// SiteStatus is the observed state of a site.
type SiteStatus struct {
	// Name of the site.
	Name string `json:"name"`

	// ID of the site in the UniFi API.
	ID string `json:"id"`

	// Zones lists the zones named in the spec that were found.
	// +listType=map
	// +listMapKey=name
	// +optional
	Zones []ZoneStatus `json:"zones,omitempty"`

	// StaleForwards lists port forwards that nothing in the cluster uses. Either
	// the operator did not create them, and they point into the allowed targets at
	// an IP that no LoadBalancer Service holds, or their PortForward is gone.
	// +listType=map
	// +listMapKey=id
	// +optional
	StaleForwards []ForwardStatus `json:"staleForwards,omitempty"`

	// StalePolicies lists firewall policies with this cluster's marker that no
	// FirewallPolicy accounts for.
	// +listType=map
	// +listMapKey=id
	// +optional
	StalePolicies []PolicyStatus `json:"stalePolicies,omitempty"`
}

// ZoneStatus is a resolved firewall zone.
type ZoneStatus struct {
	// Name of the zone.
	Name string `json:"name"`

	// ID of the zone in the UniFi API.
	ID string `json:"id"`
}

// ForwardStatus describes a port forward found on the console.
type ForwardStatus struct {
	// ID of the forward in the UniFi API.
	ID string `json:"id"`

	// Name of the forward.
	Name string `json:"name"`

	// Enabled reports whether the forward is active.
	Enabled bool `json:"enabled"`

	// Protocol of the forward, as UniFi reports it.
	Protocol string `json:"protocol"`

	// Port is the WAN port or ports.
	Port string `json:"port"`

	// Target is the address and port that the forward points at.
	Target string `json:"target"`
}

// PolicyStatus describes a firewall policy found on the console.
type PolicyStatus struct {
	// ID of the policy in the UniFi API.
	ID string `json:"id"`

	// Name of the policy.
	Name string `json:"name"`

	// Enabled reports whether the policy is active.
	Enabled bool `json:"enabled"`
}

// Console is a UniFi console that the cluster may partly manage.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster
// +kubebuilder:printcolumn:name="URL",type=string,JSONPath=`.spec.url`
// +kubebuilder:printcolumn:name="Mode",type=string,JSONPath=`.spec.mode`
// +kubebuilder:printcolumn:name="Version",type=string,JSONPath=`.status.networkVersion`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Stale",type=string,JSONPath=`.status.conditions[?(@.type=="StaleForwards")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type Console struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   ConsoleSpec   `json:"spec"`
	Status ConsoleStatus `json:"status,omitempty"`
}

// ConsoleList contains a list of Console.
//
// +kubebuilder:object:root=true
type ConsoleList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Console `json:"items"`
}
