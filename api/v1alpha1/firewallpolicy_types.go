package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// ReasonZoneNotFound means UniFi does not have a zone that the request names.
const ReasonZoneNotFound = "ZoneNotFound"

// PolicyAction is what a firewall policy does with matching traffic.
// +kubebuilder:validation:Enum=Allow
type PolicyAction string

// PolicyActionAllow lets the traffic through.
const PolicyActionAllow PolicyAction = "Allow"

// IPv4Range is an IPv4 address, such as "10.60.0.5", or a CIDR, such as "10.60.0.0/24".
//
// +kubebuilder:validation:MaxLength=18
// +kubebuilder:validation:XValidation:rule="isCIDR(self) ? cidr(self).ip().family() == 4 : (isIP(self) && ip(self).family() == 4)",message="must be an IPv4 address or CIDR"
type IPv4Range string

// FirewallPolicySpec defines a firewall policy between two zones.
type FirewallPolicySpec struct {
	// ConsoleRef names the Console, and the site on it, that gets the policy.
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="consoleRef is immutable"
	ConsoleRef ConsoleReference `json:"consoleRef"`

	// Action for matching traffic. Only Allow is supported, so that removing a
	// policy never opens access.
	// +kubebuilder:default=Allow
	// +optional
	Action PolicyAction `json:"action,omitempty"`

	// Protocol to match.
	// +kubebuilder:default=TCP
	// +optional
	Protocol Protocol `json:"protocol,omitempty"`

	// Source is where the traffic comes from.
	Source PolicySource `json:"source"`

	// Destination is where the traffic goes.
	Destination PolicyDestination `json:"destination"`
}

// PolicySource matches where traffic comes from.
type PolicySource struct {
	// Zone is the name of the source zone.
	// +kubebuilder:validation:MinLength=1
	Zone string `json:"zone"`

	// Addresses limits the policy to these sources. The whole zone matches if it
	// is left out.
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=64
	// +optional
	Addresses []IPv4Range `json:"addresses,omitempty"`
}

// PolicyDestination matches where traffic goes.
type PolicyDestination struct {
	// Zone is the name of the destination zone.
	// +kubebuilder:validation:MinLength=1
	Zone string `json:"zone"`

	// Addresses that may be reached.
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=64
	Addresses []IPv4Range `json:"addresses"`

	// Ports that may be reached.
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=64
	Ports []PortRange `json:"ports"`
}

// FirewallPolicyStatus is the observed state of a FirewallPolicy.
type FirewallPolicyStatus struct {
	// ObservedGeneration is the generation that this status describes.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// Site is the name of the site that the policy belongs to.
	// +optional
	Site string `json:"site,omitempty"`

	// PlannedAction is the change that is still to be made on the console.
	// +optional
	PlannedAction PlannedAction `json:"plannedAction,omitempty"`

	// Conditions describe the state of the policy.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// FirewallPolicy asks for a firewall policy on a UniFi console. The operator only
// reports what it would change, whatever the mode of the Console.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:path=firewallpolicies
// +kubebuilder:printcolumn:name="Protocol",type=string,JSONPath=`.spec.protocol`
// +kubebuilder:printcolumn:name="From",type=string,JSONPath=`.spec.source.zone`
// +kubebuilder:printcolumn:name="To",type=string,JSONPath=`.spec.destination.zone`
// +kubebuilder:printcolumn:name="Accepted",type=string,JSONPath=`.status.conditions[?(@.type=="Accepted")].reason`
// +kubebuilder:printcolumn:name="Plan",type=string,JSONPath=`.status.plannedAction`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type FirewallPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   FirewallPolicySpec   `json:"spec"`
	Status FirewallPolicyStatus `json:"status,omitempty"`
}

// FirewallPolicyList contains a list of FirewallPolicy.
//
// +kubebuilder:object:root=true
type FirewallPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []FirewallPolicy `json:"items"`
}
