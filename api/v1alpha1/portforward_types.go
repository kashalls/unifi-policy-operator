package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	// ConditionAccepted is True when the console's allowlist permits the request
	// and everything it refers to exists. A PortForward also needs a free WAN port.
	ConditionAccepted = "Accepted"
	// ConditionProgrammed is True when the console matches the request.
	ConditionProgrammed = "Programmed"
)

const (
	// ReasonAccepted means the request passed every check.
	ReasonAccepted = "Accepted"
	// ReasonConsoleNotFound means the Console does not exist.
	ReasonConsoleNotFound = "ConsoleNotFound"
	// ReasonSiteNotFound means the Console does not list the site, or UniFi does not have it.
	ReasonSiteNotFound = "SiteNotFound"
	// ReasonNotAllowed means the site's allowlist does not permit the request.
	ReasonNotAllowed = "NotAllowed"
	// ReasonTargetNotFound means the target has no address to forward to.
	ReasonTargetNotFound = "TargetNotFound"
	// ReasonConflict means something else holds the WAN port.
	ReasonConflict = "Conflict"

	// ReasonObserveOnly means a change is planned but not made, because the Console is
	// in Observe mode or the operator cannot make changes of this kind yet.
	ReasonObserveOnly = "ObserveOnly"
	// ReasonInSync means the console already matches the request.
	ReasonInSync = "InSync"
	// ReasonProgrammingFailed means the console refused a change, or it could not be made.
	ReasonProgrammingFailed = "ProgrammingFailed"
	// ReasonNotAccepted means nothing is planned because the request was not accepted.
	ReasonNotAccepted = "NotAccepted"
)

// Protocol is a transport protocol.
// +kubebuilder:validation:Enum=TCP;UDP;TCP_UDP
type Protocol string

const (
	// ProtocolTCP is TCP.
	ProtocolTCP Protocol = "TCP"
	// ProtocolUDP is UDP.
	ProtocolUDP Protocol = "UDP"
	// ProtocolTCPUDP is both TCP and UDP.
	ProtocolTCPUDP Protocol = "TCP_UDP"
)

// PlannedAction is a change that would bring the console in line with the request.
// +kubebuilder:validation:Enum=None;Create;Update;Delete
type PlannedAction string

const (
	// ActionNone means there is nothing to change.
	ActionNone PlannedAction = "None"
	// ActionCreate means the object would be created.
	ActionCreate PlannedAction = "Create"
	// ActionUpdate means the existing object would be changed.
	ActionUpdate PlannedAction = "Update"
	// ActionDelete means the existing object would be removed.
	ActionDelete PlannedAction = "Delete"
)

// PortForwardSpec defines a port forward on the primary WAN.
//
// +kubebuilder:validation:XValidation:rule="has(self.targetRef) != has(self.target)",message="exactly one of targetRef and target is required"
type PortForwardSpec struct {
	// ConsoleRef names the Console, and the site on it, that gets the forward.
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="consoleRef is immutable"
	ConsoleRef ConsoleReference `json:"consoleRef"`

	// Protocol to forward.
	// +kubebuilder:default=TCP
	// +optional
	Protocol Protocol `json:"protocol,omitempty"`

	// Port is the WAN port.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	Port int32 `json:"port"`

	// TargetRef names a LoadBalancer Service in the same namespace.
	// +optional
	TargetRef *ServiceReference `json:"targetRef,omitempty"`

	// Target is a fixed address, for hosts outside Kubernetes. The operator
	// cannot tell when such a host is gone, so prefer targetRef.
	// +optional
	Target *AddressTarget `json:"target,omitempty"`
}

// ConsoleReference names a Console and a site on it.
type ConsoleReference struct {
	// Name of the Console.
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`

	// Site is the name of the site. It may be left out if the Console lists only one.
	// +kubebuilder:validation:MinLength=1
	// +optional
	Site string `json:"site,omitempty"`
}

// ServiceReference names a port of a LoadBalancer Service.
type ServiceReference struct {
	// Kind of the target.
	// +kubebuilder:validation:Enum=Service
	// +kubebuilder:default=Service
	// +optional
	Kind string `json:"kind,omitempty"`

	// Name of the Service.
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`

	// Port of the Service. It must serve the forward's protocol.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	Port int32 `json:"port"`
}

// AddressTarget is a fixed address and port.
type AddressTarget struct {
	// Address is an IPv4 address.
	// +kubebuilder:validation:Format=ipv4
	Address string `json:"address"`

	// Port on the address.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	Port int32 `json:"port"`
}

// PortForwardStatus is the observed state of a PortForward.
type PortForwardStatus struct {
	// ObservedGeneration is the generation that this status describes.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// Site is the name of the site that the forward belongs to.
	// +optional
	Site string `json:"site,omitempty"`

	// Target is the address and port that the target resolved to.
	// +optional
	Target string `json:"target,omitempty"`

	// PlannedAction is the change that is still to be made on the console.
	// +optional
	PlannedAction PlannedAction `json:"plannedAction,omitempty"`

	// Conditions describe the state of the forward.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// PortForward asks for a port forward on a UniFi console.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Protocol",type=string,JSONPath=`.spec.protocol`
// +kubebuilder:printcolumn:name="Port",type=integer,JSONPath=`.spec.port`
// +kubebuilder:printcolumn:name="Target",type=string,JSONPath=`.status.target`
// +kubebuilder:printcolumn:name="Accepted",type=string,JSONPath=`.status.conditions[?(@.type=="Accepted")].reason`
// +kubebuilder:printcolumn:name="Plan",type=string,JSONPath=`.status.plannedAction`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type PortForward struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   PortForwardSpec   `json:"spec"`
	Status PortForwardStatus `json:"status,omitempty"`
}

// PortForwardList contains a list of PortForward.
//
// +kubebuilder:object:root=true
type PortForwardList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []PortForward `json:"items"`
}
