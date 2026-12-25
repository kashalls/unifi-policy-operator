package console

import (
	"net/netip"
	"slices"
	"testing"

	unifiv1alpha1 "github.com/kashalls/unifi-policy-operator/api/v1alpha1"
	"github.com/kashalls/unifi-policy-operator/internal/unifi"
)

func TestStaleForwards(t *testing.T) {
	serviceIPs := map[netip.Addr]struct{}{netip.MustParseAddr("10.50.0.10"): {}}
	tests := map[string]struct {
		forward unifi.PortForward
		want    bool
	}{
		"Service holds the IP":        {forward: unifi.PortForward{Name: "a", TargetAddress: "10.50.0.10"}},
		"no Service holds the IP":     {forward: unifi.PortForward{Name: "a", TargetAddress: "10.50.0.11"}, want: true},
		"outside the targets":         {forward: unifi.PortForward{Name: "a", TargetAddress: "10.60.0.11"}},
		"created by this cluster":     {forward: unifi.PortForward{Name: "k8s:lab/ns/a", TargetAddress: "10.50.0.11"}},
		"leftover of this cluster":    {forward: unifi.PortForward{ID: "left", Name: "k8s:lab/ns/a"}, want: true},
		"created by another cluster":  {forward: unifi.PortForward{Name: "k8s:lab2/ns/a", TargetAddress: "10.50.0.11"}, want: true},
		"target is not an IP address": {forward: unifi.PortForward{Name: "a", TargetAddress: ""}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			// Host bits are set on purpose: the CRD's cidr format accepts them.
			got, err := staleForwards([]unifi.PortForward{tt.forward}, []unifi.PortForward{{ID: "left", Name: "k8s:lab/ns/a"}}, "lab", []string{"10.50.0.1/24"}, serviceIPs)
			if err != nil {
				t.Fatal(err)
			}
			if (len(got) == 1) != tt.want {
				t.Errorf("stale = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestByName(t *testing.T) {
	name := func(s string) string { return s }
	items := []string{"Dmz", "IoT", "IoT"}
	if got, err := byName(items, "Dmz", name); err != nil || got != "Dmz" {
		t.Errorf("got %q, %v", got, err)
	}
	for _, missing := range []string{"dmz", "IoT"} {
		if _, err := byName(items, missing, name); err == nil {
			t.Errorf("%q: want an error", missing)
		}
	}
}

func TestZoneNames(t *testing.T) {
	got := zoneNames([]unifiv1alpha1.ZonePair{{From: "Dmz", To: "IoT"}, {From: "IoT", To: "Dmz"}, {From: "Dmz", To: "External"}})
	if want := []string{"Dmz", "External", "IoT"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
