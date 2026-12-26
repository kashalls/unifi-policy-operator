package console

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"

	unifiv1alpha1 "github.com/kashalls/unifi-policy-operator/api/v1alpha1"
	"github.com/kashalls/unifi-policy-operator/internal/unifi"
)

// loadBalancerIPs returns the IPs that LoadBalancer Services hold.
func (r *Reconciler) loadBalancerIPs(ctx context.Context) (map[netip.Addr]struct{}, error) {
	var services corev1.ServiceList
	if err := r.List(ctx, &services); err != nil {
		return nil, fmt.Errorf("console: listing Services: %w", err)
	}
	ips := map[netip.Addr]struct{}{}
	for _, service := range services.Items {
		if service.Spec.Type != corev1.ServiceTypeLoadBalancer {
			continue
		}
		for _, ingress := range service.Status.LoadBalancer.Ingress {
			if ip, err := netip.ParseAddr(ingress.IP); err == nil {
				ips[ip] = struct{}{}
			}
		}
	}
	return ips, nil
}

// staleForwards returns the leftovers, and the forwards without this cluster's
// marker that point into targets at an IP that no Service holds.
func staleForwards(
	forwards, leftovers []unifi.PortForward, clusterID string, targets []string, serviceIPs map[netip.Addr]struct{},
) ([]unifiv1alpha1.ForwardStatus, error) {
	prefixes, err := parsePrefixes(targets)
	if err != nil {
		return nil, err
	}

	var stale []unifiv1alpha1.ForwardStatus
	for _, forward := range forwards {
		if isOwned(forward.Name, clusterID) {
			if !slices.Contains(leftovers, forward) {
				continue
			}
		} else {
			ip, err := netip.ParseAddr(forward.TargetAddress)
			if err != nil || !prefixesContain(prefixes, ip) {
				continue
			}
			if _, held := serviceIPs[ip]; held {
				continue
			}
		}
		stale = append(stale, unifiv1alpha1.ForwardStatus{
			ID:       forward.ID,
			Name:     forward.Name,
			Enabled:  forward.Enabled,
			Protocol: forward.Protocol,
			Port:     forward.Port,
			Target:   net.JoinHostPort(forward.TargetAddress, forward.TargetPort),
		})
	}
	slices.SortFunc(stale, func(a, b unifiv1alpha1.ForwardStatus) int { return cmp.Compare(a.ID, b.ID) })
	return stale, nil
}

// markerScheme starts the names of the objects that any cluster owns.
const markerScheme = "k8s:"

// markerPrefix starts the names of the objects that this cluster owns.
func markerPrefix(clusterID string) string {
	return markerScheme + clusterID + "/"
}

func isOwned(name, clusterID string) bool {
	return strings.HasPrefix(name, markerPrefix(clusterID))
}

func parsePrefixes(targets []string) ([]netip.Prefix, error) {
	prefixes := make([]netip.Prefix, 0, len(targets))
	for _, target := range targets {
		prefix, err := netip.ParsePrefix(target)
		if err != nil {
			return nil, fmt.Errorf("console: allowed target: %w", err)
		}
		prefixes = append(prefixes, prefix.Masked())
	}
	return prefixes, nil
}

func prefixesContain(prefixes []netip.Prefix, ip netip.Addr) bool {
	return slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(ip) })
}
