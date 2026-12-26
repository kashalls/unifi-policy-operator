// Package unifi is a client for a local UniFi Network console. It can change port
// forwards and firewall policies, and only reads the rest.
package unifi

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	integrationPath = "/proxy/network/integration/v1"
	legacyPath      = "/proxy/network/api"

	requestTimeout   = 15 * time.Second
	maxResponseBytes = 10 << 20
	pageSize         = 200
)

// ErrUnauthorized means the console rejected the API key.
var ErrUnauthorized = errors.New("console rejected the API key")

// ErrNotOwned means an object no longer has the expected name.
var ErrNotOwned = errors.New("object was renamed or replaced")

// Site is a UniFi site.
type Site struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// InternalReference is the name that the undocumented API uses for the site.
	InternalReference string `json:"internalReference"`
}

// Zone is a firewall zone.
type Zone struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// PortForward is a port forward, as the undocumented API returns it.
type PortForward struct {
	ID            string `json:"_id,omitempty"`
	Name          string `json:"name"`
	Enabled       bool   `json:"enabled"`
	Protocol      string `json:"proto"`
	Port          string `json:"dst_port"`
	TargetAddress string `json:"fwd"`
	TargetPort    string `json:"fwd_port"`
	// Interface is the WAN that the forward listens on, such as "wan" or "wan2".
	Interface string `json:"pfwd_interface"`
}

// OriginUser marks a policy that was made through the UI or the API, as opposed to
// one that UniFi made itself.
const OriginUser = "USER_DEFINED"

// FirewallPolicy is a zone-based firewall policy. It leaves out the description
// and the logging settings, which do not affect traffic.
type FirewallPolicy struct {
	ID       string         `json:"id,omitempty"`
	Name     string         `json:"name"`
	Enabled  bool           `json:"enabled"`
	Metadata PolicyMetadata `json:"metadata,omitzero"`
	Action   struct {
		Type               string `json:"type"`
		AllowReturnTraffic bool   `json:"allowReturnTraffic"`
	} `json:"action"`
	Scope                 PolicyScope    `json:"ipProtocolScope"`
	Source                PolicyEndpoint `json:"source"`
	Destination           PolicyEndpoint `json:"destination"`
	ConnectionStateFilter []string       `json:"connectionStateFilter,omitempty"`
	IPsecFilter           string         `json:"ipsecFilter,omitempty"`
	Schedule              *struct {
		Mode string `json:"mode"`
	} `json:"schedule,omitempty"`
}

// PolicyMetadata says who made a policy.
type PolicyMetadata struct {
	Origin string `json:"origin"`
}

// storedPolicy adds the settings that FirewallPolicy leaves out.
type storedPolicy struct {
	FirewallPolicy
	Description       string `json:"description,omitempty"`
	LoggingEnabled    bool   `json:"loggingEnabled"`
	ReportFlowEnabled *bool  `json:"reportFlowEnabled,omitempty"`
}

// PolicyOrder holds the IDs of the user-defined policies between two zones, in the
// order that they apply. UniFi's own policies come between the two lists.
type PolicyOrder struct {
	BeforeSystem []string `json:"beforeSystemDefined"`
	AfterSystem  []string `json:"afterSystemDefined"`
}

// policyOrdering is how the API wraps a PolicyOrder.
type policyOrdering struct {
	Order PolicyOrder `json:"orderedFirewallPolicyIds"`
}

// PolicyScope is the IP version and protocol that a policy matches.
type PolicyScope struct {
	IPVersion      string          `json:"ipVersion"`
	ProtocolFilter *ProtocolFilter `json:"protocolFilter,omitempty"`
}

// ProtocolFilter matches a named protocol or a preset. Other types leave both empty.
// A preset has no MatchOpposite.
type ProtocolFilter struct {
	Type          string        `json:"type"`
	MatchOpposite *bool         `json:"matchOpposite,omitempty"`
	Protocol      *ProtocolName `json:"protocol,omitempty"`
	Preset        *ProtocolName `json:"preset,omitempty"`
}

// ProtocolName is the name of a protocol or of a preset.
type ProtocolName struct {
	Name string `json:"name"`
}

// PolicyEndpoint is one side of the traffic that a policy matches.
type PolicyEndpoint struct {
	ZoneID        string         `json:"zoneId"`
	TrafficFilter *TrafficFilter `json:"trafficFilter,omitempty"`
}

// TrafficFilter narrows an endpoint by address and port. Other types, such as
// networks and domains, leave both empty.
type TrafficFilter struct {
	Type             string      `json:"type"`
	IPAddressFilter  *IPFilter   `json:"ipAddressFilter,omitempty"`
	PortFilter       *PortFilter `json:"portFilter,omitempty"`
	MACAddressFilter string      `json:"macAddressFilter,omitempty"`
}

// IPFilter matches IP addresses. A filter by list leaves Items empty.
type IPFilter struct {
	Type          string      `json:"type"`
	MatchOpposite bool        `json:"matchOpposite"`
	Items         []IPMatcher `json:"items"`
}

// IPMatcher matches an address, a subnet, or a range, which leaves Value empty.
type IPMatcher struct {
	Type  string `json:"type"`
	Value string `json:"value,omitempty"`
	Start string `json:"start,omitempty"`
	Stop  string `json:"stop,omitempty"`
}

// PortFilter matches ports. A filter by list leaves Items empty.
type PortFilter struct {
	Type          string        `json:"type"`
	MatchOpposite bool          `json:"matchOpposite"`
	Items         []PortMatcher `json:"items"`
}

// PortMatcher matches a port, or a range, which leaves Value empty.
type PortMatcher struct {
	Type  string `json:"type"`
	Value int    `json:"value,omitempty"`
	Start int    `json:"start,omitempty"`
	Stop  int    `json:"stop,omitempty"`
}

// Client talks to one console.
type Client struct {
	baseURL string
	apiKey  string
	http    *http.Client
}

// New returns a client for the console at baseURL.
func New(baseURL, apiKey string, insecureSkipTLSVerify bool) *Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: insecureSkipTLSVerify, //nolint:gosec // opt-in: consoles ship a self-signed certificate
	}
	return &Client{
		baseURL: strings.TrimSuffix(baseURL, "/"),
		apiKey:  apiKey,
		http: &http.Client{
			Transport: transport,
			Timeout:   requestTimeout,
			// net/http forwards custom headers across redirects, which would
			// hand the API key to whatever host the response names.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// Close releases idle connections.
func (c *Client) Close() {
	c.http.CloseIdleConnections()
}

// Version returns the UniFi Network version.
func (c *Client) Version(ctx context.Context) (string, error) {
	var info struct {
		ApplicationVersion string `json:"applicationVersion"`
	}
	if err := c.do(ctx, http.MethodGet, integrationPath+"/info", nil, &info); err != nil {
		return "", err
	}
	return info.ApplicationVersion, nil
}

// Sites lists the sites on the console.
func (c *Client) Sites(ctx context.Context) ([]Site, error) {
	return list[Site](ctx, c, integrationPath+"/sites")
}

// Zones lists the firewall zones of a site.
func (c *Client) Zones(ctx context.Context, site Site) ([]Zone, error) {
	return list[Zone](ctx, c, integrationPath+"/sites/"+url.PathEscape(site.ID)+"/firewall/zones")
}

// FirewallPolicies lists the firewall policies of a site.
func (c *Client) FirewallPolicies(ctx context.Context, site Site) ([]FirewallPolicy, error) {
	return list[FirewallPolicy](ctx, c, policyPath(site, ""))
}

// CreateFirewallPolicy creates a firewall policy and returns it with its ID.
func (c *Client) CreateFirewallPolicy(ctx context.Context, site Site, policy FirewallPolicy) (FirewallPolicy, error) {
	body := storedPolicy{FirewallPolicy: writable(policy)}
	var created FirewallPolicy
	if err := c.do(ctx, http.MethodPost, policyPath(site, ""), body, &created); err != nil {
		return FirewallPolicy{}, err
	}
	return created, nil
}

// UpdateFirewallPolicy changes the policy with the ID and name of policy. It keeps the
// description and the logging settings.
func (c *Client) UpdateFirewallPolicy(ctx context.Context, site Site, policy FirewallPolicy) error {
	body, err := c.ownedPolicy(ctx, site, policy)
	if err != nil {
		return err
	}
	if body == nil {
		return fmt.Errorf("unifi: updating %q: %w", policy.Name, ErrNotOwned)
	}
	body.FirewallPolicy = writable(policy)
	return c.do(ctx, http.MethodPut, policyPath(site, policy.ID), body, nil)
}

// DeleteFirewallPolicy deletes the policy with the ID and name of policy. It is not an
// error if there is none with that ID.
func (c *Client) DeleteFirewallPolicy(ctx context.Context, site Site, policy FirewallPolicy) error {
	existing, err := c.ownedPolicy(ctx, site, policy)
	if err != nil || existing == nil {
		return err
	}
	return c.do(ctx, http.MethodDelete, policyPath(site, policy.ID), nil, nil)
}

// FirewallPolicyOrder returns the order of the policies from one zone to another.
func (c *Client) FirewallPolicyOrder(ctx context.Context, site Site, fromZoneID, toZoneID string) (PolicyOrder, error) {
	var ordering policyOrdering
	err := c.do(ctx, http.MethodGet, orderingPath(site, fromZoneID, toZoneID), nil, &ordering)
	return ordering.Order, err
}

// SetFirewallPolicyOrder replaces the order of the policies from one zone to another.
// It is an error if the console settles on a different order.
func (c *Client) SetFirewallPolicyOrder(
	ctx context.Context, site Site, fromZoneID, toZoneID string, order PolicyOrder,
) error {
	// The API requires both lists, and nil would be sent as null.
	order.BeforeSystem = append([]string{}, order.BeforeSystem...)
	order.AfterSystem = append([]string{}, order.AfterSystem...)
	var result policyOrdering
	path := orderingPath(site, fromZoneID, toZoneID)
	if err := c.do(ctx, http.MethodPut, path, policyOrdering{order}, &result); err != nil {
		return err
	}
	if !slices.Equal(result.Order.BeforeSystem, order.BeforeSystem) ||
		!slices.Equal(result.Order.AfterSystem, order.AfterSystem) {
		return errors.New("unifi: the console did not accept the order of the firewall policies")
	}
	return nil
}

// ownedPolicy reads a policy again right before a write, so that one which was renamed
// in the meantime is left alone. It returns nil if there is none.
func (c *Client) ownedPolicy(ctx context.Context, site Site, policy FirewallPolicy) (*storedPolicy, error) {
	policies, err := list[storedPolicy](ctx, c, policyPath(site, ""))
	if err != nil {
		return nil, err
	}
	index := slices.IndexFunc(policies, func(p storedPolicy) bool { return p.ID == policy.ID })
	if index < 0 {
		return nil, nil
	}
	if name := policies[index].Name; name != policy.Name {
		return nil, fmt.Errorf("unifi: %q is now %q: %w", policy.Name, name, ErrNotOwned)
	}
	return &policies[index], nil
}

// writable drops the fields that the console sets itself.
func writable(policy FirewallPolicy) FirewallPolicy {
	policy.ID, policy.Metadata = "", PolicyMetadata{}
	return policy
}

func policyPath(site Site, id string) string {
	path := integrationPath + "/sites/" + url.PathEscape(site.ID) + "/firewall/policies"
	if id != "" {
		path += "/" + url.PathEscape(id)
	}
	return path
}

func orderingPath(site Site, fromZoneID, toZoneID string) string {
	query := url.Values{"sourceFirewallZoneId": {fromZoneID}, "destinationFirewallZoneId": {toZoneID}}
	return policyPath(site, "ordering") + "?" + query.Encode()
}

// PortForwards lists the port forwards of a site through the undocumented API.
func (c *Client) PortForwards(ctx context.Context, site Site) ([]PortForward, error) {
	return legacy[PortForward](ctx, c, http.MethodGet, portForwardPath(site, ""), nil)
}

// CreatePortForward creates a port forward.
func (c *Client) CreatePortForward(ctx context.Context, site Site, forward PortForward) error {
	body := struct {
		PortForward
		Source string `json:"src"`
	}{forward, "any"}
	_, err := legacy[json.RawMessage](ctx, c, http.MethodPost, portForwardPath(site, ""), body)
	return err
}

// UpdatePortForward changes the port forward with the ID and name of forward. It
// sends back everything else as it was read, because it is not documented whether
// the API keeps fields that are left out.
func (c *Client) UpdatePortForward(ctx context.Context, site Site, forward PortForward) error {
	body, err := c.ownedPortForward(ctx, site, forward)
	if err != nil {
		return err
	}
	if body == nil {
		return fmt.Errorf("unifi: updating %q: %w", forward.Name, ErrNotOwned)
	}
	changes, err := json.Marshal(forward)
	if err != nil {
		return fmt.Errorf("unifi: %w", err)
	}
	if err := json.Unmarshal(changes, &body); err != nil {
		return fmt.Errorf("unifi: %w", err)
	}
	_, err = legacy[json.RawMessage](ctx, c, http.MethodPut, portForwardPath(site, forward.ID), body)
	return err
}

// DeletePortForward deletes the port forward with the ID and name of forward. It
// is not an error if there is none with that ID.
func (c *Client) DeletePortForward(ctx context.Context, site Site, forward PortForward) error {
	body, err := c.ownedPortForward(ctx, site, forward)
	if err != nil || body == nil {
		return err
	}
	_, err = legacy[json.RawMessage](ctx, c, http.MethodDelete, portForwardPath(site, forward.ID), nil)
	return err
}

// ownedPortForward reads a port forward again right before a write, so that one
// which was renamed in the meantime is left alone. It returns nil if there is none.
func (c *Client) ownedPortForward(
	ctx context.Context, site Site, forward PortForward,
) (map[string]json.RawMessage, error) {
	items, err := legacy[json.RawMessage](ctx, c, http.MethodGet, portForwardPath(site, ""), nil)
	if err != nil {
		return nil, err
	}
	for _, item := range items {
		var current PortForward
		if err := json.Unmarshal(item, &current); err != nil {
			return nil, fmt.Errorf("unifi: decoding a port forward: %w", err)
		}
		if current.ID != forward.ID {
			continue
		}
		if current.Name != forward.Name {
			return nil, fmt.Errorf("unifi: %q is now %q: %w", forward.Name, current.Name, ErrNotOwned)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(item, &fields); err != nil {
			return nil, fmt.Errorf("unifi: decoding a port forward: %w", err)
		}
		return fields, nil
	}
	return nil, nil
}

func portForwardPath(site Site, id string) string {
	path := legacyPath + "/s/" + url.PathEscape(site.InternalReference) + "/rest/portforward"
	if id != "" {
		path += "/" + url.PathEscape(id)
	}
	return path
}

// legacyMeta is the result that the undocumented API puts in every response.
type legacyMeta struct {
	Meta struct {
		Code    string `json:"rc"`
		Message string `json:"msg"`
	} `json:"meta"`
}

// legacy sends a request to the undocumented API.
func legacy[T any](ctx context.Context, c *Client, method, path string, body any) ([]T, error) {
	var result struct {
		legacyMeta
		Data []T `json:"data"`
	}
	if err := c.do(ctx, method, path, body, &result); err != nil {
		return nil, err
	}
	if result.Meta.Code != "ok" {
		return nil, fmt.Errorf("unifi: %s %s: result %q: %s", method, path, result.Meta.Code, result.Meta.Message)
	}
	return result.Data, nil
}

func list[T any](ctx context.Context, c *Client, path string) ([]T, error) {
	var items []T
	for {
		var page struct {
			Data       []T `json:"data"`
			TotalCount int `json:"totalCount"`
		}
		query := url.Values{
			"offset": {strconv.Itoa(len(items))},
			"limit":  {strconv.Itoa(pageSize)},
		}
		if err := c.do(ctx, http.MethodGet, path+"?"+query.Encode(), nil, &page); err != nil {
			return nil, err
		}
		items = append(items, page.Data...)
		if len(page.Data) == 0 || len(items) >= page.TotalCount {
			return items, nil
		}
	}
}

// do sends a request. It ignores the body of the response if dest is nil.
func (c *Client) do(ctx context.Context, method, path string, body, dest any) error {
	var payload io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("unifi: %w", err)
		}
		payload = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, payload)
	if err != nil {
		return fmt.Errorf("unifi: %w", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-Api-Key", c.apiKey)
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("unifi: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck // nothing to do about a failed close after a read

	content := io.LimitReader(resp.Body, maxResponseBytes)
	switch resp.StatusCode {
	case http.StatusOK, http.StatusCreated:
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("unifi: %s %s: %w (HTTP %d)", method, path, ErrUnauthorized, resp.StatusCode)
	default:
		var result struct {
			legacyMeta
			Message string `json:"message"`
		}
		if json.NewDecoder(content).Decode(&result) == nil {
			if message := cmp.Or(result.Meta.Message, result.Message); message != "" {
				return fmt.Errorf("unifi: %s %s: HTTP %d: %s", method, path, resp.StatusCode, message)
			}
		}
		return fmt.Errorf("unifi: %s %s: unexpected HTTP %d", method, path, resp.StatusCode)
	}

	if dest == nil {
		return nil
	}
	if err := json.NewDecoder(content).Decode(dest); err != nil {
		return fmt.Errorf("unifi: %s %s: decoding response: %w", method, path, err)
	}
	return nil
}
