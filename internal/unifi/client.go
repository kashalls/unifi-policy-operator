// Package unifi is a client for a local UniFi Network console. It can change port
// forwards and only reads the rest.
package unifi

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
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

// ErrNotOwned means a port forward no longer has the expected name.
var ErrNotOwned = errors.New("port forward was renamed or replaced")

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
	ID       string `json:"id"`
	Name     string `json:"name"`
	Enabled  bool   `json:"enabled"`
	Metadata struct {
		Origin string `json:"origin"`
	} `json:"metadata"`
	Action struct {
		Type               string `json:"type"`
		AllowReturnTraffic bool   `json:"allowReturnTraffic"`
	} `json:"action"`
	Scope                 PolicyScope    `json:"ipProtocolScope"`
	Source                PolicyEndpoint `json:"source"`
	Destination           PolicyEndpoint `json:"destination"`
	ConnectionStateFilter []string       `json:"connectionStateFilter"`
	IPsecFilter           string         `json:"ipsecFilter"`
	Schedule              *struct {
		Mode string `json:"mode"`
	} `json:"schedule"`
}

// PolicyScope is the IP version and protocol that a policy matches.
type PolicyScope struct {
	IPVersion      string          `json:"ipVersion"`
	ProtocolFilter *ProtocolFilter `json:"protocolFilter"`
}

// ProtocolFilter matches a named protocol or a preset. Other types leave both empty.
type ProtocolFilter struct {
	Type          string        `json:"type"`
	MatchOpposite bool          `json:"matchOpposite"`
	Protocol      *ProtocolName `json:"protocol"`
	Preset        *ProtocolName `json:"preset"`
}

// ProtocolName is the name of a protocol or of a preset.
type ProtocolName struct {
	Name string `json:"name"`
}

// PolicyEndpoint is one side of the traffic that a policy matches.
type PolicyEndpoint struct {
	ZoneID        string         `json:"zoneId"`
	TrafficFilter *TrafficFilter `json:"trafficFilter"`
}

// TrafficFilter narrows an endpoint by address and port. Other types, such as
// networks and domains, leave both empty.
type TrafficFilter struct {
	Type             string      `json:"type"`
	IPAddressFilter  *IPFilter   `json:"ipAddressFilter"`
	PortFilter       *PortFilter `json:"portFilter"`
	MACAddressFilter string      `json:"macAddressFilter"`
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
	Value string `json:"value"`
	Start string `json:"start"`
	Stop  string `json:"stop"`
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
	Value int    `json:"value"`
	Start int    `json:"start"`
	Stop  int    `json:"stop"`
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
	return list[FirewallPolicy](ctx, c, integrationPath+"/sites/"+url.PathEscape(site.ID)+"/firewall/policies")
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
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("unifi: %s %s: %w (HTTP %d)", method, path, ErrUnauthorized, resp.StatusCode)
	default:
		var result legacyMeta
		if json.NewDecoder(content).Decode(&result) == nil && result.Meta.Message != "" {
			return fmt.Errorf("unifi: %s %s: HTTP %d: %s", method, path, resp.StatusCode, result.Meta.Message)
		}
		return fmt.Errorf("unifi: %s %s: unexpected HTTP %d", method, path, resp.StatusCode)
	}

	if err := json.NewDecoder(content).Decode(dest); err != nil {
		return fmt.Errorf("unifi: %s %s: decoding response: %w", method, path, err)
	}
	return nil
}
