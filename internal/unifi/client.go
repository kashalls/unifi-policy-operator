// Package unifi is a read-only client for a local UniFi Network console.
package unifi

import (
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
	ID            string `json:"_id"`
	Name          string `json:"name"`
	Enabled       bool   `json:"enabled"`
	Protocol      string `json:"proto"`
	Port          string `json:"dst_port"`
	TargetAddress string `json:"fwd"`
	TargetPort    string `json:"fwd_port"`
	// Interface is the WAN that the forward listens on, such as "wan" or "wan2".
	Interface string `json:"pfwd_interface"`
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
	if err := c.get(ctx, integrationPath+"/info", nil, &info); err != nil {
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

// PortForwards lists the port forwards of a site through the undocumented API.
func (c *Client) PortForwards(ctx context.Context, site Site) ([]PortForward, error) {
	var body struct {
		Meta struct {
			Code    string `json:"rc"`
			Message string `json:"msg"`
		} `json:"meta"`
		Data []PortForward `json:"data"`
	}
	path := legacyPath + "/s/" + url.PathEscape(site.InternalReference) + "/rest/portforward"
	if err := c.get(ctx, path, nil, &body); err != nil {
		return nil, err
	}
	if body.Meta.Code != "ok" {
		return nil, fmt.Errorf("unifi: GET %s: result %q: %s", path, body.Meta.Code, body.Meta.Message)
	}
	return body.Data, nil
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
		if err := c.get(ctx, path, query, &page); err != nil {
			return nil, err
		}
		items = append(items, page.Data...)
		if len(page.Data) == 0 || len(items) >= page.TotalCount {
			return items, nil
		}
	}
}

func (c *Client) get(ctx context.Context, path string, query url.Values, dest any) error {
	target := c.baseURL + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return fmt.Errorf("unifi: %w", err)
	}
	req.Header.Set("X-Api-Key", c.apiKey)
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("unifi: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck // nothing to do about a failed close after a read

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("unifi: GET %s: %w (HTTP %d)", path, ErrUnauthorized, resp.StatusCode)
	default:
		return fmt.Errorf("unifi: GET %s: unexpected HTTP %d", path, resp.StatusCode)
	}

	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(dest); err != nil {
		return fmt.Errorf("unifi: GET %s: decoding response: %w", path, err)
	}
	return nil
}
