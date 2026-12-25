package unifi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

const testKey = "secret-key"

func newTestClient(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	client := New(server.URL+"/", testKey, true)
	t.Cleanup(client.Close)
	return client
}

func respond(t *testing.T, w io.Writer, body string) {
	t.Helper()
	if _, err := io.WriteString(w, body); err != nil {
		t.Error(err)
	}
}

func TestVersion(t *testing.T) {
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("X-Api-Key"); got != testKey {
			t.Errorf("X-Api-Key = %q, want %q", got, testKey)
		}
		if want := "/proxy/network/integration/v1/info"; r.URL.Path != want {
			t.Errorf("path = %q, want %q", r.URL.Path, want)
		}
		respond(t, w, `{"applicationVersion":"11.1.67"}`)
	})
	got, err := client.Version(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got != "11.1.67" {
		t.Errorf("version = %q", got)
	}
}

func TestSitesReadsEveryPage(t *testing.T) {
	const total = pageSize + 5
	requests := 0
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		requests++
		offset, err := strconv.Atoi(r.URL.Query().Get("offset"))
		if err != nil {
			t.Errorf("offset: %v", err)
		}
		var data []Site
		for i := offset; i < min(offset+pageSize, total); i++ {
			data = append(data, Site{ID: strconv.Itoa(i)})
		}
		if err := json.NewEncoder(w).Encode(map[string]any{"data": data, "totalCount": total}); err != nil {
			t.Error(err)
		}
	})
	sites, err := client.Sites(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(sites) != total || sites[total-1].ID != strconv.Itoa(total-1) {
		t.Errorf("got %d sites, want %d in order", len(sites), total)
	}
	if requests != 2 {
		t.Errorf("made %d requests, want 2", requests)
	}
}

func TestPortForwards(t *testing.T) {
	tests := map[string]struct {
		body    string
		want    int
		wantErr bool
	}{
		"ok": {
			body: `{"meta":{"rc":"ok"},"data":[{"_id":"1","name":"game","enabled":true,"dst_port":"25565","fwd":"10.0.0.5","fwd_port":"25565","proto":"tcp"}]}`,
			want: 1,
		},
		"none":        {body: `{"meta":{"rc":"ok"},"data":[]}`},
		"api error":   {body: `{"meta":{"rc":"error","msg":"api.err.NoSiteContext"},"data":[]}`, wantErr: true},
		"wrong shape": {body: `{}`, wantErr: true},
		"not JSON":    {body: `<html>`, wantErr: true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				if want := "/proxy/network/api/s/abc/rest/portforward"; r.URL.Path != want {
					t.Errorf("path = %q, want %q", r.URL.Path, want)
				}
				respond(t, w, tt.body)
			})
			forwards, err := client.PortForwards(t.Context(), Site{ID: "id", InternalReference: "abc"})
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if len(forwards) != tt.want {
				t.Errorf("got %d forwards, want %d", len(forwards), tt.want)
			}
		})
	}
}

func TestStatusErrors(t *testing.T) {
	for status, unauthorized := range map[int]bool{
		http.StatusUnauthorized:        true,
		http.StatusForbidden:           true,
		http.StatusNotFound:            false,
		http.StatusInternalServerError: false,
	} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			client := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) })
			_, err := client.Version(t.Context())
			if err == nil {
				t.Fatal("want an error")
			}
			if got := errors.Is(err, ErrUnauthorized); got != unauthorized {
				t.Errorf("errors.Is(err, ErrUnauthorized) = %v, want %v", got, unauthorized)
			}
		})
	}
}

func TestRedirectDoesNotLeakTheKey(t *testing.T) {
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the redirect was followed")
	}))
	t.Cleanup(other.Close)
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusFound)
	})
	if _, err := client.Version(t.Context()); err == nil {
		t.Error("want an error")
	}
}

func TestCertificateIsVerifiedByDefault(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("a request was sent over an unverified connection")
	}))
	t.Cleanup(server.Close)
	client := New(server.URL, testKey, false)
	t.Cleanup(client.Close)
	if _, err := client.Version(t.Context()); err == nil {
		t.Error("want an error")
	}
}
