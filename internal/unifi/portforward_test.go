package unifi

import (
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
)

var testSite = Site{InternalReference: "abc"}

const (
	collectionPath = "/proxy/network/api/s/abc/rest/portforward"
	existingBody   = `{"meta":{"rc":"ok"},"data":[
		{"_id":"other","name":"mine"},
		{"_id":"f1","name":"k8s:lab/ns/game","enabled":false,"proto":"tcp","dst_port":"1","fwd":"10.0.0.5","fwd_port":"1",
		 "pfwd_interface":"wan","src_limiting_enabled":true,"src_firewall_group_ids":["g1"],"big":12345678901234567890}]}`
)

func testForward() PortForward {
	return PortForward{
		ID: "f1", Name: "k8s:lab/ns/game", Enabled: true, Protocol: "udp", Port: "2",
		TargetAddress: "10.0.0.6", TargetPort: "3", Interface: "wan",
	}
}

// recordWrites serves existingBody and records the writes.
func recordWrites(t *testing.T) (*Client, *[]string) {
	t.Helper()
	var writes []string
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			respond(t, w, existingBody)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		if len(body) > 0 && r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("Content-Type = %q", r.Header.Get("Content-Type"))
		}
		writes = append(writes, r.Method+" "+r.URL.Path+" "+string(body))
		respond(t, w, `{"meta":{"rc":"ok"},"data":[]}`)
	})
	return client, &writes
}

// splitWrite checks that there was one write to the path, and decodes its body.
func splitWrite(t *testing.T, writes []string, request string) map[string]json.RawMessage {
	t.Helper()
	if len(writes) != 1 {
		t.Fatalf("writes = %q, want one", writes)
	}
	body, found := strings.CutPrefix(writes[0], request+" ")
	if !found {
		t.Fatalf("write = %q, want %s", writes[0], request)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(body), &fields); err != nil {
		t.Fatal(err)
	}
	return fields
}

func TestCreatePortForward(t *testing.T) {
	client, writes := recordWrites(t)
	forward := testForward()
	forward.ID = ""
	if err := client.CreatePortForward(t.Context(), testSite, forward); err != nil {
		t.Fatal(err)
	}
	fields := splitWrite(t, *writes, "POST "+collectionPath)
	// These are the fields that were tested against a real console.
	want := []string{"dst_port", "enabled", "fwd", "fwd_port", "name", "pfwd_interface", "proto", "src"}
	if got := slices.Sorted(maps.Keys(fields)); !slices.Equal(got, want) {
		t.Errorf("fields = %v, want %v", got, want)
	}
	if string(fields["src"]) != `"any"` {
		t.Errorf("src = %s", fields["src"])
	}
}

func TestUpdatePortForwardKeepsOtherFields(t *testing.T) {
	client, writes := recordWrites(t)
	if err := client.UpdatePortForward(t.Context(), testSite, testForward()); err != nil {
		t.Fatal(err)
	}
	fields := splitWrite(t, *writes, "PUT "+collectionPath+"/f1")
	for key, want := range map[string]string{
		"enabled": "true", "proto": `"udp"`, "dst_port": `"2"`, "fwd": `"10.0.0.6"`, "fwd_port": `"3"`,
		"src_limiting_enabled": "true", "src_firewall_group_ids": `["g1"]`, "big": "12345678901234567890",
	} {
		if got := string(fields[key]); got != want {
			t.Errorf("%s = %s, want %s", key, got, want)
		}
	}
}

func TestDeletePortForward(t *testing.T) {
	client, writes := recordWrites(t)
	if err := client.DeletePortForward(t.Context(), testSite, testForward()); err != nil {
		t.Fatal(err)
	}
	if want := []string{"DELETE " + collectionPath + "/f1 "}; !slices.Equal(*writes, want) {
		t.Errorf("writes = %q, want %q", *writes, want)
	}

	gone := testForward()
	gone.ID = "gone"
	if err := client.DeletePortForward(t.Context(), testSite, gone); err != nil {
		t.Errorf("deleting one that is gone: %v", err)
	}
	if len(*writes) != 1 {
		t.Errorf("writes = %q, want no more", *writes)
	}
}

func TestWritesLeaveRenamedForwardsAlone(t *testing.T) {
	client, writes := recordWrites(t)
	renamed := testForward()
	renamed.ID = "other"
	if err := client.UpdatePortForward(t.Context(), testSite, renamed); !errors.Is(err, ErrNotOwned) {
		t.Errorf("update: err = %v", err)
	}
	if err := client.DeletePortForward(t.Context(), testSite, renamed); !errors.Is(err, ErrNotOwned) {
		t.Errorf("delete: err = %v", err)
	}
	if len(*writes) != 0 {
		t.Errorf("writes = %q, want none", *writes)
	}
}

func TestWriteErrorsNameTheReason(t *testing.T) {
	client := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		respond(t, w, `{"meta":{"rc":"error","msg":"api.err.Invalid"},"data":[]}`)
	})
	err := client.CreatePortForward(t.Context(), testSite, testForward())
	if err == nil || !strings.Contains(err.Error(), "api.err.Invalid") {
		t.Errorf("err = %v, want the reason from the console", err)
	}
}
