package unifi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
)

var policySite = Site{ID: "site-1"}

const (
	policiesPath     = "/proxy/network/integration/v1/sites/site-1/firewall/policies"
	existingPolicies = `{"totalCount":2,"data":[
		{"id":"other","name":"mine","enabled":true},
		{"id":"p1","index":10000,"name":"k8s:lab/ns/scrape","enabled":false,
		 "description":"edited in UniFi","loggingEnabled":true,"reportFlowEnabled":false,
		 "metadata":{"origin":"USER_DEFINED"},"action":{"type":"BLOCK"},
		 "ipProtocolScope":{"ipVersion":"IPV4"},"schedule":{"mode":"EVERY_DAY"},
		 "source":{"zoneId":"zone-1"},"destination":{"zoneId":"zone-2"}}]}`

	// wantPolicy is testPolicy as the API spec wants it, without the logging settings.
	wantPolicy = `"name":"k8s:lab/ns/scrape","enabled":true,
		"action":{"type":"ALLOW","allowReturnTraffic":true},
		"ipProtocolScope":{"ipVersion":"IPV4","protocolFilter":{
			"type":"NAMED_PROTOCOL","matchOpposite":false,"protocol":{"name":"TCP"}}},
		"source":{"zoneId":"zone-1"},
		"destination":{"zoneId":"zone-2","trafficFilter":{"type":"IP_ADDRESS",
			"ipAddressFilter":{"type":"IP_ADDRESSES","matchOpposite":false,"items":[{"type":"SUBNET","value":"10.60.0.0/24"}]},
			"portFilter":{"type":"PORTS","matchOpposite":false,"items":[
				{"type":"PORT_NUMBER","value":80},{"type":"PORT_NUMBER_RANGE","start":90,"stop":99}]}}}`
)

func testPolicy() FirewallPolicy {
	policy := FirewallPolicy{
		ID: "p1", Name: "k8s:lab/ns/scrape", Enabled: true, Metadata: PolicyMetadata{Origin: OriginUser},
		Scope: PolicyScope{IPVersion: "IPV4", ProtocolFilter: &ProtocolFilter{
			Type: "NAMED_PROTOCOL", MatchOpposite: new(false), Protocol: &ProtocolName{Name: "TCP"},
		}},
		Source: PolicyEndpoint{ZoneID: "zone-1"},
		Destination: PolicyEndpoint{ZoneID: "zone-2", TrafficFilter: &TrafficFilter{
			Type:            "IP_ADDRESS",
			IPAddressFilter: &IPFilter{Type: "IP_ADDRESSES", Items: []IPMatcher{{Type: "SUBNET", Value: "10.60.0.0/24"}}},
			PortFilter: &PortFilter{Type: "PORTS", Items: []PortMatcher{
				{Type: "PORT_NUMBER", Value: 80}, {Type: "PORT_NUMBER_RANGE", Start: 90, Stop: 99},
			}},
		}},
	}
	policy.Action.Type, policy.Action.AllowReturnTraffic = "ALLOW", true
	return policy
}

// recordPolicyWrites serves existingPolicies and records the writes. It answers like the
// API spec says, which is with 201 to a POST and with no body to a DELETE.
func recordPolicyWrites(t *testing.T) (*Client, *[]string) {
	t.Helper()
	var writes []string
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			respond(t, w, existingPolicies)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		writes = append(writes, r.Method+" "+r.URL.Path+" "+string(body))
		switch r.Method {
		case http.MethodPost:
			w.WriteHeader(http.StatusCreated)
			respond(t, w, `{"id":"new","name":"k8s:lab/ns/scrape"}`)
		case http.MethodPut:
			respond(t, w, `{}`)
		}
	})
	return client, &writes
}

func checkBody(t *testing.T, fields map[string]json.RawMessage, want string) {
	t.Helper()
	var wantFields map[string]any
	if err := json.Unmarshal([]byte(want), &wantFields); err != nil {
		t.Fatal(err)
	}
	// Encoding both from a map sorts the keys at every level.
	encoded, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	var gotFields map[string]any
	if err := json.Unmarshal(encoded, &gotFields); err != nil {
		t.Fatal(err)
	}
	gotText, errGot := json.Marshal(gotFields)
	wantText, errWant := json.Marshal(wantFields)
	if errGot != nil || errWant != nil {
		t.Fatal(errGot, errWant)
	}
	if string(gotText) != string(wantText) {
		t.Errorf("body =\n%s\nwant\n%s", gotText, wantText)
	}
}

func TestCreateFirewallPolicy(t *testing.T) {
	client, writes := recordPolicyWrites(t)
	created, err := client.CreateFirewallPolicy(t.Context(), policySite, testPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if created.ID != "new" {
		t.Errorf("created = %+v", created)
	}
	checkBody(t, splitWrite(t, *writes, "POST "+policiesPath), `{"loggingEnabled":false,`+wantPolicy+`}`)
}

func TestUpdateFirewallPolicyKeepsOnlyWhatDoesNotAffectTraffic(t *testing.T) {
	client, writes := recordPolicyWrites(t)
	if err := client.UpdateFirewallPolicy(t.Context(), policySite, testPolicy()); err != nil {
		t.Fatal(err)
	}
	checkBody(t, splitWrite(t, *writes, "PUT "+policiesPath+"/p1"),
		`{"description":"edited in UniFi","loggingEnabled":true,"reportFlowEnabled":false,`+wantPolicy+`}`)
}

func TestDeleteFirewallPolicy(t *testing.T) {
	client, writes := recordPolicyWrites(t)
	if err := client.DeleteFirewallPolicy(t.Context(), policySite, testPolicy()); err != nil {
		t.Fatal(err)
	}
	gone := testPolicy()
	gone.ID = "gone"
	if err := client.DeleteFirewallPolicy(t.Context(), policySite, gone); err != nil {
		t.Errorf("deleting one that is gone: %v", err)
	}
	if want := []string{"DELETE " + policiesPath + "/p1 "}; !slices.Equal(*writes, want) {
		t.Errorf("writes = %q, want %q", *writes, want)
	}
}

func TestWritesLeaveRenamedPoliciesAlone(t *testing.T) {
	client, writes := recordPolicyWrites(t)
	renamed := testPolicy()
	renamed.ID = "other"
	if err := client.UpdateFirewallPolicy(t.Context(), policySite, renamed); !errors.Is(err, ErrNotOwned) {
		t.Errorf("update: err = %v", err)
	}
	if err := client.DeleteFirewallPolicy(t.Context(), policySite, renamed); !errors.Is(err, ErrNotOwned) {
		t.Errorf("delete: err = %v", err)
	}
	gone := testPolicy()
	gone.ID = "gone"
	if err := client.UpdateFirewallPolicy(t.Context(), policySite, gone); !errors.Is(err, ErrNotOwned) {
		t.Errorf("updating one that is gone: err = %v", err)
	}
	if len(*writes) != 0 {
		t.Errorf("writes = %q, want none", *writes)
	}
}

func TestFirewallPolicyOrder(t *testing.T) {
	const (
		order   = `{"orderedFirewallPolicyIds":{"beforeSystemDefined":["a","b"],"afterSystemDefined":[]}}`
		another = `{"orderedFirewallPolicyIds":{"beforeSystemDefined":["b","a"],"afterSystemDefined":[]}}`
	)
	answer := order
	var sent string
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		if r.URL.Path != policiesPath+"/ordering" || query.Get("sourceFirewallZoneId") != "zone-1" ||
			query.Get("destinationFirewallZoneId") != "zone-2" {
			t.Errorf("URL = %s", r.URL)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		sent = string(body)
		respond(t, w, answer)
	})

	got, err := client.FirewallPolicyOrder(t.Context(), policySite, "zone-1", "zone-2")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.BeforeSystem, []string{"a", "b"}) || len(got.AfterSystem) != 0 {
		t.Errorf("order = %+v", got)
	}

	want := PolicyOrder{BeforeSystem: []string{"a", "b"}}
	if err := client.SetFirewallPolicyOrder(t.Context(), policySite, "zone-1", "zone-2", want); err != nil {
		t.Fatal(err)
	}
	if sent != order {
		t.Errorf("sent = %s, want %s", sent, order)
	}
	answer = another
	if err := client.SetFirewallPolicyOrder(t.Context(), policySite, "zone-1", "zone-2", want); err == nil {
		t.Error("want an error when the console keeps another order")
	}
}

func TestOfficialErrorsNameTheReason(t *testing.T) {
	client := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		respond(t, w, `{"statusCode":400,"statusName":"BAD_REQUEST","message":"Zone is unknown"}`)
	})
	_, err := client.CreateFirewallPolicy(t.Context(), policySite, testPolicy())
	if err == nil || !strings.Contains(err.Error(), "Zone is unknown") {
		t.Errorf("err = %v, want the reason from the console", err)
	}
}
