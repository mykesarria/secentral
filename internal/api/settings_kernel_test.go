package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/secentral/secentral/internal/model"
)

func TestExpectedKernelParamsRespectOperatingMode(t *testing.T) {
	tests := []struct {
		name string
		mode model.OperatingMode
		want string
	}{
		{name: "host", mode: model.ModeHost, want: "0"},
		{name: "gateway", mode: model.ModeGateway, want: "1"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			params := expectedKernelParamsForMode(test.mode)
			seen := map[string]bool{}
			for _, param := range params {
				if seen[param.key] {
					t.Fatalf("kernel parameter %q is duplicated", param.key)
				}
				seen[param.key] = true
			}
			for _, key := range []string{"net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding"} {
				found := false
				for _, param := range params {
					if param.key == key {
						found = true
						if param.expected != test.want {
							t.Fatalf("mode %s expectation for %s = %q, want %q", test.mode, key, param.expected, test.want)
						}
					}
				}
				if !found {
					t.Fatalf("missing kernel parameter %q", key)
				}
			}
		})
	}
}

func TestAssignedInterfacesAreDeterministicAndRejectAmbiguousPrimaryRoles(t *testing.T) {
	profiles := map[string]model.InterfaceProfile{
		"enp3s0": {Name: "enp3s0", Role: "wan"},
		"enp1s0": {Name: "enp1s0", Role: "wan"},
		"enp2s0": {Name: "enp2s0", Role: "lan"},
	}
	_, wan, lan := assignedInterfaces(profiles)
	if wan != "enp1s0" || lan != "enp2s0" {
		t.Fatalf("assignedInterfaces selected WAN=%q LAN=%q", wan, lan)
	}
	if err := validatePrimaryInterfaceAssignments(model.ModeGateway, profiles); err == nil {
		t.Fatal("ambiguous primary WAN assignment was accepted")
	}
}

func TestSettingsExclusiveOperationRejectsConcurrentMutation(t *testing.T) {
	handler := &SettingsHandler{operationSem: make(chan struct{}, 1)}
	firstResponse := httptest.NewRecorder()
	release, ok := handler.beginExclusiveOperation(firstResponse)
	if !ok {
		t.Fatal("first operation was rejected")
	}
	defer release()

	secondResponse := httptest.NewRecorder()
	if secondRelease, secondOK := handler.beginExclusiveOperation(secondResponse); secondOK || secondRelease != nil {
		t.Fatal("concurrent Settings operation was accepted")
	}
	if secondResponse.Code != 409 {
		t.Fatalf("status = %d, want 409", secondResponse.Code)
	}
}

func TestSettingsServiceOperationsAreSerializedPerService(t *testing.T) {
	handler := &SettingsHandler{serviceOps: make(map[string]struct{})}
	firstResponse := httptest.NewRecorder()
	releaseSuricata, ok := handler.beginServiceOperation(firstResponse, "suricata")
	if !ok {
		t.Fatal("first Suricata operation was rejected")
	}
	defer releaseSuricata()

	unboundResponse := httptest.NewRecorder()
	releaseUnbound, ok := handler.beginServiceOperation(unboundResponse, "unbound")
	if !ok {
		t.Fatalf("Unbound was blocked by unrelated Suricata operation: %s", unboundResponse.Body.String())
	}
	releaseUnbound()

	secondSuricataResponse := httptest.NewRecorder()
	if release, accepted := handler.beginServiceOperation(secondSuricataResponse, "suricata"); accepted || release != nil {
		t.Fatal("concurrent operation for the same service was accepted")
	}
	if secondSuricataResponse.Code != http.StatusConflict {
		t.Fatalf("status = %d, want %d", secondSuricataResponse.Code, http.StatusConflict)
	}
}
