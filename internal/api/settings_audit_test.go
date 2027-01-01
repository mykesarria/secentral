package api

import "testing"

func TestPanelAuditMessageDoesNotClaimFailedServiceStarted(t *testing.T) {
	event := SettingsAuditEvent{
		Action: "service.start", TargetType: "service", TargetID: "suricata",
		Outcome: "failure",
	}
	if got := panelAuditMessage(event); got != "Falha ao iniciar serviço: suricata" {
		t.Fatalf("message = %q", got)
	}
}

func TestPanelAuditMessagePreservesSuccessfulServiceLabel(t *testing.T) {
	event := SettingsAuditEvent{
		Action: "service.start", TargetType: "service", TargetID: "suricata",
		Outcome: "success",
	}
	if got := panelAuditMessage(event); got != "Serviço iniciado: suricata" {
		t.Fatalf("message = %q", got)
	}
}

func TestPanelAuditMessageMarksGenericMutationFailure(t *testing.T) {
	event := SettingsAuditEvent{
		Action: "network.dhcp.update", TargetType: "network", TargetID: "dhcp",
		Outcome: "failure",
	}
	if got := panelAuditMessage(event); got != "Falha ao executar network.dhcp.update: dhcp" {
		t.Fatalf("message = %q", got)
	}
}
