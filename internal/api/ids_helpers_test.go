package api

import "testing"

func TestWarningForSuricataSourceDoesNotMisattributeAnotherSourceFailure(t *testing.T) {
	warnings := []string{
		"O catálogo online do suricata-update não pôde ser renovado.",
		"Fonte selecionada ptrules/open não está disponível no catálogo local do suricata-update e foi ignorada nesta atualização.",
	}
	if got := warningForSuricataSource(warnings, "et/open"); got != "" {
		t.Fatalf("et/open inherited ptrules error: %q", got)
	}
	if got := warningForSuricataSource(warnings, "ptrules/open"); got == "" {
		t.Fatal("ptrules/open did not receive its own source warning")
	}
}

func TestGlobalSuricataUpdateWarningsKeepsCatalogHealthWithoutDuplicatingSourceCards(t *testing.T) {
	warnings := []string{
		"O catálogo online do suricata-update não pôde ser renovado.",
		"Fonte selecionada ptrules/open não está disponível no catálogo local.",
	}
	global := globalSuricataUpdateWarnings(warnings)
	if len(global) != 1 || global[0] != warnings[0] {
		t.Fatalf("unexpected global warnings: %#v", global)
	}
}
