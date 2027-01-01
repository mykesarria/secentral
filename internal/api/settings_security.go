// Kernel-parameter and installed-component inspection endpoints.
package api

import (
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"github.com/secentral/secentral/internal/model"
)

type kernelParamResponse struct {
	Key         string `json:"key"`
	Value       string `json:"value"`
	Expected    string `json:"expected"`
	Ok          bool   `json:"ok"`
	Description string `json:"description"`
}

type expectedKernelParam struct {
	key, expected, description string
}

func expectedKernelParamsForMode(mode model.OperatingMode) []expectedKernelParam {
	forwarding := "0"
	forwardDescription := "Encaminhamento desativado no modo Host"
	if mode.IsGateway() {
		forwarding = "1"
		forwardDescription = "Encaminhamento entre interfaces no modo Gateway"
	}
	return []expectedKernelParam{
		{"net.ipv4.ip_forward", forwarding, forwardDescription + " (IPv4)"},
		{"net.ipv6.conf.all.forwarding", forwarding, forwardDescription + " (IPv6)"},
		{"net.netfilter.nf_conntrack_acct", "1", "Contabilização de bytes/pacotes por conexão"},
		{"net.core.rmem_max", "≥ 1048576", "Buffer máximo de recepção de socket"},
		{"net.core.wmem_max", "≥ 1048576", "Buffer máximo de envio de socket"},
		{"net.ipv4.conf.all.rp_filter", "1", "Reverse path filtering (anti-spoofing)"},
		{"net.ipv4.conf.default.rp_filter", "1", "Novas interfaces herdam reverse path filtering"},
		{"net.ipv4.conf.all.accept_redirects", "0", "ICMP redirects desativados (IPv4)"},
		{"net.ipv4.conf.default.accept_redirects", "0", "Novas interfaces não aceitam ICMP redirects (IPv4)"},
		{"net.ipv4.conf.all.secure_redirects", "0", "Secure redirects desativados (IPv4)"},
		{"net.ipv4.conf.default.secure_redirects", "0", "Novas interfaces não aceitam secure redirects"},
		{"net.ipv4.conf.all.send_redirects", "0", "Emissão de ICMP redirects desativada"},
		{"net.ipv4.conf.default.send_redirects", "0", "Novas interfaces não emitem ICMP redirects"},
		{"net.ipv4.conf.all.accept_source_route", "0", "Source routing desativado (IPv4)"},
		{"net.ipv4.conf.default.accept_source_route", "0", "Novas interfaces rejeitam source routing (IPv4)"},
		{"net.ipv6.conf.all.accept_redirects", "0", "ICMPv6 redirects desativados"},
		{"net.ipv6.conf.default.accept_redirects", "0", "Novas interfaces não aceitam ICMPv6 redirects"},
		{"net.ipv6.conf.all.accept_source_route", "0", "Source routing desativado (IPv6)"},
		{"net.ipv6.conf.default.accept_source_route", "0", "Novas interfaces rejeitam source routing (IPv6)"},
		{"net.ipv4.tcp_syncookies", "1", "SYN cookies habilitados contra filas SYN abusivas"},
		{"net.ipv4.icmp_echo_ignore_broadcasts", "1", "Echo ICMP para broadcast ignorado"},
		{"net.ipv4.icmp_ignore_bogus_error_responses", "1", "Erros ICMP inválidos ignorados"},
		{"net.ipv4.conf.all.log_martians", "1", "Pacotes com origem impossível são registrados"},
	}
}

func (h *SettingsHandler) KernelParams(w http.ResponseWriter, r *http.Request) {
	mode := h.loadGeneralSettings(r.Context()).Mode
	var params []kernelParamResponse
	for _, p := range expectedKernelParamsForMode(mode) {
		val := readSysctlValue(r.Context(), p.key)
		ok := val == p.expected
		if strings.HasPrefix(p.expected, "≥ ") {
			threshold := p.expected[len("≥ "):]
			if n := parseSint64(val); n >= parseSint64(threshold) {
				ok = true
			}
		}
		params = append(params, kernelParamResponse{
			Key: p.key, Value: val, Expected: p.expected,
			Ok: ok, Description: p.description,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"mode": mode, "params": params})
}

// ── GET /api/settings/components — Real binary detection ──────

type componentResponse struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Status  string `json:"status"`
	Path    string `json:"path"`
}

func (h *SettingsHandler) Components(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	checks := []struct {
		name, binary string
		versionArg   []string
	}{
		{"nftables", "nft", []string{"--version"}},
		{"Unbound", "unbound", []string{"-V"}},
		{"Suricata", "suricata", []string{"--build-info"}},
		{"dnsmasq", "dnsmasq", []string{"--version"}},
	}

	var comps []componentResponse
	// This handler can only answer while the Manager process is alive. The
	// executable path is still verified so a deleted/replaced running binary is
	// reported honestly instead of receiving an unconditional green status.
	managerPath := settingsSelfPath()
	managerStatus := "ok"
	if executableInfo, statErr := os.Stat(managerPath); statErr != nil || executableInfo.IsDir() {
		managerStatus = "error"
	}
	comps = append(comps, componentResponse{
		Name: "SECENTRAL Manager", Version: h.buildInfo.Version,
		Status: managerStatus, Path: managerPath,
	})

	for _, c := range checks {
		path, err := exec.LookPath(c.binary)
		if err != nil {
			comps = append(comps, componentResponse{
				Name: c.name, Version: "—", Status: "missing", Path: "not found",
			})
			continue
		}
		ver := "instalado"
		status := "ok"
		if out, commandErr := exec.CommandContext(ctx, path, c.versionArg...).CombinedOutput(); commandErr == nil {
			line := strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
			if line != "" {
				ver = line
			}
		} else {
			// The Manager is deliberately sandboxed. A version probe can be denied
			// even while the component is installed and operational under the
			// privileged Net-Daemon. Presence of the executable is the installation
			// signal; probe failure must not create a false system alert.
			ver = "instalado (versão indisponível no sandbox)"
		}
		comps = append(comps, componentResponse{
			Name: c.name, Version: ver, Status: status, Path: path,
		})
	}

	comps = append(comps, componentResponse{
		Name: "Go Runtime", Version: runtime.Version(),
		Status: "ok", Path: "embedded",
	})

	writeJSON(w, http.StatusOK, map[string]any{"components": comps})
}

// ── POST /api/settings/diagnostic/{tool} — Real diagnostics ──
