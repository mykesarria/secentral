package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/secentral/secentral/internal/model"
)

var tetragonPolicyDir = "/etc/tetragon/tetragon.tp.d"
var tetragonConfigDir = "/etc/tetragon"

type tetragonManagedPolicy struct {
	ID      string
	Title   string
	Mode    string
	File    string
	Content string
}

// These policies are intentionally observability-only. No matchActions that
// alter or terminate execution are present; enforcement remains an explicit S8
// concern. Content is fixed in the privileged daemon and is never supplied by
// the browser.
var tetragonManagedPolicies = []tetragonManagedPolicy{
	{
		ID:    "observe-sensitive-paths",
		Title: "Observar caminhos sensíveis",
		Mode:  "observability",
		File:  "secentral-observe-sensitive-paths.yaml",
		Content: `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "secentral-observe-sensitive-paths"
spec:
  kprobes:
  - call: "security_file_permission"
    syscall: false
    args:
    - index: 0
      type: "file"
    - index: 1
      type: "int"
    selectors:
    - matchArgs:
      - index: 0
        operator: "Prefix"
        values:
        - "/etc/secentral"
        - "/usr/local/bin/secentral-"
        - "/etc/systemd/system"
        - "/etc/ssh"
      - index: 1
        operator: "Equal"
        values:
        - "2"
`,
	},
	{
		ID:    "observe-privilege-change",
		Title: "Observar mudanças de privilégio",
		Mode:  "observability",
		File:  "secentral-observe-privilege-change.yaml",
		Content: `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "secentral-observe-privilege-change"
spec:
  kprobes:
  - call: "security_bprm_committed_creds"
    syscall: false
    selectors:
    - matchCapabilityChanges:
      - type: Effective
        operator: In
        isNamespaceCapability: false
        values:
        - "CAP_SETUID"
        - "CAP_SETGID"
        - "CAP_SYS_ADMIN"
        - "CAP_SYS_MODULE"
        - "CAP_SYS_PTRACE"
        - "CAP_BPF"
`,
	},
}

func tetragonPolicyByID(id string) (tetragonManagedPolicy, bool) {
	id = strings.TrimSpace(id)
	for _, policy := range tetragonManagedPolicies {
		if policy.ID == id {
			return policy, true
		}
	}
	return tetragonManagedPolicy{}, false
}

func tetragonPolicyStatuses(installed bool, serviceStatus string) []model.TetragonPolicyStatus {
	statuses := make([]model.TetragonPolicyStatus, 0, len(tetragonManagedPolicies))
	for _, policy := range tetragonManagedPolicies {
		statuses = append(statuses, tetragonPolicyStatus(policy, installed, serviceStatus))
	}
	return statuses
}

func tetragonPolicyStatus(policy tetragonManagedPolicy, installed bool, serviceStatus string) model.TetragonPolicyStatus {
	status := model.TetragonPolicyStatus{
		ID:      policy.ID,
		Title:   policy.Title,
		Mode:    policy.Mode,
		Managed: true,
	}
	if !installed {
		status.Detail = "Tetragon não está instalado; a política será disponibilizada quando o módulo estiver presente."
		return status
	}
	path := filepath.Join(tetragonPolicyDir, policy.File)
	if err := validateRootOwnedRegularFile(path, false); errors.Is(err, os.ErrNotExist) {
		status.Detail = "Desativada. Nenhum arquivo de política gerenciado está instalado."
		return status
	} else if err != nil {
		status.Managed = false
		status.Drifted = true
		status.Detail = "O arquivo da política não atende às permissões/posse exigidas pelo SECENTRAL."
		return status
	}
	data, err := os.ReadFile(path)
	if err != nil {
		status.Managed = false
		status.Drifted = true
		status.Detail = "O arquivo da política existe, mas não pôde ser lido."
		return status
	}
	status.Enabled = true
	if !bytes.Equal(normalizePolicyBytes(data), normalizePolicyBytes([]byte(policy.Content))) {
		status.Managed = false
		status.Drifted = true
		status.Detail = "Drift detectado: o arquivo difere da política fixa do SECENTRAL e não será sobrescrito automaticamente."
		return status
	}
	if serviceStatus == "active" {
		status.Detail = "Persistida no diretório gerenciado; o serviço Tetragon está em execução e permaneceu estável após a última alteração gerenciada."
	} else {
		status.RestartRequired = true
		status.Detail = "Persistida no diretório gerenciado; será carregada no próximo início do Tetragon."
	}
	return status
}

func normalizePolicyBytes(data []byte) []byte {
	return bytes.TrimSpace(bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n")))
}

func (d *Dispatcher) updateTetragonPolicy(ctx context.Context, request model.TetragonPolicyUpdateRequest) (model.TetragonPolicyUpdateResult, error) {
	if !d.tetragonMu.TryLock() {
		return model.TetragonPolicyUpdateResult{}, errors.New("another Tetragon policy change is already running")
	}
	defer d.tetragonMu.Unlock()

	policy, ok := tetragonPolicyByID(request.ID)
	if !ok {
		return model.TetragonPolicyUpdateResult{}, fmt.Errorf("policy %q is not managed by SECENTRAL", request.ID)
	}
	if _, installed := executablePath("tetragon"); !installed {
		return model.TetragonPolicyUpdateResult{}, errors.New("Tetragon is not installed")
	}
	if err := ensureTrustedTetragonPolicyDir(); err != nil {
		return model.TetragonPolicyUpdateResult{}, err
	}

	serviceStatus, err := d.sysd.ServiceStatus(ctx, "tetragon")
	if err != nil {
		return model.TetragonPolicyUpdateResult{}, fmt.Errorf("read Tetragon service status: %w", err)
	}
	path := filepath.Join(tetragonPolicyDir, policy.File)
	previous, existed, err := readManagedTetragonPolicy(path, policy)
	if err != nil {
		return model.TetragonPolicyUpdateResult{}, err
	}
	if request.Enabled == existed {
		return model.TetragonPolicyUpdateResult{
			Policy:     tetragonPolicyStatus(policy, true, serviceStatus),
			ObservedAt: time.Now().UTC().Format(time.RFC3339Nano),
		}, nil
	}

	if request.Enabled {
		if err := atomicWriteTetragonPolicy(path, []byte(policy.Content)); err != nil {
			return model.TetragonPolicyUpdateResult{}, err
		}
	} else {
		if err := os.Remove(path); err != nil {
			return model.TetragonPolicyUpdateResult{}, fmt.Errorf("remove managed Tetragon policy: %w", err)
		}
	}

	restarted := false
	if serviceStatus == "active" {
		if err := d.restartAndVerifyTetragon(ctx); err != nil {
			rollbackErr := restoreTetragonPolicy(path, previous, existed)
			if rollbackErr == nil {
				rollbackCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				_ = d.restartAndVerifyTetragon(rollbackCtx)
				cancel()
			}
			if rollbackErr != nil {
				return model.TetragonPolicyUpdateResult{}, fmt.Errorf("restart Tetragon after policy change: %v; rollback policy: %w", err, rollbackErr)
			}
			return model.TetragonPolicyUpdateResult{}, fmt.Errorf("restart Tetragon after policy change: %w; previous policy state restored", err)
		}
		restarted = true
	}

	return model.TetragonPolicyUpdateResult{
		Policy:     tetragonPolicyStatus(policy, true, serviceStatusAfterPolicyChange(serviceStatus, restarted)),
		Restarted:  restarted,
		ObservedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}, nil
}

func (d *Dispatcher) restartAndVerifyTetragon(ctx context.Context) error {
	if err := d.sysd.RestartService(ctx, "tetragon"); err != nil {
		return err
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		status, err := d.sysd.ServiceStatus(ctx, "tetragon")
		if err == nil {
			switch status {
			case "active":
				// Give systemd a short stability window so an immediately failing
				// policy cannot be reported as applied just because restart(2)
				// returned before the process exited.
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(750 * time.Millisecond):
				}
				stable, stableErr := d.sysd.ServiceStatus(ctx, "tetragon")
				if stableErr == nil && stable == "active" {
					return nil
				}
			case "failed":
				return errors.New("Tetragon entered failed state after policy restart")
			}
		}
		if time.Now().After(deadline) {
			return errors.New("Tetragon did not remain active after policy restart")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func serviceStatusAfterPolicyChange(previous string, restarted bool) string {
	if restarted {
		return "active"
	}
	return previous
}

func ensureTrustedTetragonPolicyDir() error {
	if err := validateRootOwnedDirectory(tetragonConfigDir); err != nil {
		return fmt.Errorf("unsafe Tetragon configuration directory: %w", err)
	}
	if err := validateRootOwnedDirectory(tetragonPolicyDir); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("unsafe Tetragon policy directory: %w", err)
	}
	if err := os.Mkdir(tetragonPolicyDir, 0750); err != nil {
		return fmt.Errorf("create Tetragon policy directory: %w", err)
	}
	return validateRootOwnedDirectory(tetragonPolicyDir)
}

func readManagedTetragonPolicy(path string, policy tetragonManagedPolicy) ([]byte, bool, error) {
	if err := validateRootOwnedRegularFile(path, false); errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	} else if err != nil {
		return nil, false, fmt.Errorf("refusing to change unsafe Tetragon policy file: %w", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false, fmt.Errorf("read managed Tetragon policy: %w", err)
	}
	if !bytes.Equal(normalizePolicyBytes(data), normalizePolicyBytes([]byte(policy.Content))) {
		return nil, false, errors.New("refusing to overwrite or remove a drifted Tetragon policy file")
	}
	return data, true, nil
}

func atomicWriteTetragonPolicy(path string, data []byte) error {
	dir := filepath.Dir(path)
	if filepath.Base(path) == "." || filepath.Base(path) == "" || dir != filepath.Clean(tetragonPolicyDir) {
		return errors.New("invalid managed Tetragon policy path")
	}
	file, err := os.CreateTemp(dir, ".secentral-policy-*")
	if err != nil {
		return fmt.Errorf("create Tetragon policy candidate: %w", err)
	}
	tmp := file.Name()
	defer os.Remove(tmp)
	if err := file.Chmod(0640); err != nil {
		_ = file.Close()
		return fmt.Errorf("chmod Tetragon policy candidate: %w", err)
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return fmt.Errorf("write Tetragon policy candidate: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("sync Tetragon policy candidate: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close Tetragon policy candidate: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("install Tetragon policy: %w", err)
	}
	return validateRootOwnedRegularFile(path, false)
}

func restoreTetragonPolicy(path string, previous []byte, existed bool) error {
	if existed {
		return atomicWriteTetragonPolicy(path, previous)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
