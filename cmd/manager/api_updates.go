package main

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/secentral/secentral/internal/ipc"
	"github.com/secentral/secentral/internal/model"
)

const systemUpdatesCacheTTL = time.Hour

var systemUpdatesCache = struct {
	sync.RWMutex
	value     model.SystemUpdatesResponse
	createdAt time.Time
}{}

var systemUpdatesRunMutex sync.Mutex

// systemUpdatesHandler returns a read-only cached package inventory for GET
// requests. A forced package-index refresh is exposed separately as an
// authenticated operator action; query parameters can never turn a GET into a
// privileged system mutation.
func systemUpdatesHandler(daemon *ipc.Client, force bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !force {
			systemUpdatesCache.RLock()
			cached := systemUpdatesCache.value
			cacheTime := systemUpdatesCache.createdAt
			systemUpdatesCache.RUnlock()
			if !cacheTime.IsZero() && time.Since(cacheTime) < systemUpdatesCacheTTL {
				writeSystemUpdatesJSON(w, cached)
				return
			}
		}

		if !systemUpdatesRunMutex.TryLock() {
			writeSystemUpdatesError(w, http.StatusConflict, "Já existe uma verificação de atualizações em andamento.")
			return
		}
		defer systemUpdatesRunMutex.Unlock()

		// Recheck the cache after acquiring the single-flight lock. Another
		// request may have refreshed it while this request was waiting.
		if !force {
			systemUpdatesCache.RLock()
			cached := systemUpdatesCache.value
			cacheTime := systemUpdatesCache.createdAt
			systemUpdatesCache.RUnlock()
			if !cacheTime.IsZero() && time.Since(cacheTime) < systemUpdatesCacheTTL {
				writeSystemUpdatesJSON(w, cached)
				return
			}
		}

		result, err := daemon.GetSystemUpdates(r.Context(), force)
		if err != nil {
			slog.Error("system updates check failed", "force", force, "err", err)
			writeSystemUpdatesError(w, http.StatusServiceUnavailable, publicSystemUpdatesError(err))
			return
		}

		systemUpdatesCache.Lock()
		systemUpdatesCache.value = result
		systemUpdatesCache.createdAt = time.Now()
		systemUpdatesCache.Unlock()
		writeSystemUpdatesJSON(w, result)
	}
}

func publicSystemUpdatesError(err error) string {
	detail := strings.TrimSpace(err.Error())
	for _, prefix := range []string{"daemon error: ", "get_system_updates: "} {
		detail = strings.TrimPrefix(detail, prefix)
	}
	if len(detail) > 700 {
		detail = detail[:700] + "…"
	}
	if detail == "" {
		return "Não foi possível consultar as atualizações do sistema."
	}
	return "Não foi possível consultar as atualizações do sistema. Detalhe: " + detail
}

func writeSystemUpdatesJSON(w http.ResponseWriter, response model.SystemUpdatesResponse) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(response); err != nil {
		slog.Warn("encode system updates response", "err", err)
	}
}

func writeSystemUpdatesError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
}
