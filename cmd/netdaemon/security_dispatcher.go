package main

import (
	"context"

	"github.com/secentral/secentral/internal/model"
)

// handleLocalSecurityRequest groups security sensors and local audit operations
// without broadening the privileged IPC surface. Every action remains explicitly
// allowlisted by Dispatcher.Handle.
func (d *Dispatcher) handleLocalSecurityRequest(ctx context.Context, req Request) Response {
	switch req.Action {
	case "get_tetragon_overview":
		overview, err := d.tetragonOverview(ctx)
		if err != nil {
			return errResp(req.ID, "get_tetragon_overview: "+err.Error())
		}
		return okResp(req.ID, overview)

	case "get_tetragon_events":
		var query model.TetragonEventQuery
		if err := decodePayload(req.Payload, &query); err != nil {
			return errResp(req.ID, "get_tetragon_events: invalid payload")
		}
		events, err := d.tetragonEvents(ctx, query)
		if err != nil {
			return errResp(req.ID, "get_tetragon_events: "+err.Error())
		}
		return okResp(req.ID, events)

	case "run_tetragon_probe":
		var request model.TetragonProbeRequest
		if err := decodePayload(req.Payload, &request); err != nil {
			return errResp(req.ID, "run_tetragon_probe: invalid payload")
		}
		result, err := d.runTetragonProbe(ctx, request)
		if err != nil {
			return errResp(req.ID, "run_tetragon_probe: "+err.Error())
		}
		return okResp(req.ID, result)

	case "update_tetragon_policy":
		var request model.TetragonPolicyUpdateRequest
		if err := decodePayload(req.Payload, &request); err != nil {
			return errResp(req.ID, "update_tetragon_policy: invalid payload")
		}
		result, err := d.updateTetragonPolicy(ctx, request)
		if err != nil {
			return errResp(req.ID, "update_tetragon_policy: "+err.Error())
		}
		return okResp(req.ID, result)

	case "get_lynis_status":
		status, err := d.lynisStatus(ctx)
		if err != nil {
			return errResp(req.ID, "get_lynis_status: "+err.Error())
		}
		return okResp(req.ID, status)

	case "run_lynis_audit":
		result, err := d.runLynisAudit(ctx)
		if err != nil {
			return errResp(req.ID, "run_lynis_audit: "+err.Error())
		}
		return okResp(req.ID, result)

	case "get_chkrootkit_status":
		status, err := d.chkrootkitStatus(ctx)
		if err != nil {
			return errResp(req.ID, "get_chkrootkit_status: "+err.Error())
		}
		return okResp(req.ID, status)

	case "run_chkrootkit_scan":
		result, err := d.runChkrootkitScan(ctx)
		if err != nil {
			return errResp(req.ID, "run_chkrootkit_scan: "+err.Error())
		}
		return okResp(req.ID, result)
	}
	return errResp(req.ID, "unknown local security action")
}
