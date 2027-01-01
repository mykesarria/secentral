package store

import (
	"fmt"
	"strings"

	"github.com/secentral/secentral/internal/model"
)

const maxSecurityFindingCandidates = 500

// ListSecurityFindings reads the normalized scanner projection. It does not
// deduplicate repeated observations: that is deliberately reserved for S7.
func (s *DB) ListSecurityFindings(query model.SecurityFindingQuery) ([]model.SecurityFinding, bool, error) {
	limit := query.Limit
	if limit < 1 || limit > maxSecurityFindingCandidates {
		limit = maxSecurityFindingCandidates
	}

	conditions := []string{
		"julianday(observed_at) >= julianday(?)",
		"julianday(observed_at) <= julianday(?)",
	}
	args := []any{query.Since.UTC().Format("2006-01-02T15:04:05Z07:00"), query.Until.UTC().Format("2006-01-02T15:04:05Z07:00")}
	if query.Source != "" && query.Source != "all" {
		conditions = append(conditions, "source = ?")
		args = append(args, query.Source)
	}
	if query.Class != "" && query.Class != "all" {
		conditions = append(conditions, "class = ?")
		args = append(args, query.Class)
	}
	if query.Severity != "" && query.Severity != "all" {
		conditions = append(conditions, "severity = ?")
		args = append(args, query.Severity)
	}
	if query.Status != "" && query.Status != "all" {
		conditions = append(conditions, "status = ?")
		args = append(args, query.Status)
	}
	if search := strings.TrimSpace(query.Search); search != "" {
		conditions = append(conditions, "(lower(title) LIKE lower(?) OR lower(description) LIKE lower(?) OR lower(resource) LIKE lower(?) OR lower(category) LIKE lower(?))")
		needle := "%" + search + "%"
		args = append(args, needle, needle, needle, needle)
	}

	args = append(args, limit+1)
	rows, err := s.db.Query(`
		SELECT finding_id,source,class,severity,status,category,title,description,
		       resource,recommendation,observed_at,scope,source_ref
		FROM security_findings
		WHERE `+strings.Join(conditions, " AND ")+`
		ORDER BY julianday(observed_at) DESC, finding_id DESC
		LIMIT ?`, args...)
	if err != nil {
		return nil, false, fmt.Errorf("list normalized security findings: %w", err)
	}
	defer rows.Close()

	findings := make([]model.SecurityFinding, 0, limit)
	for rows.Next() {
		var finding model.SecurityFinding
		if err := rows.Scan(
			&finding.ID, &finding.Source, &finding.Class, &finding.Severity,
			&finding.Status, &finding.Category, &finding.Title, &finding.Description,
			&finding.Resource, &finding.Recommendation, &finding.ObservedAt,
			&finding.Scope, &finding.SourceRef,
		); err != nil {
			return nil, false, fmt.Errorf("scan normalized security finding: %w", err)
		}
		findings = append(findings, finding)
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("iterate normalized security findings: %w", err)
	}
	truncated := len(findings) > limit
	if truncated {
		findings = findings[:limit]
	}
	return findings, truncated, nil
}
