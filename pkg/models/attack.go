package models

import (
	"net"
	"padix_cracker/pkg/constants"
)

type AttackSeverityType string

const (
	CriticalAttackSeverity AttackSeverityType = "critical"
	HighAttackSeverity     AttackSeverityType = "high"
	MediumAttackSeverity   AttackSeverityType = "medium"
	LowAttackSeverity      AttackSeverityType = "low"
	InfoAttackSeverity      AttackSeverityType = "info"
)

type TargetAttackResult struct {
	Result []AttackItem
	IP     net.IP
}
type AttackItem struct {
	// required
	Name constants.MitreAttackTechnique `json:"name"`
	// optional
	Tactic      string             `json:"tactic,omitempty"`      // e.g. "Credential Access"
	Confidence  int                `json:"confidence,omitempty"`  // 0-100, how certain the detection is
	Evidence    []string           `json:"evidence,omitempty"`    // e.g. ["valid_user:admin", "302_redirect_to_wp-admin"]
	Timestamp   int64              `json:"timestamp,omitempty"`   // Unix timestamp when detected
	Target      string             `json:"target,omitempty"`      // e.g. login URL or host
	Severity    AttackSeverityType `json:"severity,omitempty"`    // "low", "medium", "high", "critical"
	Description string             `json:"description,omitempty"` // human-readable explanation
}
