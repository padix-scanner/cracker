package models

import (
	"net"
	"padix_cracker/pkg/constants"
)

type TargetAttackResult struct {
	Result []AttackItem
	IP     net.IP
}
type AttackItem struct {
	// required
	Name constants.MitreAttackTechnique `json:"name"`
	// optional

}
