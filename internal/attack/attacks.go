package attack

import (
	"context"
	t1110001 "padix_cracker/internal/attack/T1110.001"
	"padix_cracker/pkg/constants"
	"padix_cracker/pkg/models"
	"time"
)

type MitreAttack interface {
	Name() constants.MitreAttackTechnique
	Attack(ctx context.Context, target models.TargetDiscoveryResult, timeout time.Duration) ([]models.AttackItem, error)
}

var MitreAttackRegistry []MitreAttack

func Register(c MitreAttack) {
	MitreAttackRegistry = append(MitreAttackRegistry, c)
}

func init() {
	Register(t1110001.T1110003MitreAttack{})
	// TODO: others
}
