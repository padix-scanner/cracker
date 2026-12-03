package t1110003

import (
	"context"
	"net"
	"padix_cracker/internal/terminal"
	"padix_cracker/pkg/constants"
	"padix_cracker/pkg/models"
	"time"
)

type T1110003ServiceAttack interface {
	Name() models.DiscoveryName
	Attack(ctx context.Context, discovery models.DiscoveryItem, host string, ip net.IP) ([]models.AttackItem, error)
}

var serviceAttacks []T1110003ServiceAttack

func init() {
	serviceAttacks = append(serviceAttacks, WordpressServiceAttack{})
	//TODO:
}

type T1110003MitreAttack struct{}

func (T1110003MitreAttack) Name() constants.MitreAttackTechnique {
	return constants.ButeForcePasswordSprayingMitreAttackTechnique
}

func (T1110003MitreAttack) Attack(ctx context.Context, target models.TargetDiscoveryResult, timeout time.Duration) ([]models.AttackItem, error) {
	var result []models.AttackItem = []models.AttackItem{}
	// =>iterate discover results
	for _, res := range target.Result {
		for _, att := range serviceAttacks {
			if att.Name() == res.Name {
				attRes, err := att.Attack(ctx, res, target.Host, target.IP)
				if err != nil {
					terminal.ColoredError("error in T1110.003 attack: ", err)
				} else {
					result = append(result, attRes...)
				}
			}
		}
	}

	return result, nil
}
