package t1110003

import (
	"context"
	"fmt"
	"padix_cracker/pkg/constants"
	"padix_cracker/pkg/models"
	"time"
)

type T1110003MitreAttack struct{}

func (T1110003MitreAttack) Name() constants.MitreAttackTechnique {
	return constants.ButeForcePasswordSprayingMitreAttackTechnique
}

func (T1110003MitreAttack) Attack(ctx context.Context, target models.TargetDiscoveryResult, timeout time.Duration) ([]models.AttackItem, error) {
	var result []models.AttackItem = []models.AttackItem{}
	// =>generate usernames list

	// =>generate passwords list

	// =>brute force on login page
	fmt.Println("mock brute forcing...")

	return result, nil
}
