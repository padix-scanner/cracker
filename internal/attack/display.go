package attack

import (
	"fmt"
	"padix_cracker/internal/terminal"
	"padix_cracker/pkg/models"
)

func PrintResults(results []models.TargetAttackResult) {
	terminal.ColoredInfo(fmt.Sprintf(
		"Attack Results: %d\n",
		len(results),
	))
	if len(results) == 0 {
		terminal.ColoredInfo("No Any Attacks.\n")
		return
	}
	for i, target := range results {
		fmt.Println(i, target)
	}
	// TODO:
}
