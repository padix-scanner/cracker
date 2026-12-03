package discovery

import (
	"encoding/json"
	"fmt"
	"padix_cracker/internal/terminal"
	"padix_cracker/pkg/constants"
	"padix_cracker/pkg/models"
	"slices"
	"strings"
)

func PrintTargets(results []models.TargetDiscoveryResult) {
	terminal.ColoredInfo(fmt.Sprintf(
		"\nDiscovery Results: %d targets\n",
		len(results),
	))

	if len(results) == 0 {
		terminal.ColoredInfo("No targets discovered.\n")
		return
	}

	totalItems := 0
	for _, target := range results {
		totalItems += len(target.Result)
	}

	terminal.ColoredInfo(fmt.Sprintf(
		"Total discovered services/items: %d\n\n",
		totalItems,
	))

	for i, target := range results {
		ip := "<unknown>"
		if target.IP != nil {
			ip = target.IP.String()
		}

		terminal.ColoredPrintln(
			terminal.BrightGreen,
			fmt.Sprintf(
				"[%d/%d] Target: %s (%d discoveries)",
				i+1,
				len(results),
				ip,
				len(target.Result),
			),
		)

		if len(target.Result) == 0 {
			terminal.ColoredInfo("  No discoveries found.\n\n")
			continue
		}

		PrintTargetResults(target.Result)
		fmt.Println()
	}
}

func PrintTargetResults(results []models.DiscoveryItem) {
	for i, item := range results {
		fmt.Println()

		terminal.ColoredPrintln(
			terminal.Green,
			fmt.Sprintf(
				"  [%d] %s",
				i+1,
				item.Name,
			),
		)

		printField("Type", string(item.Type))
		printField("Name", string(item.Name))

		if item.Product != "" {
			printField("Product", item.Product)
		}

		if item.Version != "" {
			printField("Version", item.Version)
		}

		if item.Protocol != "" {
			printField("Protocol", item.Protocol)
		}

		if item.Port != "" {
			printField("Port", item.Port)
		}

		if item.State != "" {
			printField("State", item.State)
		}

		if item.StatusCode != 0 {
			printField("Status Code", fmt.Sprintf("%d", item.StatusCode))
		}

		if item.Confidence != "" {
			printField("Confidence", item.Confidence)
		}

		if len(item.Evidences) > 0 {
			fmt.Println()
			terminal.ColoredInfo("    Evidences:\n")
			printEvidence(item.Evidences, 3)
		}
	}
}

func printField(label, value string) {
	terminal.ColoredPrintf(
		terminal.BrightCyan,
		"    %-14s",
		label+":",
	)
	fmt.Printf("%s\n", value)
}

func printEvidence(evidences map[constants.EvidenceType]any, indent int) {
	if len(evidences) == 0 {
		return
	}

	keys := make([]constants.EvidenceType, 0, len(evidences))
	for key := range evidences {
		keys = append(keys, key)
	}
	slices.Sort(keys)

	prefix := strings.Repeat(" ", indent)

	for _, key := range keys {
		value := evidences[key]

		switch v := value.(type) {
		case map[constants.EvidenceType]any:
			fmt.Printf("%s%s:\n", prefix, key)
			printEvidence(v, indent+4)

		case []any:
			fmt.Printf("%s%s:\n", prefix, key)
			for i, item := range v {
				fmt.Printf("%s  - ", prefix)
				printEvidenceValue(item, indent+4)
				if i < len(v)-1 {
					fmt.Println()
				}
			}
			fmt.Println()

		default:
			fmt.Printf("%s%-20s : ", prefix, key)
			printEvidenceValue(value, indent)
			fmt.Println()
		}
	}
}

func printEvidenceValue(value any, indent int) {
	switch v := value.(type) {
	case map[constants.EvidenceType]any:
		fmt.Println()
		printEvidence(v, indent+2)

	case []any:
		fmt.Println()
		for _, item := range v {
			fmt.Printf("%s- ", strings.Repeat(" ", indent))
			printEvidenceValue(item, indent+2)
			fmt.Println()
		}

	default:
		data, err := json.Marshal(v)
		if err != nil {
			fmt.Printf("%v", v)
			return
		}
		fmt.Printf("%s", data)
	}
}
