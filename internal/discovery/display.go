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

func PrintTargets(results []models.TargetDiscoveryResult, inline bool) {
	terminal.ColoredInfo(fmt.Sprintf(
		"Discovery Results: %d targets\n",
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
		host := target.Host
		if target.IP != nil && host != target.IP.String() {
			host = fmt.Sprintf("%s [%s]", host, target.IP.String())
		}
		if len(target.Result) == 0 && inline {
			continue
		}
		terminal.ColoredPrintln(
			terminal.BrightGreen,
			fmt.Sprintf(
				"[%d/%d] Target: %s (%d discoveries)",
				i+1,
				len(results),
				host,
				len(target.Result),
			),
		)

		if len(target.Result) == 0 {
			terminal.ColoredInfo("  No discoveries found.\n\n")
			continue
		}

		PrintTargetResults(target.Result, inline)
		fmt.Println()
	}
}

func PrintOneTarget(result models.TargetDiscoveryResult, inline bool) {

	if len(result.Result) == 0 && !inline {
		terminal.ColoredInfo("No discoveries found.\n")
		return
	}

	host := result.Host
	if result.IP != nil && host != result.IP.String() {
		host = fmt.Sprintf("%s [%s]", host, result.IP.String())
	}

	terminal.ColoredPrintln(
		terminal.BrightGreen,
		fmt.Sprintf(
			"Target: %s (%d discoveries)",
			host,
			len(result.Result),
		),
	)

	PrintTargetResults(result.Result, inline)
	if !inline {
		fmt.Println()
	}

}

func PrintTargetResults(results []models.DiscoveryItem, inline bool) {
	if inline {
		for _, item := range results {
			printInlineResult(item)
		}
		return
	}

	for i, item := range results {
		fmt.Println()

		terminal.ColoredPrintln(
			terminal.Green,
			fmt.Sprintf("  [%d] %s", i+1, item.Name),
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
			printEvidences(item.Evidences, 3)
		}
	}
}

func printInlineResult(item models.DiscoveryItem) {
	fmt.Print("  ")

	terminal.ColoredPrintf(terminal.Green, "%s", string(item.Name))

	fmt.Print(" ")

	if item.Product != "" {
		printInlineField("Product", item.Product)
	}

	if item.Version != "" {
		printInlineField("Version", item.Version)
	}

	if item.Protocol != "" {
		printInlineField("Protocol", item.Protocol)
	}

	if item.Port != "" {
		printInlineField("Port", item.Port)
	}

	if item.State != "" {
		printInlineField("State", item.State)
	}

	if item.StatusCode != 0 {
		printInlineField("HTTP", fmt.Sprintf("%d", item.StatusCode))
	}

	if item.Confidence != "" {
		printInlineField("Confidence", item.Confidence)
	}

	fmt.Println()

	// Keep evidence readable instead of forcing large JSON
	// structures into the inline record.
	if len(item.Evidences) > 0 {
		keys := make([]constants.EvidenceType, 0, len(item.Evidences))
		for key := range item.Evidences {
			keys = append(keys, key)
		}
		slices.Sort(keys)

		for _, key := range keys {
			value := item.Evidences[key]
			printEvidence(key, value, 0, true)
			fmt.Println()
		}
	}
}

func printInlineField(label, value string) {
	if len(label) > 0 {
		terminal.ColoredPrintf(
			terminal.BrightCyan,
			"%s:",
			label,
		)
	}

	terminal.ColoredPrintf(
		terminal.BrightWhite,
		"%s",
		value,
	)

	fmt.Print(" │ ")
}

func printField(label, value string) {
	terminal.ColoredPrintf(
		terminal.BrightCyan,
		"    %-14s",
		label+":",
	)
	fmt.Printf("%s\n", value)
}

func printEvidences(evidences map[constants.EvidenceType]any, indent int) {
	if len(evidences) == 0 {
		return
	}

	keys := make([]constants.EvidenceType, 0, len(evidences))
	for key := range evidences {
		keys = append(keys, key)
	}
	slices.Sort(keys)

	for _, key := range keys {
		value := evidences[key]
		printEvidence(key, value, indent, false)

	}
}

func printEvidence(key constants.EvidenceType, value any, indent int, inline bool) {
	prefix := strings.Repeat(" ", indent)
	if inline {
		// ev:= fmt.Sprintf("%s%s: ", prefix, key)
		// for i, item := range v {
		// 	fmt.Sprintf("%s  - ", prefix)
		// 	printEvidenceValue(item, indent+4)

		// }
		printInlineField("Evidence", string(key))
		printInlineField("", value.(string))
		return
	}

	switch v := value.(type) {
	case map[constants.EvidenceType]any:
		fmt.Printf("%s%s:\n", prefix, key)
		printEvidences(v, indent+4)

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

func printEvidenceValue(value any, indent int) {
	switch v := value.(type) {
	case map[constants.EvidenceType]any:
		fmt.Println()
		printEvidences(v, indent+2)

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
