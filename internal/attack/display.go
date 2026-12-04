package attack

import (
	"fmt"
	"os"
	"padix_cracker/internal/terminal"
	"padix_cracker/pkg/models"
	"sort"
	"strings"
	"time"
)

var severityOrder = map[models.AttackSeverityType]int{
	"critical": 0,
	"high":     1,
	"medium":   2,
	"low":      3,
	"info":     4,
	"":         5,
}

func PrintResults(results []models.TargetAttackResult) {
	total := 0
	for _, r := range results {
		total += len(r.Result)
	}

	terminal.ColoredInfo(fmt.Sprintf("Attack Results: %d target(s), %d finding(s)", len(results), total))
	fmt.Println()

	if total == 0 {
		terminal.ColoredInfo("No findings.")
		return
	}

	for i, target := range results {
		if len(target.Result) == 0 {
			continue
		}

		// Sort findings: critical first, then by confidence desc
		findings := make([]models.AttackItem, len(target.Result))
		copy(findings, target.Result)
		sort.SliceStable(findings, func(a, b int) bool {
			sa := severityOrder[findings[a].Severity]
			sb := severityOrder[findings[b].Severity]
			if sa != sb {
				return sa < sb
			}
			return findings[a].Confidence > findings[b].Confidence
		})

		// Header per target
		ipStr := "unknown"
		if target.IP != nil {
			if v4 := target.IP.To4(); v4 != nil {
				ipStr = v4.String()
			} else {
				ipStr = target.IP.String()
			}
		}
		terminal.ColoredInfo(fmt.Sprintf("━━━ [%d] Target: %s (%d finding(s)) ━━━", i+1, ipStr, len(findings)))

		for j, f := range findings {
			printAttackItem(j+1, f)
		}
		fmt.Println()
	}
}

// printAttackItem renders a single finding with severity coloring.
func printAttackItem(idx int, f models.AttackItem) {
	if f.Severity == "" {
		f.Severity = models.InfoAttackSeverity
	}

	// Color the severity badge by level
	badge := strings.ToUpper(string(f.Severity))
	var color string
	switch f.Severity {
	case models.CriticalAttackSeverity:
		color = terminal.Red
	case "high":
		color = terminal.Magenta
	case "medium":
		color = terminal.Yellow
	default:
		color = terminal.BrightBlue
	}
	terminal.ColoredFprintf(os.Stdout, color, fmt.Sprintf("  [%d] %-8s", idx, "["+badge+"]"))

	// Technique name + confidence
	technique := string(f.Name)
	confidence := ""
	if f.Confidence > 0 {
		confidence = fmt.Sprintf("  (confidence: %d%%)", f.Confidence)
	}
	fmt.Printf(" %s%s\n", technique, confidence)

	// Tactic
	if f.Tactic != "" {
		fmt.Printf("        Tactic:   %s\n", f.Tactic)
	}

	// Target
	if f.Target != "" {
		fmt.Printf("        Target:   %s\n", f.Target)
	}

	// Timestamp
	if f.Timestamp > 0 {
		fmt.Printf("        When:     %s\n", time.Unix(f.Timestamp, 0).Format("2006-01-02 15:04:05"))
	}

	// Description
	if f.Description != "" {
		fmt.Printf("        Detail:   %s\n", wrap(f.Description, 100, "                  "))
	}

	// Evidence
	if len(f.Evidence) > 0 {
		fmt.Printf("        Evidence:\n")
		for _, e := range f.Evidence {
			fmt.Printf("          • %s\n", e)
		}
	}
}

// wrap soft-wraps a string at the given width, indenting continuation lines.
func wrap(s string, width int, indent string) string {
	if len(s) <= width {
		return s
	}
	var b strings.Builder
	lineLen := 0
	for _, word := range strings.Fields(s) {
		if lineLen > 0 && lineLen+len(word)+1 > width {
			b.WriteString("\n")
			b.WriteString(indent)
			lineLen = 0
		} else if lineLen > 0 {
			b.WriteString(" ")
			lineLen++
		}
		b.WriteString(word)
		lineLen += len(word)
	}
	return b.String()
}
