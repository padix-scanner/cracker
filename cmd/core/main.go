package main

import (
	"fmt"
	"os"
	"padix_cracker/internal/terminal"
	"padix_cracker/pkg/constants"
)

const (
	appName        = constants.AppName
	appVersion     = constants.AppVersion
	appCommandName = constants.AppCommandName
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		return
	}

	switch os.Args[1] {
	// case "scan":
	// 	runScan(os.Args[2:])

	// case "db":
	// 	if err := runDB(os.Args[2:]); err != nil {
	// 		fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
	// 		os.Exit(1)
	// 	}

	// case "attcve":
	// 	runSimulateAttackCVE(os.Args[2:])

	case "version", "-v", "--version":
		fmt.Printf("%s v%s\n", appName, appVersion)

	case "help", "--help", "-h":
		printUsage()

	default:
		start(os.Args[2:])
	}
}

func printBanner() {
	fmt.Println()

	terminal.ColoredPrintln(terminal.BrightCyan, " ____            _ _")
	terminal.ColoredPrintln(terminal.BrightCyan, "|  _ \\ __ _  __| (_)_  __")
	terminal.ColoredPrintln(terminal.BrightCyan, "| |_) / _` |/ _` | \\ \\/ /")
	terminal.ColoredPrintln(terminal.BrightCyan, "|  __/ (_| | (_| | |>  <")
	terminal.ColoredPrintln(terminal.BrightCyan, "|_|   \\__,_|\\__,_|_/_/\\_\\")
	fmt.Println()

	fmt.Printf(
		"%s %s v%s\n",
		terminal.BoldText("Padix"),
		terminal.CyanText("Host Scanner And Cracker"),
		terminal.BoldText(appVersion),
	)

	terminal.ColoredPrintln(terminal.Dim, "-----------------------------------")
}

func printUsage() {
	fmt.Printf("%s v%s\n", appName, appVersion)

	fmt.Println()
	fmt.Println("Usage:")
	fmt.Printf("  %s [options]\n", appCommandName)
	fmt.Printf("  %s version\n", appCommandName)
	fmt.Printf("  %s help\n", appCommandName)

	fmt.Println()
	fmt.Println("Options:")
	fmt.Println("  --target (-l1)   Target IP or domain")
	fmt.Println("  --range  (-l2)   Target IP range")
	fmt.Println("  --list   (-l3)   Target IPs or domains list")
	// fmt.Println("  --format   Report format: text or json")
	// fmt.Println("  --output   Report output path")

	fmt.Println()
	fmt.Println("Examples:")
	fmt.Printf("  %s -l1 example.com\n", appCommandName)
	fmt.Printf("  %s -l2 192.168.1.10/192.168.2.30\n", appCommandName)
	fmt.Printf("  %s -l3 hosts.txt\n", appCommandName)
}
