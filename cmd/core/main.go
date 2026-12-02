
func main() {
	if len(os.Args) < 2 {
		printUsage()
		return
	}

	switch os.Args[1] {
	case "scan":
		runScan(os.Args[2:])

	case "db":
		if err := runDB(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
			os.Exit(1)
		}

	case "attcve":
		runSimulateAttackCVE(os.Args[2:])

	case "version":
		fmt.Printf("%s v%s\n", appName, appVersion)

	case "help", "--help", "-h":
		printUsage()

	default:
		fmt.Printf("Unknown command: %s\n", os.Args[1])
		printUsage()
		os.Exit(1)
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
		terminal.CyanText("Host Vulnerability Scanner"),
		terminal.BoldText(appVersion),
	)

	terminal.ColoredPrintln(terminal.Dim, "-----------------------------------")
}