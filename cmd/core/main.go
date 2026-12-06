package main

import (
	"fmt"
	"os"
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
	case "version", "-v", "--version":
		fmt.Printf("%s v%s\n", appName, appVersion)

	case "help", "--help", "-h":
		printUsage()

	default:
		if !Start(os.Args[1:]) {
			os.Exit(1)
		}
	}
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
	fmt.Println("  --target, -l1   Target IP or domain")
	fmt.Println("  --range,  -l2   Target IP range (start/end)")
	fmt.Println("  --list,   -l3   Target IPs or domains list as a file")
	fmt.Println("  --ignore-invalid-targets,   -i1   Ignore invalid Target IPs or domains")
	fmt.Println("  --mitre-technique,   -m   Target Mitre Attack Technique that must executed")
	fmt.Println("  --discovery-timeout,   -t1   Discovery timeout (default: 2m)")
	fmt.Println("  --only-discovery,   -d   Just apply these discoveries (default: *)")
	fmt.Println("  --inline,   -ii   show results as inline (default: false)")
	fmt.Println("  --realtime,   -rt   show discovery results as realtime (default: false)")

	fmt.Println()
	fmt.Println("Examples:")
	fmt.Printf("  %s -l1 example.com\n", appCommandName)
	fmt.Printf("  %s -l2 192.168.1.10-192.168.2.30\n", appCommandName)
	fmt.Printf("  %s -l3 hosts.txt\n", appCommandName)
	fmt.Printf("  %s -l1 example.com -m T1110.001\n", appCommandName)
}
