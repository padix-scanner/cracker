package main

import (
	"bytes"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"padix_cracker/internal/discovery"
	"padix_cracker/internal/terminal"
	"padix_cracker/pkg/models"
	"strings"
)

func Start(args []string) bool {
	fs := flag.NewFlagSet("", flag.ContinueOnError)

	var config *RunnerConfig = &RunnerConfig{
		HostCheckThreads: 0, //TODO:
	}

	fs.StringVar(&config.Target, "target", "", "Target IP address or domain")
	fs.StringVar(&config.Target, "l1", "", "Alias for --target")

	fs.StringVar(&config.Range, "range", "", "Target IP range")
	fs.StringVar(&config.Range, "l2", "", "Alias for --range")

	fs.StringVar(&config.List, "list", "", "Target IPs or domains list")
	fs.StringVar(&config.List, "l3", "", "Alias for --list")

	fs.BoolVar(&config.IgnoreInvlidTargets, "ignore-invalid-targets", false, "Ignore invalid Target IPs or domains")
	fs.BoolVar(&config.IgnoreInvlidTargets, "i1", false, "Alias for --ignore-invalid-targets")
	if err := fs.Parse(args); err != nil {
		terminal.ColoredError("failed to parse args: ", err)
		return false
	}
	// =>banner
	printBanner()
	// =>get list of hosts
	hosts, err := readyHostsListAndValidate(config)
	if err != nil {
		terminal.ColoredError("invalid target: ", err)
		os.Exit(1)
	}
	terminal.ColoredInfo("Target hosts count: ", len(hosts))
	/*********************************/
	// Service and technology discovery.
	terminal.ColoredInfo("Service Discovery")
	discoveryResult, err := discovery.Run(hosts, config.HostCheckThreads, config.ServiceCheckThreads, config.Timeout)
	if err != nil {
		terminal.ColoredError("Discovery failed:", err)
		return false
	}
	discovery.PrintTargets(discoveryResult)

	return true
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

func readyHostsListAndValidate(config *RunnerConfig) ([]models.ScanTarget, error) {
	var hosts []models.ScanTarget

	if config.Target != "" {
		config.Target = normalizeTarget(config.Target)
		err := validateTarget(config.Target)
		if err != nil && !config.IgnoreInvlidTargets {
			return hosts, err
		}
		hosts = append(hosts, models.ScanTarget{Host: config.Target})
	}

	if config.Range != "" {
		ips, err := parseRange(config.Range)
		if err != nil && !config.IgnoreInvlidTargets {
			return hosts, err
		}
		for _, ip := range ips {
			ip = normalizeTarget(ip)
			err := validateTarget(ip)
			if err != nil && !config.IgnoreInvlidTargets {
				return hosts, err
			}
			hosts = append(hosts, models.ScanTarget{Host: ip, IP: net.ParseIP(ip)})

		}
	}

	//TODO:list

	return hosts, nil
}

/*************************************************/
/*************************************************/
/*************************************************/
func normalizeTarget(target string) string {
	target = strings.TrimSpace(target)
	target = strings.TrimPrefix(target, "http://")
	target = strings.TrimPrefix(target, "https://")

	if host, _, err := net.SplitHostPort(target); err == nil {
		return host
	}

	return strings.TrimSuffix(target, "/")
}

func validateTarget(target string) error {
	if target == "" || len(target) < 2 {
		return fmt.Errorf("target cannot be empty")
	}

	// =>Check valid ip
	if net.ParseIP(target) != nil {
		return nil
	}

	// =>check valid hostname
	u, err := url.Parse("//" + target)
	if err != nil || u.Hostname() != target {
		return fmt.Errorf("target is invalid domain")
	}

	return nil
}

func parseRange(str string) ([]string, error) {
	str = strings.TrimSpace(str)
	if str == "" {
		return nil, nil
	}
	parts := strings.SplitN(str, "-", 2)
	startStr, endStr := parts[0], parts[1]
	start := net.ParseIP(strings.TrimSpace(startStr))
	end := net.ParseIP(strings.TrimSpace(endStr))

	if start == nil {
		return nil, fmt.Errorf("invalid start IP %q", startStr)
	}
	if end == nil {
		return nil, fmt.Errorf("invalid end IP %q", endStr)
	}

	// normalize to 16-byte form for uniform comparison
	s := start.To16()
	e := end.To16()

	if s == nil || e == nil {
		return nil, fmt.Errorf("invalid IP range")
	}
	if bytes.Compare(s, e) > 0 {
		return nil, fmt.Errorf("start %s is after end %s", start, end)
	}

	var hosts []string
	for ip := cloneIP(s); bytes.Compare(ip, e) <= 0; incIP(ip) {
		if ip.IsMulticast() || ip[len(ip)-1] == 255 {
			continue
		}
		hosts = append(hosts, ip.String())
	}
	return hosts, nil
}

func cloneIP(ip net.IP) net.IP {
	out := make(net.IP, len(ip))
	copy(out, ip)
	return out
}
func incIP(ip net.IP) {
	for i := len(ip) - 1; i >= 0; i-- {
		ip[i]++
		if ip[i] != 0 {
			return
		}
	}
}
