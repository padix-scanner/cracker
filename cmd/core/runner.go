package main

import (
	"bytes"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"padix_cracker/internal/attack"
	"padix_cracker/internal/discovery"
	"padix_cracker/internal/lib/file"
	"padix_cracker/internal/lib/httpx"
	"padix_cracker/internal/terminal"
	"padix_cracker/pkg/constants"
	"padix_cracker/pkg/models"
	"strings"
	"time"
)

func Start(args []string) bool {
	start := time.Now()
	// =>parse args
	config := parseProgramArgs(args)
	if config == nil {
		return false
	}
	// =>banner
	printBanner()
	// =>get list of hosts
	hosts, err := readyHostsListAndValidate(config)
	if err != nil {
		terminal.ColoredError("invalid target: ", err)
		return false
	}
	terminal.ColoredInfo("Target hosts count: ", len(hosts))
	/*********************************/
	// Service and technology discovery.
	terminal.ColoredInfo("Target Services Discovery...")
	discoveryResult, err := discovery.Run(hosts, config.HostCheckThreads, config.ServiceCheckThreads, config.DiscoveryTimeout, config.OnlyDiscovery, config.realtimeReport, config.inlineDisplay)
	if err != nil {
		terminal.ColoredError("Discovery failed:", err)
		return false
	}
	if config.realtimeReport {
		terminal.ColoredInfo(fmt.Sprintf(
			"Generated discovery Results for %d targets\n",
			len(discoveryResult),
		))

		if len(discoveryResult) == 0 {
			terminal.ColoredInfo("No targets discovered.\n")
		}
	} else {
		discovery.PrintTargets(discoveryResult, config.inlineDisplay)
	}
	/*********************************/
	// =>service attack if selected
	if config.MitreAttackTechnique != "" {
		terminal.ColoredFprintln(os.Stdout, terminal.Blue, "--------------------------------------------------")
		terminal.ColoredInfo("Target Services Attack...")
		attackResult, err := attack.Run(discoveryResult, config.HostCheckThreads, config.ServiceCheckThreads, config.DiscoveryTimeout)
		if err != nil {
			terminal.ColoredError("Discovery failed:", err)
			return false
		}
		attack.PrintResults(attackResult)
	}
	terminal.ColoredFprintln(os.Stdout, terminal.Magenta, fmt.Sprintf("Execution time: %s\n", time.Since(start)))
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
		if err != nil && !config.IgnoreInvalidTargets {
			return hosts, err
		}
		hosts = append(hosts, models.ScanTarget{Host: config.Target})
	}

	if config.Range != "" {
		ips, err := parseRange(config.Range)
		if err != nil && !config.IgnoreInvalidTargets {
			return hosts, err
		}
		for _, ip := range ips {
			ip = normalizeTarget(ip)
			err := validateTarget(ip)
			if err != nil && !config.IgnoreInvalidTargets {
				return hosts, err
			}
			hosts = append(hosts, models.ScanTarget{Host: ip, IP: net.ParseIP(ip)})

		}
	}

	if config.List != "" {
		ipOrDomains, err := file.ReadLines(config.List, true)
		if err != nil {
			return hosts, fmt.Errorf("error in load list file: %s", err)
		}
		// =>append range if exist
		expanded := make([]string, 0, len(ipOrDomains))
		for _, id := range ipOrDomains {
			if !httpx.IsIPRange(id) {
				expanded = append(expanded, id)
				continue
			}
			ips, err := parseRange(id)
			if err != nil {
				if !config.IgnoreInvalidTargets {
					return hosts, err
				}
				continue
			}
			expanded = append(expanded, ips...)
		}
		ipOrDomains = expanded
		// =>iterate on final list
		for _, id := range ipOrDomains {
			id = normalizeTarget(id)
			err := validateTarget(id)
			if err != nil && !config.IgnoreInvalidTargets {
				return hosts, err
			}
			hosts = append(hosts, models.ScanTarget{Host: id, IP: net.ParseIP(id)})

		}
	}

	return hosts, nil
}

func parseProgramArgs(args []string) *RunnerConfig {
	fs := flag.NewFlagSet("", flag.ContinueOnError)

	var config *RunnerConfig = &RunnerConfig{
		HostCheckThreads: 0, //TODO:
	}

	fs.StringVar(&config.Target, "target", "", "Target IP address or domain")
	fs.StringVar(&config.Target, "l1", "", "Alias for --target")

	fs.StringVar(&config.Range, "range", "", "Target IP range")
	fs.StringVar(&config.Range, "l2", "", "Alias for --range")

	fs.StringVar(&config.List, "list", "", "Target IPs or domains list as a file")
	fs.StringVar(&config.List, "l3", "", "Alias for --list")

	var onlyDiscovery string
	fs.StringVar(&onlyDiscovery, "only-discovery", "*", "Just apply these discoveries")
	fs.StringVar(&onlyDiscovery, "d", "*", "Alias for --only-discovery")

	fs.BoolVar(&config.IgnoreInvalidTargets, "ignore-invalid-targets", false, "Ignore invalid Target IPs or domains")
	fs.BoolVar(&config.IgnoreInvalidTargets, "i1", false, "Alias for --ignore-invalid-targets")

	fs.BoolVar(&config.inlineDisplay, "inline", false, "show results as inline")
	fs.BoolVar(&config.inlineDisplay, "ii", false, "Alias for --inline")

	fs.BoolVar(&config.realtimeReport, "realtime", false, "show discovery results as realtime")
	fs.BoolVar(&config.realtimeReport, "rt", false, "Alias for --realtime")

	fs.DurationVar(&config.DiscoveryTimeout, "discovery-timeout", 2*time.Minute, "discovery timeout")
	fs.DurationVar(&config.DiscoveryTimeout, "t1", 2*time.Minute, "Alias for --discovery-timeout")

	var mitreTechnique string
	fs.StringVar(&mitreTechnique, "mitre-technique", "", "Target Mitre Attack Technique that must executed")
	fs.StringVar(&mitreTechnique, "m", "", "Alias for --mitre-technique")

	if err := fs.Parse(args); err != nil {
		terminal.ColoredError("failed to parse args: ", err)
		return nil
	}
	// =>validate mitre technique
	if mitreTechnique != "" {
		valid := false
		for _, t := range SupportedMitreAttackTechniques {
			if constants.MitreAttackTechnique(mitreTechnique) == t {
				valid = true
				config.MitreAttackTechnique = constants.MitreAttackTechnique(mitreTechnique)
				break
			}
		}
		if !valid {
			terminal.ColoredWarn("invalid MitreAttackTechnique. supported techniques: ", SupportedMitreAttackTechniques)
		}
	}
	// =>set only discovery
	if onlyDiscovery != "*" {
		onlyDiscovery = strings.ToLower(onlyDiscovery)
		config.OnlyDiscovery = strings.Split(onlyDiscovery, ",")
		for _, d := range config.OnlyDiscovery {
			d = strings.TrimSpace(d)
		}
	}

	return config
}

/*************************************************/
/*************************************************/
/*************************************************/

func normalizeTarget(target string) string {
	target = strings.TrimSpace(target)
	// target = strings.TrimPrefix(target, "http://")
	// target = strings.TrimPrefix(target, "https://")

	// if host, _, err := net.SplitHostPort(target); err == nil {
	// 	return host
	// }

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
	u, err := url.Parse(target)
	if err != nil || u.String() != target {
		return fmt.Errorf("target is invalid domain")
	}

	return nil
}

func parseRange(str string) ([]string, error) {
	str = strings.TrimSpace(str)
	if str == "" {
		return nil, nil
	}
	if !httpx.IsIPRange(str) {
		return nil, fmt.Errorf("invalid ip range")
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
