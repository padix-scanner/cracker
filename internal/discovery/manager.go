package discovery

import (
	"context"
	"fmt"
	"net"
	"padix_cracker/internal/lib/httpx"
	"padix_cracker/internal/terminal"
	"padix_cracker/pkg/models"
	"slices"
	"strings"
	"sync"
	"time"
)

// DefaultHostCheckThreads is the number of services probed concurrently.
const (
	DefaultHostCheckThreads    = 2
	DefaultServiceCheckThreads = 2
)

func Run(targets []models.ScanTarget, hostCheckThreads, serviceCheckThreads int, timeout time.Duration, onlyDiscovery []string) ([]models.TargetDiscoveryResult, error) {
	var results []models.TargetDiscoveryResult
	if hostCheckThreads <= 0 {
		hostCheckThreads = DefaultHostCheckThreads
	}
	if serviceCheckThreads <= 0 {
		serviceCheckThreads = DefaultServiceCheckThreads
	}
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}

	if len(onlyDiscovery) > 0 {
		terminal.ColoredInfo(fmt.Sprintf("Applying just '%s' discoveries...", strings.Join(onlyDiscovery, ",")))
	} else {
		terminal.ColoredInfo(fmt.Sprintf("Applying %d discoveries (All)...", len(ServiceDiscoveryRegistry)))

	}

	// =>iterate hosts
	sem := make(chan struct{}, hostCheckThreads)
	var wg sync.WaitGroup
	for _, host := range targets {
		// fmt.Println("nnnn", host)
		wg.Add(1)
		sem <- struct{}{}
		go func(targetHost string, timeout time.Duration, serviceCheckThreads int, onlyDiscovery []string) {
			defer wg.Done()
			defer func() { <-sem }()
			found, err := discoverTarget(targetHost, timeout, serviceCheckThreads, onlyDiscovery)
			if err != nil {
				terminal.ColoredError("error in discover target ", targetHost, " : ", err)
			} else {
				found.Host = targetHost
				results = append(results, found)
			}
		}(host.Host, timeout, serviceCheckThreads, onlyDiscovery)
	}
	wg.Wait()

	return results, nil
}

/*************************************************/
/*************************************************/
/*************************************************/
func discoverTarget(host string, timeout time.Duration, threads int, onlyDiscovery []string) (models.TargetDiscoveryResult, error) {
	var result models.TargetDiscoveryResult = models.TargetDiscoveryResult{
		Result: []models.DiscoveryItem{},
	}
	ctx, cancel := context.WithTimeout(
		context.Background(),
		timeout,
	)
	defer cancel()
	// Resolve target.
	domain, _ := httpx.ExtractDomain(host)
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, domain)
	if err != nil {
		return result, fmt.Errorf("DNS resolution failed for %s: %w", domain, err)
	}
	result.IP = ips[0].IP
	// =>iterate services
	sem := make(chan struct{}, threads)
	var wg sync.WaitGroup

	for _, discovery := range ServiceDiscoveryRegistry {
		// =>check if filter with only discovery
		if len(onlyDiscovery) > 0 && !slices.Contains(onlyDiscovery, strings.ToLower(string(discovery.Name()))) {
			continue
		}

		wg.Add(1)
		sem <- struct{}{}
		go func(dcv ServiceDiscovery) {
			defer wg.Done()
			defer func() { <-sem }()
			founds, err := dcv.Discover(ctx, host, result.IP, timeout)
			if err != nil {
				terminal.ColoredError(fmt.Sprintf("error in discover target service %s:%s : %v", host, dcv.Name(), err))
			} else {
				for _, f := range founds {
					f.Name = dcv.Name()
					f.Type = dcv.Type()
					result.Result = append(result.Result, f)
				}
			}
		}(discovery)
	}
	wg.Wait()

	return result, nil
}
