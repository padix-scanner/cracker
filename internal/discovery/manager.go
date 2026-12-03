package discovery

import (
	"context"
	"fmt"
	"net"
	"padix_cracker/internal/terminal"
	"padix_cracker/pkg/models"
	"sync"
	"time"
)

// DefaultHostCheckThreads is the number of services probed concurrently.
const (
	DefaultHostCheckThreads    = 2
	DefaultServiceCheckThreads = 2
)

func Run(targets []models.ScanTarget, hostCheckThreads, serviceCheckThreads int, timeout time.Duration) ([]models.TargetDiscoveryResult, error) {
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

	// =>iterate hosts
	sem := make(chan struct{}, hostCheckThreads)
	var wg sync.WaitGroup
	for _, host := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(targetHost string, timeout time.Duration, serviceCheckThreads int) {
			defer wg.Done()
			defer func() { <-sem }()
			found, err := discoverTarget(targetHost, timeout, serviceCheckThreads)
			if err != nil {
				terminal.ColoredError("error in discover target ", targetHost, " : ", err)
			} else {
				results = append(results, found)
			}
		}(host.Host, timeout, serviceCheckThreads)
	}
	wg.Wait()

	return results, nil
}

func PrintTargets(result []models.TargetDiscoveryResult) {
	terminal.ColoredInfo(fmt.Sprintf("Discovery Targets (%d) Results:\n\n", len(result)))
	for i, item := range result {
		terminal.ColoredPrintln(terminal.BrightGreen, fmt.Sprintf("---------- [%d] %s:", i+1, item.IP.String()))
	}
}

func PrintTargetResults(result []models.DiscoveryItem) {

	for _, item := range result {
		terminal.ColoredPrintf(terminal.Green, fmt.Sprintf("* %s (%s) : \n\t%v\n", item.Name, item.Type, item))

	}
}

/*************************************************/
/*************************************************/
/*************************************************/
func discoverTarget(host string, timeout time.Duration, threads int) (models.TargetDiscoveryResult, error) {
	var result models.TargetDiscoveryResult = models.TargetDiscoveryResult{
		Result: []models.DiscoveryItem{},
	}
	ctx, cancel := context.WithTimeout(
		context.Background(),
		timeout,
	)
	defer cancel()
	// Resolve target.
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return result, fmt.Errorf("DNS resolution failed: %w", err)
	}
	result.IP = ips[0].IP
	// =>iterate services
	sem := make(chan struct{}, threads)
	var wg sync.WaitGroup

	for _, discovery := range ServiceDiscoveryRegistry {
		wg.Add(1)
		sem <- struct{}{}
		go func(dcv ServiceDiscovery) {
			defer wg.Done()
			defer func() { <-sem }()
			found, err := dcv.Discover(ctx, host, result.IP)
			if err != nil {
				terminal.ColoredError(fmt.Sprintf("error in discover target service %s:%s : %v", host, dcv.Name(), err))
			} else {
				result.Result = append(result.Result, found...)
			}
		}(discovery)
	}
	wg.Wait()

	return result, nil
}
