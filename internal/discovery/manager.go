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

// DefaultWorkers is the number of services probed concurrently.
const DefaultWorkers = 2

func Run(targets []models.ScanTarget, workers int, timeout time.Duration) ([]models.TargetDiscoveryResult, error) {
	var results []models.TargetDiscoveryResult
	if workers <= 0 {
		workers = DefaultWorkers
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	// =>iterate hosts
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for _, host := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(targetHost string, timeout time.Duration) {
			defer wg.Done()
			defer func() { <-sem }()
			found, err := discoverTarget(targetHost, timeout)
			if err != nil {
				terminal.ColoredError("error in discover target ", targetHost, " : ", err)
			} else {
				results = append(results, found)
			}
		}(host.Host, timeout)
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
func discoverTarget(host string, timeout time.Duration) (models.TargetDiscoveryResult, error) {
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

	return result, nil
}
