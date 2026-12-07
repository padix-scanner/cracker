package discovery

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"padix_cracker/internal/lib/httpx"
	"padix_cracker/internal/terminal"
	"padix_cracker/pkg/models"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

// DefaultHostCheckThreads is the number of services probed concurrently.
var DefaultHostCheckThreads = runtime.NumCPU()

const (
	DefaultServiceCheckThreads = 2
)

func Run(targets []models.ScanTarget, hostCheckThreads, serviceCheckThreads int, timeout time.Duration, onlyDiscovery []string, isRealtimeReport bool, inlineMode bool) ([]models.TargetDiscoveryResult, error) {
	var results []models.TargetDiscoveryResult
	if hostCheckThreads <= 0 {
		hostCheckThreads = DefaultHostCheckThreads
	}
	// =>auto update threads, if not set
	if len(targets) == 1 && serviceCheckThreads == 0 {
		serviceCheckThreads = runtime.NumCPU()
	} else if serviceCheckThreads <= 0 {
		serviceCheckThreads = DefaultServiceCheckThreads
	}

	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if len(onlyDiscovery) > 0 {
		terminal.ColoredInfo(fmt.Sprintf("Applying just '%s' discoveries...", strings.Join(onlyDiscovery, ",")))
	} else {
		terminal.ColoredInfo(fmt.Sprintf("Applying %d discoveries (All)...", len(ServiceDiscoveryRegistry)))

	}

	// =>iterate hosts
	sem := make(chan struct{}, hostCheckThreads)
	var wg sync.WaitGroup
	var mu sync.Mutex
	interrupted := false

	for _, host := range targets {
		// Stop scheduling new targets on Ctrl+C.
		if ctx.Err() != nil {
			interrupted = true
			break
		}
		select {
		case <-ctx.Done():
			interrupted = true
		case sem <- struct{}{}:
		}

		if interrupted {
			break
		}

		// fmt.Println("nnnn", host)
		wg.Add(1)

		go func(targetHost string) {
			defer wg.Done()
			defer func() { <-sem }()
			if ctx.Err() != nil {
				return
			}
			found, err := discoverTarget(
				targetHost,
				timeout,
				serviceCheckThreads,
				onlyDiscovery,
				ctx,
			)

			if err != nil {
				if !errors.Is(err, context.Canceled) {
					terminal.ColoredError(
						"error in discover target ",
						targetHost,
						" : ",
						err,
					)
				}
				return
			}

			found.Host = targetHost
			if isRealtimeReport {
				PrintOneTarget(found, inlineMode)
			}
			mu.Lock()
			results = append(results, found)
			mu.Unlock()
		}(host.Host)
	}
	done := make(chan struct{})

	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		// All workers completed normally.

	case <-ctx.Done():
		terminal.ColoredWarn("\nInterrupt received. Waiting for running workers to finish...")
		<-done
	}
	if ctx.Err() != nil {
		terminal.ColoredInfo(fmt.Sprintf(
			"\nScan interrupted by user. Completed %d targets.\n",
			len(results),
		))
	}

	return results, nil
}

/*************************************************/
/*************************************************/
/*************************************************/
func discoverTarget(host string, timeout time.Duration, threads int, onlyDiscovery []string, stopCtx context.Context) (models.TargetDiscoveryResult, error) {
	var result models.TargetDiscoveryResult = models.TargetDiscoveryResult{
		Result: []models.DiscoveryItem{},
	}
	ctx, cancel := context.WithTimeout(
		context.Background(),
		timeout,
	)
	defer cancel()
	// Resolve target.
	if httpx.IsIP(host) {
		result.IP = net.ParseIP(host)
	} else {
		domain, _ := httpx.ExtractDomain(host)
		result.Host = host
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, domain)
		if err != nil {
			return result, fmt.Errorf("DNS resolution failed for %s: %w", domain, err)
		}
		result.IP = ips[0].IP
	}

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
			if err := stopCtx.Err(); err != nil {
				return
			}
			founds, err := dcv.Discover(ctx, stopCtx, host, result.IP, timeout)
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
