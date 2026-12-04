package attack

import (
	"context"
	"fmt"
	"padix_cracker/internal/terminal"
	"padix_cracker/pkg/models"
	"sync"
	"time"
)

const (
	DefaultHostCheckThreads    = 2
	DefaultServiceCheckThreads = 2
)

func Run(targets []models.TargetDiscoveryResult, hostCheckThreads, serviceCheckThreads int, timeout time.Duration) ([]models.TargetAttackResult, error) {
	var results []models.TargetAttackResult
	if hostCheckThreads <= 0 {
		hostCheckThreads = DefaultHostCheckThreads
	}
	if serviceCheckThreads <= 0 {
		serviceCheckThreads = DefaultServiceCheckThreads
	}
	if timeout <= 0 {
		timeout = 60 * time.Minute
	}
	// =>iterate hosts
	sem := make(chan struct{}, hostCheckThreads)
	var wg sync.WaitGroup
	for _, host := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(targetHost models.TargetDiscoveryResult, timeout time.Duration, serviceCheckThreads int) {
			defer wg.Done()
			defer func() { <-sem }()
			found, err := attackTarget(targetHost, timeout, serviceCheckThreads)
			if err != nil {
				terminal.ColoredError("error in attack target ", targetHost, " : ", err)
			} else {
				results = append(results, found)
			}
		}(host, timeout, serviceCheckThreads)
	}
	wg.Wait()

	return results, nil
}

/*************************************************/
/*************************************************/
/*************************************************/
func attackTarget(host models.TargetDiscoveryResult, timeout time.Duration, threads int) (models.TargetAttackResult, error) {
	var result models.TargetAttackResult = models.TargetAttackResult{
		Result: []models.AttackItem{},
	}
	ctx, cancel := context.WithTimeout(
		context.Background(),
		timeout,
	)
	defer cancel()

	// =>iterate services
	sem := make(chan struct{}, threads)
	var wg sync.WaitGroup

	for _, attack := range MitreAttackRegistry {
		wg.Add(1)
		sem <- struct{}{}
		go func(dcv MitreAttack) {
			defer wg.Done()
			defer func() { <-sem }()
			founds, err := dcv.Attack(ctx, host, timeout)
			if err != nil {
				terminal.ColoredError(fmt.Sprintf("error in attack target service %s:%s : %v", host, dcv.Name(), err))
			} else {
				for _, f := range founds {
					f.Name = dcv.Name()
					result.Result = append(result.Result, f)
				}
			}
		}(attack)
	}
	wg.Wait()

	return result, nil
}
