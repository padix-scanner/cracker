package main

import "time"

type RunnerConfig struct {
	Target              string
	Range               string
	List                string
	IgnoreInvlidTargets bool

	HostCheckThreads int // 0 = use package defaults
	ServiceCheckThreads int // 0 = use package defaults
	Timeout          time.Duration
}
