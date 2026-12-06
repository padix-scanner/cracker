package main

import (
	"padix_cracker/pkg/constants"
	"time"
)

type RunnerConfig struct {
	Target               string
	Range                string
	List                 string
	IgnoreInvalidTargets bool
	MitreAttackTechnique constants.MitreAttackTechnique
	OnlyDiscovery        []string

	HostCheckThreads    int // 0 = use package defaults
	ServiceCheckThreads int // 0 = use package defaults
	DiscoveryTimeout    time.Duration
	inlineDisplay       bool
	realtimeReport      bool
}

var SupportedMitreAttackTechniques []constants.MitreAttackTechnique = []constants.MitreAttackTechnique{
	constants.ButeForcePasswordGuessingMitreAttackTechnique,
}
