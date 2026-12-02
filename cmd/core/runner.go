package main

import "flag"

func start(args []string) {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)

	var config RunnerConfig

	fs.StringVar(
		&config.Target,
		"target",
		"",
		"Target IP address or domain",
	)
}
