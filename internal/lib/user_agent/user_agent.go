package useragent

import (
	"math/rand"
	"sync"
	"time"
)

var (
	userAgentsErr error
	rng           = rand.New(rand.NewSource(time.Now().UnixNano()))
	rngMu         sync.Mutex
)

const defaultUserAgent = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Ubuntu Chromium/37.0.2062.94 Chrome/37.0.2062.94 Safari/537.36"

func RandomUserAgent() string {

	if userAgentsErr != nil || len(userAgents) == 0 {
		return defaultUserAgent
	}

	rngMu.Lock()
	index := rng.Intn(len(userAgents))
	rngMu.Unlock()

	return userAgents[index]
}
