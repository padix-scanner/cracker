package restyhelper

import (
	"time"

	"github.com/go-resty/resty/v2"
)

func NewSprayClient() *resty.Client {
	client := resty.New()

	// resty.New() already includes a cookiejar by default, essential for WordPress login flows
	// Source code confirms: New() initializes http.Client with cookiejar internally [citation:1][citation:9]

	client.
		SetTimeout(15*time.Second).         // Single request timeout
		SetRetryCount(2).                   // Retry count (avoid retrying on 403/429)
		SetRetryWaitTime(1*time.Second).    // Base retry interval
		SetRetryMaxWaitTime(3*time.Second). // Maximum retry wait
		SetHeader("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")

	// Only retry on network errors or 5xx, do not retry on 4xx (to avoid triggering rate limiting)
	client.AddRetryCondition(func(r *resty.Response, err error) bool {
		if err != nil {
			return true
		}
		return r.StatusCode() >= 500
	})

	return client
}
