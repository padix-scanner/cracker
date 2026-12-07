package discovery

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"padix_cracker/internal/lib/httpx"
	useragent "padix_cracker/internal/lib/user_agent"
	C "padix_cracker/pkg/constants"
	"padix_cracker/pkg/models"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type WAFDiscovery struct{}

func (WAFDiscovery) Name() models.DiscoveryName {
	return models.WAFDiscovery
}

func (WAFDiscovery) Type() models.DiscoveryType {
	return models.DiscoveryWebServiceType
}

func (WAFDiscovery) Discover(
	ctx context.Context,
	stopCtx context.Context,
	host string,
	ip net.IP,
	timeout time.Duration,
) ([]models.DiscoveryItem, error) {

	result := make([]models.DiscoveryItem, 0)

	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	seen := make(map[string]bool)

	select {
	case <-ctx.Done():
		return result, ctx.Err()
	default:
	}

	base, err := url.Parse(host)

	if err != nil {
		return result, fmt.Errorf("invalid assessment URL")
	}
	client := httpx.NewClient(timeout, func(next *url.URL) bool {
		// Never follow redirects to another host.
		return httpx.SameOrigin(next, base)
	})
	resp, err := httpx.GetPage(ctx, client, base, useragent.RandomUserAgent())

	responseData := strings.Builder{}

	responseData.WriteString(strconv.Itoa(resp.Status))
	responseData.WriteString("\n")

	for name, values := range resp.Header {
		for _, value := range values {
			responseData.WriteString(name)
			responseData.WriteString(": ")
			responseData.WriteString(value)
			responseData.WriteString("\n")
		}
	}

	responseData.WriteString(resp.Body)

	raw := strings.ToLower(responseData.String())

	for wafName, signature := range WAFSignatures {
		key := fmt.Sprintf("%s", wafName)
		if seen[key] {
			continue
		}

		matches := make([]string, 0)
		version := ""
		score := 0

		for _, pattern := range signature.Patterns {
			if strings.Contains(raw, strings.ToLower(pattern)) {
				matches = append(matches, pattern)
				score += 1
			}
		}

		for _, pattern := range signature.VersionPatterns {
			re, err := regexp.Compile("(?i)" + pattern)
			if err != nil {
				continue
			}

			match := re.FindStringSubmatch(responseData.String())
			if len(match) > 1 {
				version = match[1]
				matches = append(matches, "version:"+pattern)
				score += 2
			}
		}

		if score == 0 {
			continue
		}

		seen[key] = true

		confidence := "Low"
		if score >= 3 {
			confidence = "Medium"
		}
		if score >= 5 {
			confidence = "High"
		}

		if confidence == "Low" {
			continue
		}

		evidences := map[C.EvidenceType]any{
			C.EvidenceType("matched_signatures"): matches,
			C.EvidenceType("response_headers"):   resp.Header,
			C.EvidenceType("http_status"):        resp.Status,
		}

		if len(signature.BypassTechniques) > 0 {
			evidences[C.EvidenceType("bypass_techniques")] =
				signature.BypassTechniques
		}

		result = append(result, models.DiscoveryItem{
			Type:       models.DiscoveryWebServiceType,
			Name:       models.WAFDiscovery,
			Product:    wafName,
			Version:    version,
			State:      "detected",
			StatusCode: resp.Status,
			Confidence: confidence,
			Evidences:  evidences,
		})
	}

	return result, nil
}
