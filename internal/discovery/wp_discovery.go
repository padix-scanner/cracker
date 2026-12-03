package discovery

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"padix_cracker/internal/lib/httpx"
	"padix_cracker/pkg/constants"
	"padix_cracker/pkg/models"
	"regexp"
	"strings"
	"time"
)

var (
	// The generator meta tag may list name before content or the reverse.
	generatorRE      = regexp.MustCompile(`(?is)<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']`)
	generatorRevRE   = regexp.MustCompile(`(?is)<meta[^>]+content=["']([^"']+)["'][^>]+name=["']generator["']`)
	wpAssetVersionRE = regexp.MustCompile(
		`(?i)(?:wp-includes|wp-content)/[^"'? ]+\.(?:css|js)[^"']*?[?&]ver=([0-9][0-9a-zA-Z._-]*)`,
	)
	wpLoginRE = regexp.MustCompile(
		`(?i)id=["']loginform["']|name=["']log["']|wp-submit`,
	)
	wpContentRE = regexp.MustCompile(
		`(?i)/wp-content/|/wp-includes/`,
	)
	wpIncludesRE = regexp.MustCompile(`(?i)/wp-includes/`)
)

type wpProbeResult struct {
	score      int
	version    string
	statusCode int
	port       string
	scheme     string
	evidences  map[string]any
}

type WordPressDiscovery struct{}

func (WordPressDiscovery) Name() models.DiscoveryName { return models.WordpressDiscovery }
func (WordPressDiscovery) Type() models.DiscoveryType { return models.DiscoveryWebServiceType }

func (WordPressDiscovery) Discover(ctx context.Context, host string, ip net.IP, timeout time.Duration) ([]models.DiscoveryItem, error) {
	var result []models.DiscoveryItem = []models.DiscoveryItem{}

	probe, err := probeWordPress(
		ctx,
		host,
		ip,
		timeout,
	)
	if err != nil || probe.score < 3 {
		return result, err
	}
	confidence := "medium"
	if probe.score >= 5 {
		confidence = "high"
	}

	result = append(result, models.DiscoveryItem{
		Product:    "WordPress",
		Version:    probe.version,
		Port:       probe.port,
		Protocol:   probe.scheme,
		State:      "detected",
		StatusCode: probe.statusCode,
		Confidence: confidence,
		Evidences:  probe.evidences,
	})

	return result, nil
}

/*************************************************/
/*************************************************/
/*************************************************/

func probeWordPress(
	ctx context.Context,
	host string,
	ip net.IP,
	timeout time.Duration,
) (wpProbeResult, error) {
	result := wpProbeResult{
		score:     0,
		evidences: map[string]any{},
	}
	UA := constants.AppUserAgent
	base, err := url.Parse(host)
	if err != nil {
		return result, fmt.Errorf("invalid assessment URL")
	}
	// Follow same-site redirects once up front and use the origin the site
	// really serves from. An unreachable target is an error, not "no findings".
	origin, err := httpx.ResolveOrigin(ctx, base, timeout, UA)
	if err != nil {
		return result, err
	}
	result.port = origin.Port()
	result.scheme = origin.Scheme

	client := httpx.NewClient(timeout, func(next *url.URL) bool {
		// Never follow redirects to another host.
		return httpx.SameOrigin(next, origin)
	})
	defer client.CloseIdleConnections()
	//  Fetch home page and detect WordPress.
	home, err := httpx.GetPage(ctx, client, origin, UA)
	if err != nil {
		return result, fmt.Errorf("fetch home page: %w", err)
	}

	isWP, detectionEvidence := Detect(home.Body, ctx, client, origin)

	if !isWP {
		return result, nil
	}

	result.score = 1 + len(detectionEvidence)
	result.evidences = detectionEvidence

	// TODO: result.version

	return result, nil
}

func Detect(body string, ctx context.Context, client *http.Client, url *url.URL) (found bool, evidences map[string]any) {
	UA := constants.AppUserAgent
	lower := strings.ToLower(body)

	var reasons map[string]any = map[string]any{}
	if wpContentRE.MatchString(lower) {
		reasons["wpContent"] = true
	}
	if wpIncludesRE.MatchString(lower) {
		reasons["wpIncludes"] = true
	}
	if httpx.ProbePath(ctx, client, url, "/wp-admin/", UA) {
		reasons["wpAdmin"] = true
	}
	// =>if content has generator meta tag
	if gen := generatorContent(body); gen != "" &&
		strings.Contains(strings.ToLower(gen), "wordpress") {
		reasons["generatorMetaTag"] = gen
	}
	// =>check login page
	if httpx.ProbePath(ctx, client, url, "/wp-login.php", UA) {
		url = url.JoinPath("wp-login.php")
		reasons["loginUrl"] = url.String()
	}

	if len(reasons) == 0 {
		return false, reasons
	}
	return true, reasons
}

func generatorContent(body string) string {
	if m := generatorRE.FindStringSubmatch(body); len(m) > 1 {
		return strings.TrimSpace(m[1])
	}
	if m := generatorRevRE.FindStringSubmatch(body); len(m) > 1 {
		return strings.TrimSpace(m[1])
	}
	return ""
}
