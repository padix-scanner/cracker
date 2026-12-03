package discovery

import (
	"context"
	"fmt"
	"maps"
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
	wpIncludesRE        = regexp.MustCompile(`(?i)/wp-includes/`)
	versionTokenRE      = regexp.MustCompile(`^[0-9]+\.[0-9]+(?:\.[0-9]+)*$`)
	versionFromReadmeRE = regexp.MustCompile(`(?i)Version\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)
	versionFromCSSRE    = regexp.MustCompile(`(?i)Version:\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)
	userJSONRE          = regexp.MustCompile(`"slug"\s*:\s*"([^"]+)"`)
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
	// Version detection
	version, versionEvidences := detectVersion(home.Body, client, origin, ctx)
	maps.Copy(detectionEvidence, versionEvidences)

	if version != "" {
		result.version = version
	}
	result.score = 1 + len(detectionEvidence)
	result.evidences = detectionEvidence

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
	// =>check wp config
	wpConfigUrls := checkExistWPConfigFile(ctx, client, url)
	if len(wpConfigUrls) > 0 {
		reasons["wpConfigUrls"] = strings.Join(wpConfigUrls, ",")

	}
	// =>check users list
	users := enumerateUsersREST(ctx, client, url)
	if len(users) > 0 {
		reasons["usersEnumerates"] = strings.Join(users, ",")
	}
	// =>check reasons
	if len(reasons) == 0 {
		return false, reasons
	}
	return true, reasons
}

func detectVersion(homeBody string, client *http.Client, u *url.URL, ctx context.Context) (string, map[string]any) {
	orig := u.Clone()
	UA := constants.AppUserAgent
	var verEvidences map[string]any = map[string]any{}
	// Generator meta is the cleanest source.
	if v, _ := ExtractVersion(homeBody); v != "" {
		return v, verEvidences
	}

	// readme.html
	orig.Path = "/readme.html"
	orig.RawQuery = ""
	resp, err := httpx.GetPage(ctx, client, orig, UA)
	if err == nil && resp.Status == 200 {
		if m := versionFromReadmeRE.FindStringSubmatch(resp.Body); len(m) > 1 {
			verEvidences["readmeHtml"] = true
			return m[1], verEvidences
		}
	}

	// Default theme style.css (twentytwenty* / twenty*)
	for _, theme := range []string{
		"twentytwentyfour", "twentytwentythree", "twentytwentytwo",
		"twentytwentyone", "twentytwenty", "twentyseventeen",
	} {
		orig.Path = "/wp-content/themes/" + theme + "/style.css"
		resp, err := httpx.GetPage(ctx, client, orig, UA)
		if err == nil && resp.Status == 200 {
			if m := versionFromCSSRE.FindStringSubmatch(resp.Body); len(m) > 1 {
				verEvidences["theme"] = theme

				return m[1], verEvidences
			}
		}
	}
	return "", verEvidences
}

func enumerateUsersREST(ctx context.Context, client *http.Client, u *url.URL) []string {
	orig := u.Clone()
	orig.Path = "/wp-json/wp/v2/users"
	orig.RawQuery = ""
	resp, err := httpx.GetPage(ctx, client, orig, constants.AppUserAgent)
	if err != nil || resp.Status != 200 {
		return nil
	}
	// Very light JSON scrape – look for "slug" fields.
	matches := userJSONRE.FindAllStringSubmatch(resp.Body, 20)
	seen := make(map[string]struct{})
	var users []string
	for _, m := range matches {
		slug := strings.TrimSpace(m[1])
		if slug == "" {
			continue
		}
		if _, ok := seen[slug]; ok {
			continue
		}
		seen[slug] = struct{}{}
		users = append(users, slug)
	}
	return users
}

func checkExistWPConfigFile(ctx context.Context, client *http.Client, u *url.URL) []string {
	orig := u.Clone()
	var wpConfigUrls []string
	var wpConfigFiles []string = []string{
		"/wp-config.php.bak",
		"/wp-config.php.old",
		"/wp-config.php~",
		"/.wp-config.php.swp",
	}
	for _, file := range wpConfigFiles {
		if httpx.ProbePath(ctx, client, orig, file, constants.AppUserAgent) {
			orig = orig.JoinPath(file)
			wpConfigUrls = append(wpConfigUrls, orig.String())
		}
	}
	return wpConfigUrls
}

// ExtractVersion returns the WordPress version advertised in the generator
// meta tag (for example "WordPress 6.4.2" → "6.4.2") and where it came from.
// It returns empty strings when the page does not expose a version.
func ExtractVersion(body string) (version, source string) {
	gen := generatorContent(body)
	if gen == "" || !strings.Contains(strings.ToLower(gen), "wordpress") {
		return "", ""
	}
	for _, field := range strings.Fields(gen) {
		if versionTokenRE.MatchString(field) {
			return field, "generator meta tag"
		}
	}
	return "", ""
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
