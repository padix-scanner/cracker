package t1110003

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"padix_cracker/internal/lib/credgen"
	"padix_cracker/internal/lib/httpx"
	"padix_cracker/internal/terminal"
	"padix_cracker/pkg/constants"
	"padix_cracker/pkg/models"
	"strings"
)

type LoginAnalysis struct {
	URL             string   `json:"url"`
	Accessible      bool     `json:"accessible"`
	LoginFormFound  bool     `json:"login_form_found"`
	UsernameField   bool     `json:"username_field"`
	PasswordField   bool     `json:"password_field"`
	NonceFound      bool     `json:"nonce_found"`
	CaptchaDetected bool     `json:"captcha_detected"`
	MFADetected     bool     `json:"mfa_detected"`
	WAFDetected     bool     `json:"waf_detected"`
	RateLimited     bool     `json:"rate_limited"`
	CustomLogin     bool     `json:"custom_login"`
	StatusCode      int      `json:"status_code"`
	RedirectURL     string   `json:"redirect_url,omitempty"`
	Indicators      []string `json:"indicators"`
}

type WordpressServiceAttack struct{}

func (WordpressServiceAttack) Name() models.DiscoveryName {
	return models.WordpressDiscovery
}

func (WordpressServiceAttack) Attack(ctx context.Context, discovery models.DiscoveryItem, host string, ip net.IP) ([]models.AttackItem, error) {
	var result []models.AttackItem = []models.AttackItem{}
	// =>check exist login page
	loginUrl, ok := discovery.Evidences[constants.LoginUrlEvidence].(string)
	if !ok || loginUrl == "" {
		return result, fmt.Errorf("not found any login urls")
	}
	// =>generate user,pass
	users, pass, err := generateUserPasswords(discovery, host)
	if err != nil {
		return result, err
	}
	// =>brute force on login page
	terminal.ColoredInfo("Brute forcing Wordpress login page...")
	fmt.Println(users, pass)
	// jar, _ := cookiejar.New(nil)
	// client := httpx.NewClient(1*time.Minute, func(next *url.URL) bool {
	// 	return true
	// })
	// client.Jar = jar
	// defer client.CloseIdleConnections()

	// TODO:
	return result, nil
}

/***************************************/
func generateUserPasswords(discovery models.DiscoveryItem, host string) (users []string, passwords []string, err error) {
	var passwordsList []string
	// =>get predefined wp users
	var predefinedUsers []string
	if raw, ok := discovery.Evidences[constants.FoundedUsersEvidence].(string); ok && raw != "" {
		for _, u := range strings.Split(raw, ",") {
			u = strings.TrimSpace(u)
			if u != "" {
				predefinedUsers = append(predefinedUsers, u)
			}
		}
	}
	// =>get domains
	domain, err := httpx.ExtractDomain(host)
	if err != nil {
		domain = ""
	}
	// =>generate usernames list
	usersList, err := credgen.GenerateUsersList(credgen.UsersGeneratorOptions{
		Typ:             credgen.UsernameOrEmailGenerate,
		PredefinedUsers: predefinedUsers,
		Domain:          domain,
	})
	if err != nil {
		return usersList, passwordsList, fmt.Errorf("wp T1110.003 attack credgen users: ", err)
	}
	// fmt.Println("users:", usersList)
	// =>generate passwords list
	passwordsList, err = credgen.GeneratePasswordsList(credgen.PasswordsGeneratorOptions{
		IncludeCommon:   true,
		IncludeUsername: true,
		Usernames:       usersList,
	})
	if err != nil {
		return usersList, passwordsList, fmt.Errorf("wp T1110.003 attack credgen passwords: ", err)
	}
	// fmt.Println("passwords:", passwordsList)
	return usersList, passwordsList, nil
}
func testWpLoginPage(
	ctx context.Context,
	client *http.Client,
	loginUrl string,
	username string,
	password string,
) (*LoginAnalysis, error) {

	result := &LoginAnalysis{
		URL:        loginUrl,
		Indicators: make([]string, 0),
	}
	url, _ := url.Parse(loginUrl)
	resp, err := httpx.GetPage(
		ctx,
		client,
		url,
		constants.AppUserAgent,
	)
	if err != nil {
		return nil, err
	}

	result.StatusCode = resp.Status
	result.Accessible = resp.Status >= 200 && resp.Status < 400

	// if resp.Request != nil && resp.Request.URL != nil {
	// 	result.RedirectURL = resp.Request.URL.String()
	// }

	if resp.Status == http.StatusTooManyRequests {
		result.RateLimited = true
		result.Indicators = append(result.Indicators, "HTTP 429: rate limited")
	}

	if resp.Status == http.StatusForbidden ||
		resp.Status == http.StatusServiceUnavailable {
		result.WAFDetected = true
		result.Indicators = append(result.Indicators, "Potential WAF or security restriction")
	}

	if err != nil {
		return nil, err
	}

	html := strings.ToLower(resp.Body)

	result.UsernameField = strings.Contains(html, `name="log"`)
	result.PasswordField = strings.Contains(html, `name="pwd"`)

	result.LoginFormFound = result.UsernameField && result.PasswordField

	if result.LoginFormFound {
		result.Indicators = append(result.Indicators, "WordPress login form detected")
	}

	if strings.Contains(html, "wpnonce") ||
		strings.Contains(html, "nonce") {
		result.NonceFound = true
		result.Indicators = append(result.Indicators, "Nonce-related field detected")
	}

	captchaIndicators := []string{
		"recaptcha",
		"hcaptcha",
		"cf-turnstile",
		"captcha",
	}

	for _, indicator := range captchaIndicators {
		if strings.Contains(html, indicator) {
			result.CaptchaDetected = true
			result.Indicators = append(
				result.Indicators,
				"CAPTCHA indicator: "+indicator,
			)
			break
		}
	}

	mfaIndicators := []string{
		"two-factor",
		"two_factor",
		"two factor authentication",
		"authenticator code",
		"one-time password",
		"otp",
	}

	for _, indicator := range mfaIndicators {
		if strings.Contains(html, indicator) {
			result.MFADetected = true
			result.Indicators = append(
				result.Indicators,
				"MFA indicator: "+indicator,
			)
			break
		}
	}

	wafIndicators := []string{
		"cloudflare",
		"incapsula",
		"access denied",
		"web application firewall",
		"request blocked",
	}

	for _, indicator := range wafIndicators {
		if strings.Contains(html, indicator) {
			result.WAFDetected = true
			result.Indicators = append(
				result.Indicators,
				"WAF indicator: "+indicator,
			)
			break
		}
	}

	if !strings.Contains(
		strings.ToLower(result.RedirectURL),
		"/wp-login.php",
	) && result.RedirectURL != "" {
		result.CustomLogin = true
	}

	return result, nil
}
