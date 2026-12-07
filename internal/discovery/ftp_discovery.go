package discovery

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	C "padix_cracker/pkg/constants"
	"padix_cracker/pkg/models"
	"strconv"
	"strings"
	"time"
)

type FTPDiscovery struct{}

func (FTPDiscovery) Name() models.DiscoveryName {
	return models.FTPDiscovery
}

func (FTPDiscovery) Type() models.DiscoveryType {
	return models.DiscoveryProtocolType
}

func (f FTPDiscovery) Discover(
	ctx context.Context,
	stopCtx context.Context,
	host string,
	ip net.IP,
	timeout time.Duration,
) ([]models.DiscoveryItem, error) {

	result := make([]models.DiscoveryItem, 0)

	timeout = 5 * time.Second

	var commonPorts = []ftpCommonPort{
		{"21", false},   // standard FTP / explicit FTPS
		{"990", true},   // implicit FTPS
		{"2121", false}, // common alternate
		{"8021", false}, // common alternate
	}
	for _, port := range commonPorts {
		// Stop scheduling new targets on Ctrl+C.
		if stopCtx.Err() != nil {
			break
		}
		if item, ok := f.probe(ctx, host, ip, port.port, port.implicit, timeout); ok {
			result = append(result, item)
			break
		}
	}

	return result, nil
}

func (f FTPDiscovery) probe(
	ctx context.Context,
	host string,
	ip net.IP,
	port string,
	implicit bool,
	timeout time.Duration,
) (models.DiscoveryItem, bool) {
	address := net.JoinHostPort(ip.String(), port)
	dialer := &net.Dialer{Timeout: timeout}

	var (
		conn     net.Conn
		err      error
		findings = make([]string, 0)
	)

	if implicit {
		td := &tls.Dialer{NetDialer: dialer, Config: ftpTLSConfig(host)}
		conn, err = td.DialContext(ctx, "tcp", address)
		if err == nil {
			if _, ok := conn.(*tls.Conn); ok {
				var issues []string
				findings = append(findings, issues...)
			}
		}
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", address)
	}
	if err != nil {
		return models.DiscoveryItem{}, false
	}

	s := &ftpSession{ctx: ctx, conn: conn, reader: bufio.NewReader(conn), timeout: timeout}
	defer func() { _ = s.conn.Close() }()

	// 1. Greeting.
	code, banner, err := s.read()
	if err != nil || code != 220 {
		return models.DiscoveryItem{}, false
	}

	// 2. Product / version / CPE from the banner.
	product, version, cpe, matched := fingerprintFTP(banner)
	if !matched {
		product, version = identifyFTPServer(banner)
	}

	// 3. FEAT.
	featureLines := make([]string, 0)
	featRaw := ""
	if c, resp, err := s.cmd("FEAT"); err == nil && c == 211 {
		featRaw = resp
		featureLines = parseFTPFeatures(resp)
	}
	featIndex := indexFTPFeatures(featureLines)

	// 4. SYST.
	system := ""
	if !s.dead {
		if c, resp, err := s.cmd("SYST"); err == nil && c == 215 {
			system = strings.TrimSpace(strings.TrimPrefix(resp, "215"))
		}
	}

	// 5. Explicit TLS upgrade + certificate collection.
	supportsTLS := implicit || ftpSupportsTLS(featIndex)
	if !implicit && !s.dead {
		if c, _, err := s.cmd("AUTH TLS"); err == nil && c == 234 {
			supportsTLS = true

			tc := tls.Client(s.conn, ftpTLSConfig(host))
			hctx, cancel := context.WithTimeout(ctx, timeout)
			_ = tc.SetDeadline(s.deadline())
			if herr := tc.HandshakeContext(hctx); herr == nil {
				s.conn = tc
				s.reader = bufio.NewReader(tc)
				var issues []string
				_, issues = describeFTPTLS(tc.ConnectionState(), host)
				findings = append(findings, issues...)
			} else {
				s.dead = true
			}
			cancel()
		}
	}

	// 6. Anonymous login (over TLS when it was negotiated).
	allowedAnonymous := false
	if !s.dead {
		allowedAnonymous = probeAnonymousFTP(s)
		if allowedAnonymous {
			findings = append(findings, "anonymous_login_allowed")
		}
	}

	// 7. Polite close.
	if !s.dead {
		_, _ = fmt.Fprintf(s.conn, "QUIT\r\n")
	}

	// Findings.
	if !supportsTLS {
		findings = append(findings, "no_tls_support_cleartext_credentials")
	}
	if version != "" {
		findings = append(findings, "banner_discloses_version")
	}
	findings = append(findings, ftpKnownRisks(product, version)...)

	// Evidences.
	mode := "explicit"
	if implicit {
		mode = "implicit"
	}

	options := map[string]any{
		"mode":         mode,
		"supports_tls": supportsTLS,
		"features":     featureLines,
		"capabilities": ftpCapabilities(featIndex, supportsTLS),
		"system":       system,
		"os_hint":      ftpOSHint(system),
	}

	evidences := map[C.EvidenceType]any{
		C.ServiceBannerEvidence:  banner,
		C.ServiceOptionsEvidence: options,
		C.FTPFindingsEvidence:    findings,
	}
	if featRaw != "" {
		evidences[C.FTPFeaturesEvidence] = featRaw
	}
	if cpe != "" {
		evidences[C.FTPCPEEvidence] = cpe
	}

	if allowedAnonymous {
		evidences[C.FTPAnonymousEvidence] = true
	}

	confidence := "low"
	switch {
	case matched && version != "":
		confidence = "high"
	case matched || version != "":
		confidence = "medium"
	}

	return models.DiscoveryItem{
		Type:       models.DiscoveryProtocolType,
		Name:       models.FTPDiscovery,
		Product:    product,
		Version:    version,
		Port:       port,
		Protocol:   "TCP",
		State:      "open",
		Confidence: confidence,
		Evidences:  evidences,
	}, true
}
func ftpSupportsTLS(idx map[string][]string) bool {
	for _, p := range idx["AUTH"] {
		up := strings.ToUpper(p)
		if strings.Contains(up, "TLS") || strings.Contains(up, "SSL") {
			return true
		}
	}
	return false
}
func ftpCapabilities(idx map[string][]string, supportsTLS bool) map[string]bool {
	has := func(n string) bool { _, ok := idx[n]; return ok }
	return map[string]bool{
		"tls":       supportsTLS,
		"pbsz_prot": has("PBSZ") && has("PROT"),
		"utf8":      has("UTF8"),
		"mlsd":      has("MLSD") || has("MLST"),
		"epsv":      has("EPSV"),
		"resume":    has("REST"),
		"size":      has("SIZE"),
		"mdtm":      has("MDTM"),
		"tvfs":      has("TVFS"),
	}
}
func ftpOSHint(system string) string {
	s := strings.ToLower(system)
	switch {
	case strings.Contains(s, "windows"):
		return "windows"
	case strings.Contains(s, "unix"):
		return "unix"
	case strings.Contains(s, "vms"):
		return "vms"
	case strings.Contains(s, "netware"):
		return "netware"
	case strings.Contains(s, "os/400"):
		return "os400"
	case strings.Contains(s, "mvs"):
		return "mvs"
	}
	return ""
}

// ftpKnownRisks returns hints for well-known problematic releases.
// These are version-string matches only; verify before reporting.
func ftpKnownRisks(product, version string) []string {
	p := strings.ToLower(product)
	out := make([]string, 0)

	switch {
	case strings.Contains(p, "vsftpd") && version == "2.3.4":
		out = append(out, "vsftpd_2.3.4_backdoor_CVE-2011-2523")
	case strings.Contains(p, "proftpd") && strings.HasPrefix(version, "1.3.5"):
		out = append(out, "proftpd_1.3.5_mod_copy_CVE-2015-3306_verify")
	}
	return out
}

// indexFTPFeatures maps "MLST" -> ["type*;size*;"], "AUTH" -> ["TLS", "SSL"], ...
func indexFTPFeatures(lines []string) map[string][]string {
	idx := make(map[string][]string)
	for _, l := range lines {
		name, param, _ := strings.Cut(l, " ")
		name = strings.ToUpper(name)
		idx[name] = append(idx[name], strings.TrimSpace(param))
	}
	return idx
}

func probeAnonymousFTP(s *ftpSession) bool {
	allowed := false

	code, _, err := s.cmd("USER anonymous")
	if err != nil {
		return allowed
	}

	if code == 331 || code == 332 {
		code, _, err = s.cmd("PASS anonymous@example.com")
		if err != nil {
			return allowed
		}
	}

	if code == 230 {
		allowed = true
	}
	return allowed
}

func readFTPResponse(reader *bufio.Reader) (string, error) {
	var lines []string

	for i := 0; i < 20; i++ {
		line, err := reader.ReadString('\n')
		if err != nil {
			return strings.Join(lines, ""), err
		}

		line = strings.TrimRight(line, "\r\n")
		lines = append(lines, line)

		// FTP multiline response:
		// 220-First line
		// 220-Second line
		// 220 Last line
		if len(line) >= 4 {
			if line[3] == ' ' {
				return strings.Join(lines, "\n"), nil
			}

			if line[3] == '-' {
				continue
			}
		} else {
			return strings.Join(lines, "\n"), nil
		}
	}

	return strings.Join(lines, "\n"), nil
}

func identifyFTPServer(banner string) (string, string) {
	for _, pattern := range ftpVersionPatterns {
		matches := pattern.FindStringSubmatch(banner)
		if len(matches) == 0 {
			continue
		}

		version := ""
		if len(matches) > 1 {
			version = matches[1]
		}

		product := strings.TrimSpace(pattern.FindString(banner))

		if version != "" {
			return product, version
		}

		return product, ""
	}

	return "FTP Server", ""
}

func parseFTPFeatures(response string) []string {
	features := make([]string, 0)

	for _, line := range strings.Split(response, "\n") {
		line = strings.TrimSpace(line)

		if len(line) < 4 {
			continue
		}

		// Skip FTP response status codes.
		if _, err := strconv.Atoi(line[:3]); err == nil {
			line = strings.TrimSpace(line[4:])
		}

		if line == "" || line == "End" {
			continue
		}

		features = append(features, line)
	}

	return features
}
func ftpTLSConfig(host string) *tls.Config {
	cfg := &tls.Config{
		InsecureSkipVerify: true, // discovery only: we inspect the certificate, we do not trust it
		MinVersion:         tls.VersionTLS10,
	}
	if host != "" && net.ParseIP(host) == nil {
		cfg.ServerName = host
	}
	return cfg
}
func describeFTPTLS(state tls.ConnectionState, host string) (map[string]any, []string) {
	info := map[string]any{
		"version":      ftpTLSVersionName(state.Version),
		"cipher_suite": tls.CipherSuiteName(state.CipherSuite),
	}
	issues := make([]string, 0)

	if state.Version < tls.VersionTLS12 {
		issues = append(issues, "legacy_tls_version")
	}

	if len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]
		now := time.Now()
		sum := sha256.Sum256(leaf.Raw)
		selfSigned := bytes.Equal(leaf.RawSubject, leaf.RawIssuer)

		cert := map[string]any{
			"subject":             leaf.Subject.String(),
			"issuer":              leaf.Issuer.String(),
			"dns_names":           leaf.DNSNames,
			"not_before":          leaf.NotBefore.UTC().Format(time.RFC3339),
			"not_after":           leaf.NotAfter.UTC().Format(time.RFC3339),
			"days_remaining":      int(leaf.NotAfter.Sub(now).Hours() / 24),
			"self_signed":         selfSigned,
			"sha256":              hex.EncodeToString(sum[:]),
			"key_algorithm":       leaf.PublicKeyAlgorithm.String(),
			"signature_algorithm": leaf.SignatureAlgorithm.String(),
		}

		if host != "" {
			match := leaf.VerifyHostname(host) == nil
			cert["hostname_match"] = match
			if !match && net.ParseIP(host) == nil {
				issues = append(issues, "certificate_hostname_mismatch")
			}
		}
		if now.After(leaf.NotAfter) {
			issues = append(issues, "certificate_expired")
		}
		if selfSigned {
			issues = append(issues, "certificate_self_signed")
		}
		info["certificate"] = cert
	}

	return info, issues
}
func ftpTLSVersionName(v uint16) string {
	switch v {
	case tls.VersionSSL30:
		return "SSLv3"
	case tls.VersionTLS10:
		return "TLS1.0"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS13:
		return "TLS1.3"
	}
	return fmt.Sprintf("0x%04x", v)
}
func fingerprintFTP(banner string) (product, version, cpe string, matched bool) {
	for _, sig := range ftpSignatures {
		m := sig.re.FindStringSubmatch(banner)
		if m == nil {
			continue
		}
		if len(m) > 1 {
			version = strings.TrimRight(m[1], ".")
		}
		if sig.cpeVendor != "" {
			v := version
			if v == "" {
				v = "*"
			}
			cpe = fmt.Sprintf("cpe:2.3:a:%s:%s:%s:*:*:*:*:*:*:*", sig.cpeVendor, sig.cpeProduct, v)
		}
		return sig.product, version, cpe, true
	}
	return "", "", "", false
}

/*****************************************/
func (s *ftpSession) deadline() time.Time {
	d := time.Now().Add(s.timeout)
	if cd, ok := s.ctx.Deadline(); ok && cd.Before(d) {
		return cd
	}
	return d
}

func (s *ftpSession) read() (int, string, error) {
	_ = s.conn.SetDeadline(s.deadline())
	resp, err := readFTPResponse(s.reader)
	if err != nil {
		s.dead = true
	}
	return ftpCode(resp), resp, err
}

func (s *ftpSession) cmd(format string, args ...any) (int, string, error) {
	_ = s.conn.SetDeadline(s.deadline())
	if _, err := fmt.Fprintf(s.conn, format+"\r\n", args...); err != nil {
		s.dead = true
		return 0, "", err
	}
	return s.read()
}

func ftpCode(resp string) int {
	if len(resp) < 3 {
		return 0
	}
	n, err := strconv.Atoi(resp[:3])
	if err != nil {
		return 0
	}
	return n
}
