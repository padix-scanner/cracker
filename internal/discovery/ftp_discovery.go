package discovery

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	C "padix_cracker/pkg/constants"
	"padix_cracker/pkg/models"
)

type FTPDiscovery struct{}

func (FTPDiscovery) Name() models.DiscoveryName { return models.FTPDiscovery }

func (FTPDiscovery) Type() models.DiscoveryType { return models.DiscoveryProtocolType }

func (f FTPDiscovery) Discover(
	ctx context.Context,
	stopCtx context.Context,
	host string,
	ip net.IP,
	timeout time.Duration,
) ([]models.DiscoveryItem, error) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	found := make([]*models.DiscoveryItem, len(ftpCommonPorts))
	var wg sync.WaitGroup
	for i, p := range ftpCommonPorts {
		if stopCtx.Err() != nil { // stop scheduling new targets on Ctrl+C
			break
		}
		wg.Add(1)
		go func(i int, p ftpCommonPort) {
			defer wg.Done()
			if item, ok := f.probe(ctx, host, ip, p.port, p.implicit, timeout); ok {
				found[i] = &item
			}
		}(i, p)
	}
	wg.Wait()

	result := make([]models.DiscoveryItem, 0, len(found))
	for _, item := range found { // all FTP ports, in port order
		if item != nil {
			result = append(result, *item)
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
		findings []string
		tlsInfo  map[string]any
	)

	if implicit {
		td := &tls.Dialer{NetDialer: dialer, Config: ftpTLSConfig(host)}
		conn, err = td.DialContext(ctx, "tcp", address)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", address)
	}
	if err != nil {
		return models.DiscoveryItem{}, false
	}

	s := &ftpSession{ctx: ctx, conn: conn, reader: bufio.NewReader(conn), timeout: timeout, remoteIP: ip}
	defer func() { _ = s.conn.Close() }()

	if tc, ok := conn.(*tls.Conn); ok { // implicit FTPS
		s.tlsOn = true
		var issues []string
		tlsInfo, issues = describeFTPTLS(tc.ConnectionState(), host)
		findings = append(findings, issues...)
	}

	// 1. Greeting (some servers send 120 first).
	code, banner, err := s.read()
	if err == nil && code == 120 {
		code, banner, err = s.read()
	}
	if err != nil || code != 220 {
		return models.DiscoveryItem{}, false
	}

	// 2. Product / version / CPE + banner leaks.
	product, version, cpe, matched := fingerprintFTP(banner)
	if product == "" {
		product = "FTP Server"
	}
	intel, issues := ftpBannerIntel(banner, version)
	findings = append(findings, issues...)

	// 3. FEAT, SYST, SITE HELP (all pre-auth, read-only).
	featureLines, featRaw := make([]string, 0), ""
	if c, resp, err := s.cmd("FEAT"); err == nil && c == 211 {
		featRaw = resp
		featureLines = parseFTPFeatures(resp)
	}
	featIndex := indexFTPFeatures(featureLines)

	system := ""
	if c, resp, err := s.cmd("SYST"); err == nil && c == 215 {
		system = strings.TrimSpace(strings.TrimPrefix(resp, "215"))
	}

	if c, resp, err := s.cmd("SITE HELP"); err == nil && c == 214 {
		up := strings.ToUpper(resp)
		for _, name := range []string{"CPFR", "EXEC"} { // mod_copy / SITE EXEC
			if strings.Contains(up, name) {
				findings = append(findings, "site_"+strings.ToLower(name)+"_available")
			}
		}
	}

	// 4. Explicit TLS upgrade + certificate collection.
	supportsTLS := implicit || ftpSupportsTLS(featIndex)
	if !implicit && !s.dead {
		if c, _, err := s.cmd("AUTH TLS"); err == nil && c == 234 {
			supportsTLS = true

			tc := tls.Client(s.conn, ftpTLSConfig(host))
			hctx, cancel := context.WithTimeout(ctx, timeout)
			_ = tc.SetDeadline(s.deadline())
			herr := tc.HandshakeContext(hctx)
			cancel()
			if herr == nil {
				s.conn, s.reader, s.tlsOn = tc, bufio.NewReader(tc), true
				var issues []string
				tlsInfo, issues = describeFTPTLS(tc.ConnectionState(), host)
				findings = append(findings, issues...)
			} else {
				s.dead = true
			}
		}
	}

	// 5. Anonymous login (over TLS when negotiated).
	anon, anonFindings := probeAnonymousFTP(s)
	findings = append(findings, anonFindings...)

	// 6. Polite close.
	_, _, _ = s.cmd("QUIT")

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
	if len(intel) > 0 {
		options["banner_intel"] = intel
	}
	if tlsInfo != nil {
		options["tls"] = tlsInfo
	}
	if anon != nil {
		options["anonymous"] = anon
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
	if anon != nil {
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

// probeAnonymousFTP returns (nil, nil) when anonymous login is refused.
// On success it adds the cwd and a bounded read-only root listing (cleartext sessions only).
func probeAnonymousFTP(s *ftpSession) (map[string]any, []string) {
	if s.dead {
		return nil, nil
	}
	code, _, err := s.cmd("USER anonymous")
	if err == nil && (code == 331 || code == 332) {
		code, _, err = s.cmd("PASS anonymous@example.com")
	}
	if err != nil || code != 230 {
		return nil, nil
	}

	res := map[string]any{}
	findings := []string{"anonymous_login_allowed"}

	if c, r, err := s.cmd("PWD"); err == nil && c == 257 {
		res["pwd"] = firstLine(r)
	}

	if !s.tlsOn { // data-channel TLS (PROT P + session reuse) intentionally not handled
		entries, pasvIP := s.listRoot()
		if len(entries) > 0 {
			res["listing"] = entries
			var sensitive []string
			for _, l := range entries {
				if ftpSensitiveRe.MatchString(l) {
					sensitive = append(sensitive, l)
				}
			}
			if len(sensitive) > 0 {
				res["sensitive_candidates"] = sensitive
				findings = append(findings, "anonymous_sensitive_files_visible")
			}
		}
		// Public target advertising a private PASV address = internal IP leak.
		if pip := net.ParseIP(pasvIP); pip != nil && pip.IsPrivate() && !s.remoteIP.IsPrivate() {
			res["pasv_ip"] = pasvIP
			findings = append(findings, "pasv_internal_ip_disclosure")
		}
	}
	return res, findings
}

// listRoot runs PASV + LIST (max 50 entries / 64 KB). It always connects to the control IP.
func (s *ftpSession) listRoot() (entries []string, pasvIP string) {
	c, resp, err := s.cmd("PASV")
	if err != nil || c != 227 {
		return
	}
	m := ftpPasvRe.FindStringSubmatch(resp)
	if m == nil {
		return
	}
	pasvIP = strings.Join(m[1:5], ".")
	p1, _ := strconv.Atoi(m[5])
	p2, _ := strconv.Atoi(m[6])

	d := net.Dialer{Timeout: s.timeout}
	dc, err := d.DialContext(s.ctx, "tcp", net.JoinHostPort(s.remoteIP.String(), strconv.Itoa(p1*256+p2)))
	if err != nil {
		return
	}
	defer dc.Close()

	if c, _, err := s.cmd("LIST"); err != nil || (c != 150 && c != 125) {
		return
	}
	_ = dc.SetDeadline(s.deadline())
	data, _ := io.ReadAll(io.LimitReader(dc, 64<<10))
	for _, l := range strings.Split(string(data), "\n") {
		if l = strings.TrimSpace(l); l == "" {
			continue
		}
		if len(entries) >= 50 {
			break
		}
		entries = append(entries, l)
	}
	return
}

// ftpBannerIntel extracts IPs / emails / hostnames leaked in the banner.
func ftpBannerIntel(banner, version string) (map[string]any, []string) {
	scan := banner
	if version != "" {
		scan = strings.ReplaceAll(scan, version, "") // version strings can look like IPs
	}
	intel := map[string]any{}
	var findings, ips []string
	internal := false

	for _, m := range ftpIPv4Re.FindAllString(scan, -1) {
		if ip := net.ParseIP(m); ip != nil {
			ips = append(ips, m)
			internal = internal || ip.IsPrivate() || ip.IsLoopback()
		}
	}
	if internal {
		findings = append(findings, "banner_discloses_internal_ip")
	}

	for k, v := range map[string][]string{
		"ips":       ips,
		"emails":    ftpEmailRe.FindAllString(scan, -1),
		"hostnames": ftpHostRe.FindAllString(scan, -1),
	} {
		if v = uniq(v); len(v) > 0 {
			intel[k] = v
		}
	}
	return intel, findings
}

func uniq(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, v := range in {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// ftpKnownRisks: version-string matches only (banners can lie); verify before reporting.
func ftpKnownRisks(product, version string) []string {
	p := strings.ToLower(product)
	switch {
	case strings.Contains(p, "vsftpd") && version == "2.3.4":
		return []string{"vsftpd_2.3.4_backdoor_CVE-2011-2523"}
	case strings.Contains(p, "proftpd") && version == "1.3.3c":
		return []string{"proftpd_1.3.3c_backdoor"}
	case strings.Contains(p, "proftpd") && version == "1.3.5": // fixed in 1.3.5a
		return []string{"proftpd_1.3.5_mod_copy_CVE-2015-3306_verify"}
	case strings.Contains(p, "wu-ftpd"):
		return []string{"wu-ftpd_eol_multiple_vulns"}
	}
	return nil
}

// ---------------------------------------------------------------- features

func parseFTPFeatures(response string) []string {
	features := make([]string, 0)
	lines := strings.Split(response, "\n")
	for i, l := range lines {
		l = strings.TrimRight(l, "\r")
		if ftpHasCode(l) {
			if i == 0 || i == len(lines)-1 {
				continue // "211-Features:" / "211 End"
			}
			l = l[min(4, len(l)):]
		}
		if l = strings.TrimSpace(l); l != "" {
			features = append(features, l)
		}
	}
	return features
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
		"ccc":       has("CCC"), // client may drop control-channel encryption
		"utf8":      has("UTF8"),
		"mlsd":      has("MLSD") || has("MLST"),
		"epsv":      has("EPSV"),
		"resume":    has("REST"),
		"size":      has("SIZE"),
		"mdtm":      has("MDTM"),
	}
}

func ftpOSHint(system string) string {
	s := strings.ToLower(system)
	for _, h := range []string{"windows", "unix", "vms", "netware", "os/400", "mvs"} {
		if strings.Contains(s, h) {
			return strings.ReplaceAll(h, "/", "")
		}
	}
	return ""
}

// ---------------------------------------------------------------- TLS

func ftpTLSConfig(host string) *tls.Config {
	cfg := &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // discovery only: we inspect the certificate, we do not trust it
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
	var issues []string
	if state.Version < tls.VersionTLS12 {
		issues = append(issues, "legacy_tls_version")
	}
	if len(state.PeerCertificates) == 0 {
		return info, issues
	}

	leaf := state.PeerCertificates[0]
	sum := sha256.Sum256(leaf.Raw)
	selfSigned := bytes.Equal(leaf.RawSubject, leaf.RawIssuer)
	days := int(time.Until(leaf.NotAfter).Hours() / 24)

	keyBits := 0
	if k, ok := leaf.PublicKey.(*rsa.PublicKey); ok {
		if keyBits = k.N.BitLen(); keyBits < 2048 {
			issues = append(issues, "certificate_weak_key")
		}
	}

	cert := map[string]any{
		"subject":             leaf.Subject.String(),
		"issuer":              leaf.Issuer.String(),
		"dns_names":           leaf.DNSNames, // also useful for finding internal hostnames
		"ip_addresses":        leaf.IPAddresses,
		"not_after":           leaf.NotAfter.UTC().Format(time.RFC3339),
		"days_remaining":      days,
		"self_signed":         selfSigned,
		"sha256":              hex.EncodeToString(sum[:]),
		"key_algorithm":       leaf.PublicKeyAlgorithm.String(),
		"key_bits":            keyBits,
		"signature_algorithm": leaf.SignatureAlgorithm.String(),
	}

	if host != "" {
		match := leaf.VerifyHostname(host) == nil
		cert["hostname_match"] = match
		if !match && net.ParseIP(host) == nil {
			issues = append(issues, "certificate_hostname_mismatch")
		}
	}
	if days < 0 {
		issues = append(issues, "certificate_expired")
	}
	if selfSigned {
		issues = append(issues, "certificate_self_signed")
	}
	if leaf.SignatureAlgorithm == x509.SHA1WithRSA || leaf.SignatureAlgorithm == x509.MD5WithRSA {
		issues = append(issues, "certificate_weak_signature")
	}

	info["certificate"] = cert
	return info, issues
}

func ftpTLSVersionName(v uint16) string {
	switch v {
	case tls.VersionSSL30: //nolint:staticcheck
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

// ---------------------------------------------------------------- fingerprinting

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

// ---------------------------------------------------------------- session / protocol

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

// cmd sends a raw command line (no format verbs) and reads the reply.
func (s *ftpSession) cmd(line string) (int, string, error) {
	if s.dead {
		return 0, "", errors.New("ftp session closed")
	}
	_ = s.conn.SetDeadline(s.deadline())
	if _, err := io.WriteString(s.conn, line+"\r\n"); err != nil {
		s.dead = true
		return 0, "", err
	}
	return s.read()
}

func ftpHasCode(line string) bool {
	if len(line) < 3 {
		return false
	}
	for i := 0; i < 3; i++ {
		if line[i] < '0' || line[i] > '9' {
			return false
		}
	}
	return true
}

// readFTPResponse reads one reply per RFC 959: a multi-line reply
// ("220-...") ends with a line starting with the same code and a space.
func readFTPResponse(r *bufio.Reader) (string, error) {
	var lines []string
	code := ""
	for i := 0; i < 200; i++ {
		line, err := r.ReadString('\n')
		line = strings.TrimRight(line, "\r\n")
		if line != "" || err == nil {
			lines = append(lines, line)
		}
		resp := strings.Join(lines, "\n")
		if err != nil {
			return resp, err
		}
		if i == 0 {
			if !ftpHasCode(line) || !strings.HasPrefix(line[3:], "-") {
				return resp, nil // single-line reply (or not FTP: caller rejects via code 0)
			}
			code = line[:3]
			continue
		}
		if line == code || strings.HasPrefix(line, code+" ") {
			return resp, nil
		}
	}
	return strings.Join(lines, "\n"), errors.New("ftp response too long")
}

func ftpCode(resp string) int {
	if !ftpHasCode(resp) {
		return 0
	}
	n, _ := strconv.Atoi(resp[:3])
	return n
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(s, "\n")
	return strings.TrimSpace(l)
}
