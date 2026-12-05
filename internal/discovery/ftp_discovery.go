package discovery

import (
	"bufio"
	"context"
	"fmt"
	"net"
	C "padix_cracker/pkg/constants"
	"padix_cracker/pkg/models"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type FTPDiscovery struct{}

func (FTPDiscovery) Name() models.DiscoveryName {
	return models.FtpDiscovery
}

func (FTPDiscovery) Type() models.DiscoveryType {
	return models.DiscoveryProtocolType
}

var ftpVersionPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)vsftpd\s+([\d.]+)`),
	regexp.MustCompile(`(?i)proftpd\s+([\d.]+)`),
	regexp.MustCompile(`(?i)pure-ftpd(?:\s+\[?([\d.]+))?`),
	regexp.MustCompile(`(?i)filezilla\s+server\s+([\d.]+)`),
	regexp.MustCompile(`(?i)serv-u\s+([\d.]+)`),
	regexp.MustCompile(`(?i)wu-ftpd\s+([\d.]+)`),
	regexp.MustCompile(`(?i)microsoft\s+ftp\s+service(?:\s+version\s+([\d.]+))?`),
}

func (FTPDiscovery) Discover(
	ctx context.Context,
	host string,
	ip net.IP,
	timeout time.Duration,
) ([]models.DiscoveryItem, error) {

	result := make([]models.DiscoveryItem, 0)
	var evidences map[C.EvidenceType]any = map[C.EvidenceType]any{}

	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	port := "21"
	address := net.JoinHostPort(ip.String(), port)

	dialer := net.Dialer{
		Timeout: timeout,
	}

	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return result, nil
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	reader := bufio.NewReader(conn)

	// Read FTP server greeting.
	banner, err := readFTPResponse(reader)
	if err != nil {
		return result, nil
	}

	if !strings.HasPrefix(banner, "220") {
		return result, nil
	}
	evidences[C.ServiceBannerEvidence] = banner

	// Extract FTP server product and version.
	product, version := identifyFTPServer(banner)

	// Request supported FTP features.
	features := make([]string, 0)

	if _, err := fmt.Fprintf(conn, "FEAT\r\n"); err == nil {
		featResponse, err := readFTPResponse(reader)
		if err == nil {
			evidences["features_banner"] = featResponse
			features = parseFTPFeatures(featResponse)
		}
	}

	evidences[C.ServiceOptionsEvidence] = features

	// Check whether the server advertises explicit TLS support.
	supportsTLS := false

	for _, feature := range features {
		if strings.Contains(strings.ToUpper(feature), "AUTH TLS") ||
			strings.Contains(strings.ToUpper(feature), "AUTH SSL") {
			supportsTLS = true
			break
		}
	}

	evidences[C.ServiceOptionsEvidence] = fmt.Sprintf(" supports_tls=%t", supportsTLS)

	// Identify server response to SYST.
	if _, err := fmt.Fprintf(conn, "SYST\r\n"); err == nil {
		systResponse, err := readFTPResponse(reader)
		if err == nil {
			evidences[C.ServiceOptionsEvidence] = fmt.Sprintf(" system=%s", systResponse)
		}
	}

	// Close FTP session politely.
	_, _ = fmt.Fprintf(conn, "QUIT\r\n")

	item := models.DiscoveryItem{
		Type:       models.DiscoveryProtocolType,
		Name:       models.FtpDiscovery,
		Product:    product,
		Version:    version,
		Port:       port,
		Protocol:   "TCP",
		State:      "open",
		Confidence: "high",
		Evidences:  evidences,
	}

	result = append(result, item)

	return result, nil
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
