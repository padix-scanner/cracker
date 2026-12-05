package discovery

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"net"
	C "padix_cracker/pkg/constants"
	"padix_cracker/pkg/models"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var mysqlVersionRegex = regexp.MustCompile(`(?i)^(\d+\.\d+\.\d+)`)

const (
	ClientSSL              uint32 = 1 << 11
	ClientCompress         uint32 = 1 << 5
	ClientProtocol41       uint32 = 1 << 9
	ClientPluginAuth       uint32 = 1 << 19
	ClientSecureConnection uint32 = 1 << 15
)

type mysqlOSInfo struct {
	Type       string // "Linux", "Windows", "BSD", "macOS", "Unknown"
	Name       string // "Ubuntu", "Debian", "CentOS", "Windows Server", etc.
	Version    string // "20.04", "22.04", "8", ... (best effort)
	Confidence string // "high", "medium", "low"
	Raw        string // original banner that was used
}

// Common patterns ordered from most specific → least specific.
var mysqlOSMatchers = []struct {
	re         *regexp.Regexp
	osType     string
	osName     string
	confidence string
}{
	// Ubuntu (very common in MySQL/MariaDB packages)
	{regexp.MustCompile(`(?i)ubuntu(?:0?\.|[-_])?(\d+\.\d+)`), "Linux", "Ubuntu", "high"},
	{regexp.MustCompile(`(?i)ubuntu`), "Linux", "Ubuntu", "high"},

	// Debian
	{regexp.MustCompile(`(?i)debian`), "Linux", "Debian", "high"},

	// RHEL family
	{regexp.MustCompile(`(?i)(?:centos|red\s*hat|rhel|rocky|alma)[^\d]*(\d+)`), "Linux", "RHEL", "high"},
	{regexp.MustCompile(`(?i)centos|red\s*hat|rhel|rocky|alma`), "Linux", "RHEL", "high"},

	// SUSE / openSUSE
	{regexp.MustCompile(`(?i)sles|suse|opensuse`), "Linux", "SUSE", "high"},

	// Amazon Linux
	{regexp.MustCompile(`(?i)amzn|amazon\s*linux`), "Linux", "Amazon Linux", "high"},

	// Generic Linux / Unix
	{regexp.MustCompile(`(?i)linux|gnu`), "Linux", "Linux", "medium"},
	{regexp.MustCompile(`(?i)unix`), "Unix", "Unix", "medium"},

	// BSD family
	{regexp.MustCompile(`(?i)freebsd`), "BSD", "FreeBSD", "high"},
	{regexp.MustCompile(`(?i)openbsd`), "BSD", "OpenBSD", "high"},
	{regexp.MustCompile(`(?i)netbsd`), "BSD", "NetBSD", "high"},
	{regexp.MustCompile(`(?i)bsd`), "BSD", "BSD", "medium"},

	// Windows
	{regexp.MustCompile(`(?i)windows\s*(server)?\s*(\d{4}|\d+\.\d+)?`), "Windows", "Windows", "high"},
	{regexp.MustCompile(`(?i)win32|win64|microsoft`), "Windows", "Windows", "medium"},

	// macOS / Darwin
	{regexp.MustCompile(`(?i)darwin|macos|os\s*x`), "macOS", "macOS", "high"},
}

type MysqlDiscovery struct{}

func (MysqlDiscovery) Name() models.DiscoveryName {
	return models.MysqlDiscovery
}

func (MysqlDiscovery) Type() models.DiscoveryType {
	return models.DiscoveryWebServiceType
}

func (M MysqlDiscovery) Discover(
	ctx context.Context,
	host string,
	ip net.IP,
	timeout time.Duration,
) ([]models.DiscoveryItem, error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	var evidences map[C.EvidenceType]any = map[C.EvidenceType]any{}

	port := 3306
	address := net.JoinHostPort(ip.String(), strconv.Itoa(port))

	dialer := net.Dialer{Timeout: timeout}

	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, nil
	}
	defer conn.Close()

	_ = conn.SetReadDeadline(time.Now().Add(timeout))

	// MySQL server sends an initial handshake packet.
	banner, bannerEvidences, err := M.detectBanner(conn)
	if err != nil {
		return []models.DiscoveryItem{}, err
	}

	maps.Copy(evidences, bannerEvidences)
	// =>extract version from banner
	matches := mysqlVersionRegex.FindStringSubmatch(banner)
	version := banner
	if len(matches) >= 2 {
		version = matches[1]
	}

	version = matches[1]

	// =>detect os
	osInfo := M.detectOS(banner)
	if osInfo.Confidence != "low" {
		if osInfo.Type != "" {
			evidences[C.OSTypeEvidence] = osInfo.Type
		}
		if osInfo.Name != "" {
			evidences[C.OSNameEvidence] = osInfo.Name
		}
		if osInfo.Version != "" {
			evidences[C.OSVersionEvidence] = osInfo.Version
		}
	}

	return []models.DiscoveryItem{
		{
			Type:       models.DiscoveryDatabaseType,
			Name:       models.MysqlDiscovery,
			Version:    version,
			Port:       strconv.Itoa(port),
			Protocol:   "TCP",
			Product:    "MySQL",
			State:      "open",
			Confidence: "high",
			Evidences:  evidences,
		},
	}, nil
}

func (MysqlDiscovery) detectBanner(conn net.Conn) (ver string, ev map[C.EvidenceType]any, err error) {
	var evidences map[C.EvidenceType]any = map[C.EvidenceType]any{}
	header := make([]byte, 4)

	if _, err := io.ReadFull(conn, header); err != nil {
		return "", evidences, err
	}

	packetLength := int(header[0]) |
		int(header[1])<<8 |
		int(header[2])<<16

	if packetLength < 1 || packetLength > 64*1024 {
		return "", evidences, fmt.Errorf("invalid MySQL handshake packet length")
	}

	packet := make([]byte, packetLength)

	if _, err := io.ReadFull(conn, packet); err != nil {
		return "", evidences, err
	}

	// =>parse handshake
	if len(packet) < 1 {
		return "", evidences, fmt.Errorf("empty handshake")
	}
	evidences[C.HasHandshakeEvidence] = true
	if packet[0] != 10 {
		return "", evidences, fmt.Errorf("unsupported MySQL protocol version: %d", packet[0])
	}
	evidences[C.ProtocolVersionEvidence] = packet[0]
	// =>server version
	offset := 1
	end := bytes.IndexByte(packet[offset:], 0)
	if end < 0 {
		return "", evidences, fmt.Errorf("invalid MySQL handshake: missing version terminator")
	}

	version := string(packet[offset : end+offset])
	offset += end + 1

	if len(packet) < offset+4+8+1+2 {
		return version, evidences, fmt.Errorf("incomplete handshake")
	}
	// Connection ID
	// connectionID := binary.LittleEndian.Uint32(packet[offset:])
	offset += 4

	// First part of authentication salt
	offset += 8
	// Filler
	offset++

	// Lower 2 bytes of capabilities
	capabilities := uint32(
		binary.LittleEndian.Uint16(packet[offset:]),
	)
	offset += 2
	if len(packet) <= offset {
		return version, evidences, nil
	}

	// characterSet = packet[offset]
	offset++

	if len(packet) < offset+2+2+1+10 {
		return version, evidences, nil
	}

	// statusFlags = binary.LittleEndian.Uint16(packet[offset:])
	offset += 2

	capabilities |= uint32(
		binary.LittleEndian.Uint16(packet[offset:]),
	) << 16
	offset += 2

	authLength := int(packet[offset])
	offset++
	// Reserved bytes
	offset += 10

	if capabilities&ClientSecureConnection != 0 {
		saltLength := authLength - 8
		if saltLength < 13 {
			saltLength = 13
		}

		if offset+saltLength > len(packet) {
			saltLength = len(packet) - offset
		}

		if saltLength > 0 {
			offset += saltLength
		}
	}
	if capabilities&ClientPluginAuth != 0 && offset < len(packet) {
		end := bytes.IndexByte(packet[offset:], 0)
		if end >= 0 {
			evidences[C.MysqlAuthPluginEvidence] = string(packet[offset : offset+end])
		} else {
			evidences[C.MysqlAuthPluginEvidence] = string(packet[offset:])
		}
	}

	supportsTLS := capabilities&ClientSSL != 0
	supportsCompression := capabilities&ClientCompress != 0
	evidences[C.ServiceOptionsEvidence] = fmt.Sprintf("supportsTLS=%t supportsCompression=%t", supportsTLS, supportsCompression)

	return version, evidences, nil

}

func (MysqlDiscovery) detectOS(banner string, extras ...string) mysqlOSInfo {
	combined := strings.ToLower(banner)
	for _, e := range extras {
		combined += " " + strings.ToLower(e)
	}

	info := mysqlOSInfo{
		Confidence: "low",
		Raw:        banner,
	}

	if combined == "" {
		return info
	}

	// 1. Try specific matchers
	for _, m := range mysqlOSMatchers {
		if loc := m.re.FindStringSubmatch(combined); loc != nil {
			info.Type = strings.ToLower(m.osType)
			info.Name = strings.ToLower(m.osName)
			info.Confidence = m.confidence

			// Try to extract a version when the regex captured one
			if len(loc) > 1 && loc[1] != "" {
				info.Version = loc[1]
			}
			break
		}
	}

	// 2. Special handling for the very common MySQL Ubuntu package style:
	//    8.0.46-0ubuntu0.20.04.1+esm3  →  Ubuntu 20.04
	if info.Name == "ubuntu" && info.Version == "" {
		re := regexp.MustCompile(`ubuntu0?\.(\d+\.\d+)`)
		if m := re.FindStringSubmatch(combined); len(m) > 1 {
			info.Version = m[1]
			info.Confidence = "high"
		}
	}

	// 3. Fallback heuristics when nothing matched strongly
	if info.Type == "" {
		switch {
		case strings.Contains(combined, "mysql") || strings.Contains(combined, "mariadb"):
			// Most public MySQL/MariaDB instances run on Linux
			info.Type = "linux"
			info.Confidence = "low"
		case strings.Contains(combined, "windows"):
			info.Type = "windows"
			info.Confidence = "medium"
		}
	}

	return info
}
