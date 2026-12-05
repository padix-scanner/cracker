package discovery

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	C "padix_cracker/pkg/constants"
	"padix_cracker/pkg/models"
	"regexp"
	"strconv"
	"time"
)

var mysqlVersionRegex = regexp.MustCompile(`(?i)^(\d+\.\d+\.\d+)`)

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
	banner, err := M.detectBanner(conn)
	if err != nil {
		return []models.DiscoveryItem{}, err
	}
	evidences[C.HasHandshakeEvidence] = true
	evidences[C.ServiceBannerEvidence] = banner
	// =>extract version from banner
	matches := mysqlVersionRegex.FindStringSubmatch(banner)
	var version string
	if len(matches) < 2 {
		version = banner
	}

	version = matches[1]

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

func readFull(conn net.Conn, buf []byte) (int, error) {
	return io.ReadFull(conn, buf)
}

func (MysqlDiscovery) detectBanner(conn net.Conn) (string, error) {
	header := make([]byte, 4)

	if _, err := io.ReadFull(conn, header); err != nil {
		return "", err
	}

	packetLength := int(header[0]) |
		int(header[1])<<8 |
		int(header[2])<<16

	if packetLength < 1 || packetLength > 64*1024 {
		return "", fmt.Errorf("invalid MySQL handshake packet length")
	}

	packet := make([]byte, packetLength)

	if _, err := io.ReadFull(conn, packet); err != nil {
		return "", err
	}

	if packet[0] != 10 {
		return "", fmt.Errorf("unsupported MySQL protocol version: %d", packet[0])
	}

	end := bytes.IndexByte(packet[1:], 0)
	if end < 0 {
		return "", fmt.Errorf("invalid MySQL handshake: missing version terminator")
	}

	version := string(packet[1 : end+1])

	return version, nil

}
