package models

import (
	"net"
	"padix_cracker/pkg/constants"
)

type DiscoveryType string

const (
	DiscoveryWebServiceType   DiscoveryType = "WebService"
	DiscoveryDatabaseType     DiscoveryType = "Database"
	DiscoveryProtocolType     DiscoveryType = "Protocol"
	DiscoveryRemoteAccessType DiscoveryType = "RemoteAccess"
)

type DiscoveryName string

const (
	// SshDiscovery       DiscoveryName = "SSH"
	WordpressDiscovery DiscoveryName = "WordPress"
	MysqlDiscovery     DiscoveryName = "MySql"
	DNSDiscoveryName   DiscoveryName = "DNS"
	FTPDiscovery       DiscoveryName = "FTP"
	RTSPDiscovery      DiscoveryName = "RTSP"
	WAFDiscovery       DiscoveryName = "WAF"

	// RedisDiscovery     DiscoveryName = "Redis"
	// RdpDiscovery       DiscoveryName = "RDP"
)

type DiscoveryItem struct {
	// required
	Type DiscoveryType `json:"discovery_type"`
	Name DiscoveryName `json:"name"`
	// optional
	Version    string                         `json:"version"`
	Port       string                         `json:"port"`
	Protocol   string                         `json:"protocol"`
	Product    string                         `json:"product,omitempty"`
	State      string                         `json:"state"`
	StatusCode int                            `json:"status_code,omitempty"`
	Confidence string                         `json:"confidence"`
	Evidences  map[constants.EvidenceType]any `json:"evidences"`
}

type TargetDiscoveryResult struct {
	Result []DiscoveryItem
	IP     net.IP
	Host   string
}
