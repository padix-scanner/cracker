package models

import "net"

type ScanTarget struct {
	IP   net.IP // nil if hostname-only
	Host string // original hostname/IP/domain as given
	Port int    // 0 if unspecified
}
