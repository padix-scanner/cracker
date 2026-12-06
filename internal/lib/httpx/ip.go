package httpx

import (
	"net"
	"strings"
)

func IsIPRange(value string) bool {
	parts := strings.Split(value, "-")
	if len(parts) != 2 {
		return false
	}

	start := net.ParseIP(strings.TrimSpace(parts[0]))
	end := net.ParseIP(strings.TrimSpace(parts[1]))

	return start != nil && end != nil &&
		(start.To4() != nil) == (end.To4() != nil)
}
func IsIP(host string) bool {
	checkIp := net.ParseIP(host)
	if checkIp != nil && len(checkIp) > 0 {
		return true
	}
	return false
}
