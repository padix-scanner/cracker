package discovery

import (
	"bufio"
	"context"
	"crypto/tls"
	"net"
	C "padix_cracker/pkg/constants"
	"regexp"
	"time"
)

/*************RTSP Discovery*************/
// signal represents one piece of evidence found in the response.
// weight determines priority when multiple signals fire for different vendors.
type rtspCommonPort struct {
	port  int
	proto int // 1 tcp, 2 udp, 3 both
}
type rtspResponseSignal struct {
	vendor  string
	model   string // optional, filled if the pattern itself implies a model/family
	weight  int    // higher = more authoritative
	pattern *regexp.Regexp
	label   string // human-readable description for MatchedOn
}

// CameraInfo holds detected vendor/firmware/model information
type CameraInfo struct {
	Vendor     string
	Model      string
	Firmware   string
	Confidence string // "high", "medium", "low"
	MatchedOn  string // what string/pattern triggered the match
}
type rtspEndpoint struct {
	path      string
	status    int
	server    string
	frameRate float64
	encoding  string
	camera    CameraInfo
}
type rtspResponse struct {
	StatusCode  int
	Status      string
	Server      string
	Public      string
	ContentType string
	Body        string
	FrameRate   float64
	Encoding    string
	Camera      CameraInfo
}

/*************DNS Discovery*************/
type DNSHostResult struct {
	Hostname string   `json:"hostname"`
	IPs      []string `json:"ips,omitempty"`
	CNAME    string   `json:"cname,omitempty"`
}

/*************MYSQL Discovery*************/
type mysqlOSInfo struct {
	Type       string // "Linux", "Windows", "BSD", "macOS", "Unknown"
	Name       string // "Ubuntu", "Debian", "CentOS", "Windows Server", etc.
	Version    string // "20.04", "22.04", "8", ... (best effort)
	Confidence string // "high", "medium", "low"
	Raw        string // original banner that was used
}

/*************Wordpress Discovery*************/
type wpProbeResult struct {
	score      int
	version    string
	statusCode int
	port       string
	scheme     string
	evidences  map[C.EvidenceType]any
}

/*************WAF Discovery*************/
// Signature represents a single WAF detection signature.
type WAFSignature struct {
	Patterns         []string
	VersionPatterns  []string
	BypassTechniques []string
}

/*************FTP Discovery*************/
type ftpSession struct {
	ctx      context.Context
	conn     net.Conn
	reader   *bufio.Reader
	timeout  time.Duration
	dead     bool
	tlsOn    bool
	tlsCfg   *tls.Config
	remoteIP net.IP
}

type ftpSignature struct {
	re         *regexp.Regexp
	product    string
	cpeVendor  string // empty => no CPE emitted
	cpeProduct string
}
type ftpCommonPort struct {
	port     string
	implicit bool // true = TLS from the first byte (implicit FTPS)
}
type ftpFinding struct {
	ID       string `json:"id"`
	Severity string `json:"severity"` // info | low | medium | high | critical
	Detail   string `json:"detail,omitempty"`
}
type ftpFindings struct {
	list []ftpFinding
	seen map[string]bool
}
