package discovery

import (
	C "padix_cracker/pkg/constants"
	"regexp"
)

/*************RTSP Discovery*************/
// vendorSignature defines a pattern to match against the response body
type vendorSignature struct {
	vendor  string
	pattern *regexp.Regexp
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
