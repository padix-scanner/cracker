package discovery

import "regexp"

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

// ftp
var ftpVersionPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)vsftpd\s+([\d.]+)`),
	regexp.MustCompile(`(?i)proftpd\s+([\d.]+)`),
	regexp.MustCompile(`(?i)pure-ftpd(?:\s+\[?([\d.]+))?`),
	regexp.MustCompile(`(?i)filezilla\s+server\s+([\d.]+)`),
	regexp.MustCompile(`(?i)serv-u\s+([\d.]+)`),
	regexp.MustCompile(`(?i)wu-ftpd\s+([\d.]+)`),
	regexp.MustCompile(`(?i)microsoft\s+ftp\s+service(?:\s+version\s+([\d.]+))?`),
}

// rtsp
// Known URL/content signatures mapped to vendors.
// Order matters: more specific/unique patterns should be checked first.
var vendorSignatures = []vendorSignature{
	{"Axis Communications", regexp.MustCompile(`(?i)axis-media|axis-cgi|Axis\s?\d{3,4}`)},
	{"Hikvision", regexp.MustCompile(`(?i)Streaming/Channels|hikvision|H264\+?/90000\s*; smart`)},
	{"Dahua", regexp.MustCompile(`(?i)cam/realmonitor|dahua`)},
	{"Sony", regexp.MustCompile(`(?i)/media/video\d+|SNC-|Sony Corporation`)},
	{"Bosch", regexp.MustCompile(`(?i)rtsp_tunnel|BOSCH|VideoJet|FLEXIDOME`)},
	{"Vivotek", regexp.MustCompile(`(?i)live\.sdp|vivotek`)},
	{"Panasonic", regexp.MustCompile(`(?i)MediaInput|nphMpeg4|Panasonic`)},
	{"GeoVision", regexp.MustCompile(`(?i)GeoVision|CodStream`)},
	{"Foscam", regexp.MustCompile(`(?i)videoMain|foscam`)},
	{"Reolink", regexp.MustCompile(`(?i)reolink|h264Preview_`)},
	{"Uniview", regexp.MustCompile(`(?i)unidirectional|/media/video\d\.sdp|uniview`)},
	{"D-Link", regexp.MustCompile(`(?i)play\d\.sdp|D-Link`)},
}

// Firmware/server header patterns — looks for explicit version strings
var firmwarePatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)Server:\s*([A-Za-z0-9_\-./]+)`),
	regexp.MustCompile(`(?i)User-Agent:\s*([A-Za-z0-9_\-./]+)`),
	regexp.MustCompile(`(?i)firmware[:\s]+v?([\d]+\.[\d]+(\.[\d]+)?)`),
	regexp.MustCompile(`(?i)version[:\s]+v?([\d]+\.[\d]+(\.[\d]+)?)`),
}

// profileLevelPattern extracts H264 profile-level-id, sometimes useful to
// correlate with known firmware encoder revisions for a given vendor.
var profileLevelPattern = regexp.MustCompile(`(?i)profile-level-id=([0-9A-Fa-f]+)`)

// ipOriginPattern extracts the IP from the SDP "o=" origin line
var ipOriginPattern = regexp.MustCompile(`(?m)^o=\S+\s+\d+\s+\d+\s+IN\s+IP4\s+(\S+)`)

// wordpress
var (
	// The generator meta tag may list name before content or the reverse.
	generatorRE      = regexp.MustCompile(`(?is)<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']`)
	generatorRevRE   = regexp.MustCompile(`(?is)<meta[^>]+content=["']([^"']+)["'][^>]+name=["']generator["']`)
	wpAssetVersionRE = regexp.MustCompile(
		`(?i)(?:wp-includes|wp-content)/[^"'? ]+\.(?:css|js)[^"']*?[?&]ver=([0-9][0-9a-zA-Z._-]*)`,
	)
	wpLoginRE = regexp.MustCompile(
		`(?i)id=["']loginform["']|name=["']log["']|wp-submit`,
	)
	wpContentRE = regexp.MustCompile(
		`(?i)/wp-content/|/wp-includes/`,
	)
	wpIncludesRE        = regexp.MustCompile(`(?i)/wp-includes/`)
	versionTokenRE      = regexp.MustCompile(`^[0-9]+\.[0-9]+(?:\.[0-9]+)*$`)
	versionFromReadmeRE = regexp.MustCompile(`(?i)Version\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)
	versionFromCSSRE    = regexp.MustCompile(`(?i)Version:\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)
	userJSONRE          = regexp.MustCompile(`"slug"\s*:\s*"([^"]+)"`)
)
