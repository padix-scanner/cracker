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

// CPE vendor/product pairs are best-effort: validate against NVD before relying on them.
var ftpSignatures = []ftpSignature{
	{regexp.MustCompile(`(?i)vsftpd\s+([\d.]+)`), "vsftpd", "vsftpd_project", "vsftpd"},
	{regexp.MustCompile(`(?i)ProFTPD\s+([\d.]+[a-z]?)`), "ProFTPD", "proftpd", "proftpd"},
	{regexp.MustCompile(`(?i)Pure-FTPd`), "Pure-FTPd", "pureftpd", "pure-ftpd"},
	{regexp.MustCompile(`(?i)FileZilla Server(?:\s+(?:version\s+)?v?([\d.]+))?`), "FileZilla Server", "filezilla-project", "filezilla_server"},
	{regexp.MustCompile(`(?i)Microsoft FTP Service`), "Microsoft FTP Service", "", ""},
	{regexp.MustCompile(`(?i)Serv-U(?: FTP Server)?\s+v?([\d.]+)`), "Serv-U", "solarwinds", "serv-u"},
	{regexp.MustCompile(`(?i)bftpd\s+([\d.]+)`), "Bftpd", "bftpd_project", "bftpd"},
	{regexp.MustCompile(`(?i)version\s+wu-([\d.]+)`), "wu-ftpd", "washington_university", "wu-ftpd"},
	{regexp.MustCompile(`(?i)MikroTik FTP server \(MikroTik ([\d.]+)\)`), "MikroTik FTP", "", ""},
	{regexp.MustCompile(`(?i)Cerberus FTP Server`), "Cerberus FTP Server", "cerberusftp", "ftp_server"},
	{regexp.MustCompile(`(?i)CrushFTP`), "CrushFTP", "crushftp", "crushftp"},
	{regexp.MustCompile(`(?i)Gene6 FTP Server`), "Gene6 FTP Server", "", ""},
	{regexp.MustCompile(`(?i)Apache MINA`), "Apache MINA FtpServer", "apache", "ftpserver"},
	{regexp.MustCompile(`(?i)Titan FTP Server\s*v?([\d.]+)?`), "Titan FTP Server", "southrivertech", "titan_ftp_server"},
	{regexp.MustCompile(`(?i)WS_FTP Server\s*v?([\d.]+)?`), "WS_FTP Server", "progress", "ws_ftp_server"},
	{regexp.MustCompile(`(?i)GlobalSCAPE|EFT Server`), "GlobalSCAPE EFT", "globalscape", "eft_server"},
	{regexp.MustCompile(`(?i)NcFTPd`), "NcFTPd", "", ""},
	{regexp.MustCompile(`(?i)Synology FTP server`), "Synology FTP", "", ""},
	{regexp.MustCompile(`(?i)tnftpd\s+([\d.]+)?`), "tnftpd", "", ""},
}

var (
	ftpPasvRe      = regexp.MustCompile(`(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3})`)
	ftpIPv4Re      = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	ftpEmailRe     = regexp.MustCompile(`(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b`)
	ftpHostRe      = regexp.MustCompile(`(?i)\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b`)
	ftpSensitiveRe = regexp.MustCompile(`(?i)(\.ssh|id_rsa|\.htpasswd|passwd|shadow|\.env\b|\.git\b|wp-config|web\.config|\.sql|\.bak|backup|\.kdbx|\.pem|\.key\b|\.pfx|credential|secret|dump)`)
	ftpOSRe        = regexp.MustCompile(`(?i)\b(ubuntu|debian|centos|red hat|rhel|fedora|freebsd|openbsd|netbsd|windows|synology|qnap|mikrotik|opensuse|suse|alpine)\b`)
	ftpGenericRe   = regexp.MustCompile(`(?i)\b([a-z][a-z0-9_-]{2,})\s+(?:\(?v(?:ersion)?\s*)?(\d+\.\d+(?:\.\d+)*[a-z]?)\b`)
)

// rtsp
// Known URL/content signatures mapped to vendors.
// Order matters: more specific/unique patterns should be checked first.
var signals = []rtspResponseSignal{
	// --- Axis ---
	{"Axis Communications", "", 95, regexp.MustCompile(`(?i)/axis-cgi/`), "Axis VAPIX CGI path"},
	{"Axis Communications", "", 90, regexp.MustCompile(`(?i)/axis-media/media\.amp`), "Axis media.amp endpoint"},
	{"Axis Communications", "", 40, regexp.MustCompile(`(?i)\bAXIS[\s\-]?P\d{4}\b|\bAXIS[\s\-]?M\d{4}\b|\bAXIS[\s\-]?Q\d{4}\b`), "Axis model number string"},

	// --- Hikvision ---
	{"Hikvision", "", 95, regexp.MustCompile(`(?i)/ISAPI/`), "Hikvision ISAPI path"},
	{"Hikvision", "", 85, regexp.MustCompile(`(?i)/Streaming/Channels/\d+`), "Hikvision Streaming/Channels path"},
	{"Hikvision", "", 30, regexp.MustCompile(`(?i)\bDS-2[A-Z0-9\-]+\b`), "Hikvision model number (DS-2xxx)"},

	// --- Dahua ---
	{"Dahua", "", 90, regexp.MustCompile(`(?i)/cam/realmonitor`), "Dahua realmonitor path"},
	{"Dahua", "", 60, regexp.MustCompile(`(?i)\bDH-[A-Z0-9\-]+\b`), "Dahua model number (DH-xxx)"},
	{"Dahua", "", 40, regexp.MustCompile(`(?i)subtype=\d.*unicast`), "Dahua-style query params"},

	// --- Xiongmai / generic OEM (Hi3516/XM chipset family) ---
	{"Xiongmai-based OEM (XM/Hi3516 chipset)", "", 70, regexp.MustCompile(`(?i)/MediaInput/h264`), "MediaInput/h264 path (common on Xiongmai OEM boards)"},
	{"Xiongmai-based OEM (XM/Hi3516 chipset)", "", 35, regexp.MustCompile(`(?i)a=h264-esid:\d+`), "non-standard h264-esid SDP attribute"},

	// --- Sony ---
	{"Sony", "", 60, regexp.MustCompile(`(?i)\bSNC-[A-Z0-9]+\b`), "Sony SNC model string"},
	{"Sony", "", 30, regexp.MustCompile(`(?i)/media/video\d+\b`), "generic /media/videoN path (weak, also used by others)"},

	// --- Bosch ---
	{"Bosch", "", 80, regexp.MustCompile(`(?i)/rtsp_tunnel`), "Bosch rtsp_tunnel path"},
	{"Bosch", "", 50, regexp.MustCompile(`(?i)\bFLEXIDOME\b|\bVideoJet\b|\bDINION\b`), "Bosch product family name"},

	// --- Vivotek ---
	{"Vivotek", "", 70, regexp.MustCompile(`(?i)/live\.sdp\b`), "Vivotek live.sdp path"},
	{"Vivotek", "", 40, regexp.MustCompile(`(?i)\bVIVOTEK\b`), "Vivotek string literal"},

	// --- Panasonic ---
	{"Panasonic", "", 70, regexp.MustCompile(`(?i)nphMpeg4|MediaInput/mpeg4`), "Panasonic nphMpeg4 handler"},
	{"Panasonic", "", 40, regexp.MustCompile(`(?i)\bWV-[A-Z0-9]+\b`), "Panasonic WV- model string"},

	// --- GeoVision ---
	{"GeoVision", "", 70, regexp.MustCompile(`(?i)/CodStream|GeoVision`), "GeoVision CodStream path/string"},

	// --- Foscam ---
	{"Foscam", "", 60, regexp.MustCompile(`(?i)/videoMain\b`), "Foscam videoMain path"},
	{"Foscam", "", 30, regexp.MustCompile(`(?i)\bFoscam\b`), "Foscam string literal"},

	// --- Reolink ---
	{"Reolink", "", 70, regexp.MustCompile(`(?i)/h264Preview_\d+`), "Reolink h264Preview_N path"},

	// --- Uniview ---
	{"Uniview", "", 60, regexp.MustCompile(`(?i)/media/video\d\.sdp|unidirectional`), "Uniview media path/attribute"},

	// --- D-Link ---
	{"D-Link", "", 60, regexp.MustCompile(`(?i)/play\d\.sdp`), "D-Link playN.sdp path"},

	// --- TP-Link ---
	{"TP-Link", "", 70, regexp.MustCompile(`(?i)/stream1\b|/stream2\b`), "TP-Link stream1/stream2 path"},

	// --- Amcrest (Dahua OEM) ---
	{"Amcrest (Dahua OEM)", "", 50, regexp.MustCompile(`(?i)\bAmcrest\b`), "Amcrest string literal"},
}

// Firmware/server header patterns — looks for explicit version strings
var firmwarePatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)Server:\s*([A-Za-z0-9_\-./]+(?:/[0-9]+(?:\.[0-9]+)*)?)`),
	regexp.MustCompile(`(?i)User-Agent:\s*([A-Za-z0-9_\-./]+(?:/[0-9]+(?:\.[0-9]+)*)?)`),
	regexp.MustCompile(`(?i)firmware[:\s]+v?([\d]+\.[\d]+(\.[\d]+)?)`),
	regexp.MustCompile(`(?i)\bversion[:\s]+v?([\d]+\.[\d]+(\.[\d]+)?)`),
}

// modelPatterns catch generic bracket/paren-enclosed model tags some vendors
// embed in the SDP session name ("s=") or Server header.
var modelPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)s=([A-Za-z0-9_\-]+)\s+[Nn]etwork\s+[Cc]amera`),
	regexp.MustCompile(`(?i)\bmodel[:\s=]+"?([A-Za-z0-9_\-]+)"?`),
}

var profileLevelPattern = regexp.MustCompile(`(?i)profile-level-id=([0-9A-Fa-f]+)`)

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
	versionTokenRE      = regexp.MustCompile(`^[0-9]+\.[0-9]+(?:\.[0-9]+)*$`)
	versionFromReadmeRE = regexp.MustCompile(`(?i)Version\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)
	versionFromCSSRE    = regexp.MustCompile(`(?i)Version:\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)
	userJSONRE          = regexp.MustCompile(`"slug"\s*:\s*"([^"]+)"`)
)
