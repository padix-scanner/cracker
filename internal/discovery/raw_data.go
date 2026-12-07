package discovery

var commonRTSPPorts = []int{
	554,  //56.06%
	555,  //2.52%
	8554, //1.32%
	556,  //1.27%
	5445, //0.79%
	5554, //0.73%
}

var commonRTSPPaths = []string{
	// Generic
	"/",
	"/live",
	"/live/main",
	"/stream",
	"/stream1",
	"/live.sdp",
	"/live1.sdp",
	"/video",
	"/video.h264",
	"/videostream.cgi",
	"/h264",
	"/h264.sdp",
	"/mpeg4",
	"/1",
	"/11",
	"/cam1/h264",
	"/cam1/mpeg4",
	"/onvif1",
	"/av0_0",
	"/ch0_0.h264",
	"/tcp/av0_0",
	"/udp/av0_0",
	"/ucast/11",

	// Hikvision / EZVIZ
	"/Streaming/Channels/101",
	"/h264/ch1/main/av_stream",
	"/ISAPI/Streaming/channels/101",

	// Dahua / Amcrest / Lorex
	"/cam/realmonitor?channel=1&subtype=0",

	// Xiongmai / XMeye
	"/user=admin&password=&channel=1&stream=0.sdp?real_stream",
	"/user=admin_password=_channel=1_stream=0.sdp?real_stream",

	// Uniview
	"/unicast/c1/s0/live",
	"/media/video1",

	// Axis
	"/axis-media/media.amp",
	"/axis-media/media.amp?videocodec=h264",
	"/mpeg4/media.amp",

	// Hanwha / Samsung / Wisenet
	"/profile1/media.smp",
	"/onvif-media/media.amp",

	// Reolink
	"/h264Preview_01_main",
	"/h265Preview_01_main",
	"/Preview_01_main",

	// Foscam
	"/videoMain",

	// Bosch
	"/?inst=1",
	"/rtsp_tunnel",

	// TVT
	"/chID=1&streamType=main&linkType=tcp",

	// Swann
	"/ch01/0",

	// Avigilon
	"/defaultPrimary?streamType=u",

	// Panasonic / i-PRO
	"/MediaInput/h264",
	"/MediaInput/h264/stream_1",
	"/MediaInput/mpeg4",
	"/nphMpeg4/g726-640x480",

	// Mobotix
	"/mobotix.h264",
	"/stream0/mobotix.mjpeg",

	// Grandstream
	"/0",

	// Milesight
	"/main",

	// Ubiquiti UniFi
	"/s0",

	// Geovision
	"/CH001.sdp",

	// Tiandy
	"/1/1",
}

var commonSubdomains = []string{
	// Core infrastructure
	"api",
	"api-dev",
	"api-staging",
	"api-test",
	"app",
	"portal",

	// Authentication and identity
	"auth",
	"login",
	"sso",
	"oauth",
	"identity",
	"id",
	"accounts",
	"adfs",
	"ldap",
	"vpn",

	// Administration and management
	"admin",
	"administrator",
	"manage",
	"management",
	"console",
	"dashboard",
	"control",
	"cpanel",
	"webadmin",
	"panel",
	"directadmin",
	"plesk",

	// Remote access
	"remote",
	"rdp",
	"ssh",
	"bastion",
	"gateway",
	"jump",
	"proxy",

	// Infrastructure and networking
	"mail",
	"ftp",
	"sftp",
	"files",
	"storage",
	"nas",

	// Development and deployment
	"git",
	"gitlab",
	"registry",
	"docker",
	"ci",
	"cd",
	"jenkins",
	"build",
	"deploy",
	"dev",
	"staging",
	"test",
	"uat",

	// Monitoring and operations
	"monitor",
	"monitoring",
	"metrics",
	"grafana",
	"prometheus",
	"kibana",
	"elastic",
	"logs",
	"logging",
	"status",
	"health",

	// Databases and messaging
	"db",
	"elastic",

	// Security
	"siem",
	"soc",
	"security",
	"firewall",
	"waf",
	"scanner",
	"scan",
	"backup",
	"vault",

	// Common exposed services
	"sonarqube",
	"nexus",
	"artifactory",
	"jira",
	"confluence",
	"wiki",
	"helpdesk",
	"support",
	"ticket",
	"docs",
}
