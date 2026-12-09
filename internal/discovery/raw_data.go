package discovery

// rtsp
var commonRTSPPorts = []rtspCommonPort{
	{port: 554, proto: 3},  //56.06%
	{port: 555, proto: 1},  //2.52%
	{port: 8554, proto: 3}, //1.32%
	{port: 322, proto: 3},
	{port: 443, proto: 1},
	{port: 556, proto: 1},  //1.27%
	{port: 5445, proto: 1}, //0.79%
	{port: 5554, proto: 1}, //0.73%
	{port: 10554, proto: 1},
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

// dns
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

// waf
// WAFSignatures maps WAF names to their detection signatures.
var WAFSignatures = map[string]WAFSignature{
	"Imunify360": {
		Patterns: []string{
			`imunify360`,
			`bot-protection`,
			`ips used for automation should be whitelisted`,
			`access denied by imunify360`,
		},
		VersionPatterns: []string{},
		BypassTechniques: []string{
			"Check whether the source IP is blocked by Imunify360",
			"Check for bot-protection challenges",
			"Use an authorized whitelisted source IP",
			"Inspect response headers for Imunify360-specific metadata",
		},
	},
	"Cloudflare": {
		Patterns: []string{
			`cloudflare`,
			`__cfduid`,
			`cf-ray`,
			`cf-cache-status`,
			`cf-request-id`,
			`cf-bgj`,
			`cf-polished`,
			`cf-mirage`,
			`__cf_bm`,
			`cf-country`,
			`cf-connecting-ip`,
		},
		VersionPatterns: []string{
			`cloudflare/([0-9.]+)`,
			`cf-ray: ([a-f0-9-]+)`,
			`cf-cache-status: ([A-Z]+)`,
		},
		BypassTechniques: []string{
			"Use different User-Agent strings",
			"Try HTTP/2 requests",
			"Use IPv6 addresses",
			"Try different HTTP methods",
			"Use Cloudflare bypass tools",
		},
	},

	"AWS WAF": {
		Patterns: []string{
			`aws`,
			`amazon-web-services`,
			`x-amzn-requestid`,
			`x-amz-cf-id`,
			`x-amz-cf-pop`,
			`x-amz-cf-ray`,
			`x-amzn-trace-id`,
			`x-amzn-remapped`,
			`x-amzn-errortype`,
		},
		VersionPatterns: []string{
			`aws-waf/([0-9.]+)`,
			`x-amz-cf-id: ([a-f0-9-]+)`,
		},
		BypassTechniques: []string{
			"Use different regions",
			"Try different AWS services",
			"Use signed requests",
			"Modify request headers",
		},
	},

	"Imperva Incapsula": {
		Patterns: []string{
			`imperva`,
			`incapsula`,
			`x-iinfo`,
			`x-cdn`,
			`x-cache`,
			`x-served-by`,
			`x-cacheable`,
			`x-incap-id`,
			`visid_incap_`,
			`incap_ses_`,
		},
		VersionPatterns: []string{
			`incapsula/([0-9.]+)`,
			`x-iinfo: ([0-9-]+)`,
		},
		BypassTechniques: []string{
			"Use different User-Agent",
			"Try mobile user agents",
			"Use different IP ranges",
			"Modify request timing",
		},
	},

	"Akamai": {
		Patterns: []string{
			`akamai`,
			`akamaized`,
			`x-akamai-transformed`,
			`x-akamai-request-id`,
			`x-akamai-edge-ip`,
			`x-akamai-origin-hop`,
			`akamai-origin-hop`,
			`x-akamai-config-log-id`,
			`x-akamai-edgescape`,
		},
		VersionPatterns: []string{
			`akamai/([0-9.]+)`,
			`x-akamai-request-id: ([a-f0-9-]+)`,
		},
		BypassTechniques: []string{
			"Use different edge servers",
			"Try different protocols",
			"Modify request headers",
			"Use different geographic locations",
		},
	},

	"F5 BIG-IP": {
		Patterns: []string{
			`f5`,
			`big-ip`,
			`bigip`,
			`x-f5-request-id`,
			`x-f5-new-ssl`,
			`x-f5-ssl`,
			`x-f5-trace-id`,
			`x-f5-host`,
			`x-f5-application`,
		},
		VersionPatterns: []string{
			`bigip/([0-9.]+)`,
			`f5-bigip/([0-9.]+)`,
			`x-f5-request-id: ([a-f0-9-]+)`,
		},
		BypassTechniques: []string{
			"Use different virtual servers",
			"Try different pools",
			"Modify SSL/TLS settings",
			"Use different load balancing methods",
		},
	},

	"Barracuda": {
		Patterns: []string{
			`barracuda`,
			`barra`,
			`x-barracuda`,
			`x-barracuda-request-id`,
			`x-barracuda-ip`,
			`x-barracuda-version`,
			`barracuda_`,
			`bcsi-`,
		},
		VersionPatterns: []string{
			`barracuda/([0-9.]+)`,
			`x-barracuda-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Try different rule sets",
			"Modify request patterns",
			"Use different protocols",
		},
	},

	"Fortinet FortiWeb": {
		Patterns: []string{
			`fortinet`,
			`fortiweb`,
			`fortiguard`,
			`x-fortinet`,
			`x-fortiweb`,
			`x-fortiguard`,
			`fortigate`,
			`x-fortigate`,
		},
		VersionPatterns: []string{
			`fortiweb/([0-9.]+)`,
			`fortinet/([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different security profiles",
			"Try different policy modes",
			"Modify request signatures",
			"Use different authentication methods",
		},
	},

	"Citrix NetScaler": {
		Patterns: []string{
			`citrix`,
			`netscaler`,
			`x-citrix`,
			`x-netscaler`,
			`x-citrix-app`,
			`x-citrix-gateway`,
			`ns_af`,
			`citrix_ns_id`,
			`cns_`,
		},
		VersionPatterns: []string{
			`netscaler/([0-9.]+)`,
			`citrix/([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different virtual servers",
			"Try different policies",
			"Modify request routing",
			"Use different authentication",
		},
	},

	"Radware": {
		Patterns: []string{
			`radware`,
			`defensepro`,
			`appwall`,
			`x-radware`,
			`x-defensepro`,
			`x-appwall`,
			`radwareid`,
			`x-radware-appweb`,
		},
		VersionPatterns: []string{
			`radware/([0-9.]+)`,
			`defensepro/([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different security policies",
			"Try different rule sets",
			"Modify request patterns",
			"Use different protocols",
		},
	},

	"Sucuri": {
		Patterns: []string{
			`sucuri`,
			`cloudproxy`,
			`x-sucuri`,
			`x-sucuri-id`,
			`x-sucuri-cache`,
			`sucuri_cloudproxy`,
			`x-sucuri-block`,
		},
		VersionPatterns: []string{
			`sucuri/([0-9.]+)`,
			`x-sucuri-id: ([a-f0-9-]+)`,
		},
		BypassTechniques: []string{
			"Use different user agents",
			"Try different IP addresses",
			"Modify request headers",
			"Use different protocols",
		},
	},

	"Wordfence": {
		Patterns: []string{
			`wordfence`,
			`wf-`,
			`x-wordfence`,
			`x-wf-`,
			`wordfence-`,
			`wfwaf-`,
			`wf_`,
		},
		VersionPatterns: []string{
			`wordfence/([0-9.]+)`,
			`x-wf-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different user agents",
			"Try different IP addresses",
			"Modify request patterns",
			"Use different authentication",
		},
	},

	"ModSecurity": {
		Patterns: []string{
			`modsecurity`,
			`mod_security`,
			`mod_security2`,
			`x-modsecurity`,
			`x-owasp`,
			`x-crs`,
			`modsec`,
			`modsec1`,
		},
		VersionPatterns: []string{
			`modsecurity/([0-9.]+)`,
			`x-modsecurity-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different rule sets",
			"Try different CRS versions",
			"Modify request patterns",
			"Use different protocols",
		},
	},

	"Palo Alto Networks": {
		Patterns: []string{
			`paloalto`,
			`pan-`,
			`x-pan-`,
			`palo-alto`,
			`panos`,
			`paloaltofirewall`,
			`x-panw-`,
		},
		VersionPatterns: []string{
			`paloalto/([0-9.]+)`,
			`panos/([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different security policies",
			"Try different rule sets",
			"Modify request patterns",
			"Use different protocols",
		},
	},

	"Microsoft Azure": {
		Patterns: []string{
			`azure`,
			`azurefront`,
			`x-azure-`,
			`x-ms-`,
			`microsoft-azure`,
			`azureapplicationgateway`,
			`x-azure-ref`,
			`x-azure-originip`,
		},
		VersionPatterns: []string{
			`azure/([0-9.]+)`,
			`x-azure-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different regions",
			"Try different services",
			"Modify request headers",
			"Use different protocols",
		},
	},

	"Google Cloud Armor": {
		Patterns: []string{
			`google`,
			`cloud-armor`,
			`x-google-`,
			`x-gfe-`,
			`google-cloud`,
			`x-google-cloud-armor`,
			`x-goog-`,
		},
		VersionPatterns: []string{
			`google-cloud/([0-9.]+)`,
			`x-google-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different regions",
			"Try different services",
			"Modify request headers",
			"Use different protocols",
		},
	},

	"Nginx": {
		Patterns: []string{
			`nginx`,
			`x-nginx`,
			`nginx/`,
			`openresty`,
			`tengine`,
			`x-nginx-cache`,
		},
		VersionPatterns: []string{
			`nginx/([0-9.]+)`,
			`openresty/([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different configurations",
			"Try different modules",
			"Modify request patterns",
			"Use different protocols",
		},
	},

	"Apache": {
		Patterns: []string{
			`apache`,
			`httpd`,
			`x-apache`,
			`apache/`,
			`apachetrafficserver`,
			`x-apache-traffic`,
		},
		VersionPatterns: []string{
			`apache/([0-9.]+)`,
			`httpd/([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different modules",
			"Try different configurations",
			"Modify request patterns",
			"Use different protocols",
		},
	},

	"Cloudflare Magic Transit": {
		Patterns: []string{
			`cloudflare-magic`,
			`cf-magic`,
			`x-cf-magic`,
			`magic-transit`,
			`x-cf-magic-ip`,
			`x-cf-magic-country`,
		},
		VersionPatterns: []string{
			`cf-magic/([0-9.]+)`,
			`x-cf-magic-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different routing",
			"Try different protocols",
			"Modify request patterns",
			"Use different authentication",
		},
	},

	"StackPath": {
		Patterns: []string{
			`stackpath`,
			`x-stackpath`,
			`stack-path`,
			`x-sp-`,
			`sp-edge`,
			`sp-server`,
		},
		VersionPatterns: []string{
			`stackpath/([0-9.]+)`,
			`x-stackpath-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different edge locations",
			"Try different protocols",
			"Modify request headers",
			"Use different authentication",
		},
	},

	"KeyCDN": {
		Patterns: []string{
			`keycdn`,
			`x-keycdn`,
			`key-cdn`,
			`x-kcdn-`,
			`keycdn-edge`,
			`x-keycdn-ip`,
		},
		VersionPatterns: []string{
			`keycdn/([0-9.]+)`,
			`x-keycdn-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different edge locations",
			"Try different protocols",
			"Modify request headers",
			"Use different authentication",
		},
	},

	"MaxCDN": {
		Patterns: []string{
			`maxcdn`,
			`x-maxcdn`,
			`max-cdn`,
			`x-mcdn-`,
			`maxcdn-edge`,
			`x-maxcdn-ip`,
		},
		VersionPatterns: []string{
			`maxcdn/([0-9.]+)`,
			`x-maxcdn-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different edge locations",
			"Try different protocols",
			"Modify request headers",
			"Use different authentication",
		},
	},

	"BunnyCDN": {
		Patterns: []string{
			`bunnycdn`,
			`x-bunnycdn`,
			`bunny-cdn`,
			`x-bcdn-`,
			`bunnycdn-edge`,
			`x-bunnycdn-ip`,
		},
		VersionPatterns: []string{
			`bunnycdn/([0-9.]+)`, // fixed typo from original `[0-9.)+]`
			`x-bunnycdn-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different edge locations",
			"Try different protocols",
			"Modify request headers",
			"Use different authentication",
		},
	},

	"Fastly": {
		Patterns: []string{
			`fastly`,
			`x-fastly`,
			`fastly-`,
			`x-fst-`,
			`fastly-ff`,
			`x-fastly-service`,
		},
		VersionPatterns: []string{
			`fastly/([0-9.]+)`,
			`x-fastly-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different edge locations",
			"Try different protocols",
			"Modify request headers",
			"Use different authentication",
		},
	},

	"CloudFront": {
		Patterns: []string{
			`cloudfront`,
			`x-amz-cf-`,
			`x-cache`,
			`x-amzn-`,
			`x-amz-cf-pop`,
			`x-amz-cf-id`,
		},
		VersionPatterns: []string{
			`cloudfront/([0-9.]+)`,
			`x-amz-cf-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different edge locations",
			"Try different protocols",
			"Modify request headers",
			"Use different authentication",
		},
	},

	"Kona Site Defender": {
		Patterns: []string{
			`kona`,
			`x-kona-id`,
			`akamaighost`,
			`x-akamai-kona`,
			`kona-site-defender`,
		},
		VersionPatterns: []string{
			`kona/([0-9.]+)`,
			`x-kona-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different edge locations",
			"Modify request headers",
			"Try different protocols",
			"Use different IP addresses",
		},
	},

	"EdgeCast": {
		Patterns: []string{
			`edgecast`,
			`ecd=`,
			`x-ec`,
			`x-ec-cache`,
			`x-ec-custom-error`,
			`x-ecid`,
		},
		VersionPatterns: []string{
			`edgecast/([0-9.]+)`,
			`x-ec-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different edge locations",
			"Modify request headers",
			"Try different protocols",
			"Use different IP addresses",
		},
	},

	"ChinaCache": {
		Patterns: []string{
			`chinacache`,
			`cccache`,
			`x-cc`,
			`x-cc-id`,
			`x-cc-cache`,
			`x-cc-edge`,
		},
		VersionPatterns: []string{
			`chinacache/([0-9.]+)`,
			`x-cc-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different Chinese regions",
			"Modify request headers",
			"Try different protocols",
			"Use Chinese IP addresses",
		},
	},

	"Wangsu": {
		Patterns: []string{
			`wangsu`,
			`wscdn`,
			`x-ws-`,
			`x-wangsu`,
			`x-ws-id`,
			`x-ws-cache`,
		},
		VersionPatterns: []string{
			`wangsu/([0-9.]+)`,
			`x-ws-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different Chinese regions",
			"Modify request headers",
			"Try different protocols",
			"Use Chinese IP addresses",
		},
	},

	"Yunjiasu": {
		Patterns: []string{
			`yunjiasu`,
			`x-yjs-`,
			`x-yjs-id`,
			`x-yjs-cache`,
			`x-baidu-yjs`,
		},
		VersionPatterns: []string{
			`yunjiasu/([0-9.]+)`,
			`x-yjs-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different Chinese regions",
			"Modify request headers",
			"Try different protocols",
			"Use Chinese IP addresses",
		},
	},

	"Aliyun": {
		Patterns: []string{
			`aliyun`,
			`alibaba`,
			`x-ali-`,
			`x-aliyun`,
			`x-ali-cache`,
			`x-ali-id`,
		},
		VersionPatterns: []string{
			`aliyun/([0-9.]+)`,
			`x-ali-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different Chinese regions",
			"Modify request headers",
			"Try different protocols",
			"Use Chinese IP addresses",
		},
	},

	"Tencent Cloud": {
		Patterns: []string{
			`tencent`,
			`x-tc-`,
			`x-tencent`,
			`x-tc-id`,
			`x-tc-cache`,
			`x-tc-edge`,
		},
		VersionPatterns: []string{
			`tencent/([0-9.]+)`,
			`x-tc-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different Chinese regions",
			"Modify request headers",
			"Try different protocols",
			"Use Chinese IP addresses",
		},
	},

	"Huawei Cloud": {
		Patterns: []string{
			`huawei`,
			`hwcloud`,
			`x-hw-`,
			`x-huawei`,
			`x-hw-id`,
			`x-hw-cache`,
		},
		VersionPatterns: []string{
			`huawei/([0-9.]+)`,
			`x-hw-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different Chinese regions",
			"Modify request headers",
			"Try different protocols",
			"Use Chinese IP addresses",
		},
	},

	"IBM DataPower": {
		Patterns: []string{
			`datapower`,
			`x-backside`,
			`x-datapower`,
			`x-ibm-datapower`,
			`x-dp-`,
			`x-dp-id`,
		},
		VersionPatterns: []string{
			`datapower/([0-9.]+)`,
			`x-dp-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different services",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"Oracle Cloud": {
		Patterns: []string{
			`oracle`,
			`x-oracle-`,
			`oracle-cloud`,
			`x-oci-`,
			`x-oracle-id`,
			`x-oracle-cache`,
		},
		VersionPatterns: []string{
			`oracle/([0-9.]+)`,
			`x-oracle-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different regions",
			"Modify request headers",
			"Try different protocols",
			"Use different services",
		},
	},

	"Sophos UTM": {
		Patterns: []string{
			`sophos`,
			`utm`,
			`x-sophos-`,
			`x-utm-`,
			`sophos-utm`,
			`x-sophos-id`,
		},
		VersionPatterns: []string{
			`sophos/([0-9.]+)`,
			`utm/([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"Check Point": {
		Patterns: []string{
			`checkpoint`,
			`check-point`,
			`x-checkpoint`,
			`x-cp-`,
			`x-cp-id`,
			`x-cp-waf`,
		},
		VersionPatterns: []string{
			`checkpoint/([0-9.]+)`,
			`x-cp-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"SonicWall": {
		Patterns: []string{
			`sonicwall`,
			`sonic-wall`,
			`x-sonicwall`,
			`x-sonic-`,
			`x-sonic-id`,
			`x-sonic-cache`,
		},
		VersionPatterns: []string{
			`sonicwall/([0-9.]+)`,
			`x-sonic-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"Juniper Networks": {
		Patterns: []string{
			`juniper`,
			`juniper-networks`,
			`x-juniper`,
			`x-jnpr-`,
			`x-juniper-id`,
			`x-juniper-cache`,
		},
		VersionPatterns: []string{
			`juniper/([0-9.]+)`,
			`x-juniper-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"Cisco ACE": {
		Patterns: []string{
			`cisco`,
			`cisco-ace`,
			`x-cisco-`,
			`x-ace-`,
			`x-cisco-id`,
			`x-cisco-cache`,
		},
		VersionPatterns: []string{
			`cisco/([0-9.]+)`,
			`ace/([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"Cisco Cloud Web Security": {
		Patterns: []string{
			`cisco-cws`,
			`ciscocws`,
			`x-cisco-cws`,
			`x-cws-`,
			`x-cisco-cws-id`,
			`x-cisco-cws-cache`,
		},
		VersionPatterns: []string{
			`cws/([0-9.]+)`,
			`x-cws-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"Arbor Networks": {
		Patterns: []string{
			`arbor`,
			`arbor-networks`,
			`x-arbor`,
			`x-arbor-`,
			`x-arbor-id`,
			`x-arbor-cache`,
		},
		VersionPatterns: []string{
			`arbor/([0-9.]+)`,
			`x-arbor-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"NSFOCUS": {
		Patterns: []string{
			`nsfocus`,
			`ns-focus`,
			`x-nsfocus`,
			`x-ns-`,
			`x-nsfocus-id`,
			`x-nsfocus-cache`,
		},
		VersionPatterns: []string{
			`nsfocus/([0-9.]+)`,
			`x-ns-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"DenyAll": {
		Patterns: []string{
			`denyall`,
			`deny-all`,
			`x-denyall`,
			`x-da-`,
			`x-denyall-id`,
			`x-denyall-cache`,
		},
		VersionPatterns: []string{
			`denyall/([0-9.]+)`,
			`x-da-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"Ergon Informatik": {
		Patterns: []string{
			`ergon`,
			`ergon-informatik`,
			`x-ergon`,
			`x-ei-`,
			`x-ergon-id`,
			`x-ergon-cache`,
		},
		VersionPatterns: []string{
			`ergon/([0-9.]+)`,
			`x-ei-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"Applicure Technologies": {
		Patterns: []string{
			`applicure`,
			`applicure-technologies`,
			`x-applicure`,
			`x-at-`,
			`x-applicure-id`,
			`x-applicure-cache`,
		},
		VersionPatterns: []string{
			`applicure/([0-9.]+)`,
			`x-at-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"Positive Technologies": {
		Patterns: []string{
			`positive`,
			`positive-technologies`,
			`x-positive`,
			`x-pt-`,
			`x-positive-id`,
			`x-positive-cache`,
		},
		VersionPatterns: []string{
			`positive/([0-9.]+)`,
			`x-pt-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"Comodo": {
		Patterns: []string{
			`comodo`,
			`comodo-waf`,
			`x-comodo`,
			`x-cw-`,
			`x-comodo-id`,
			`x-comodo-cache`,
		},
		VersionPatterns: []string{
			`comodo/([0-9.]+)`,
			`x-cw-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"SiteLock": {
		Patterns: []string{
			`sitelock`,
			`site-lock`,
			`x-sitelock`,
			`x-sl-`,
			`x-sitelock-id`,
			`x-sitelock-cache`,
		},
		VersionPatterns: []string{
			`sitelock/([0-9.]+)`,
			`x-sl-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"Reblaze": {
		Patterns: []string{
			`reblaze`,
			`re-blaze`,
			`x-reblaze`,
			`x-rb-`,
			`x-reblaze-id`,
			`x-reblaze-cache`,
		},
		VersionPatterns: []string{
			`reblaze/([0-9.]+)`,
			`x-rb-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"ThreatX": {
		Patterns: []string{
			`threatx`,
			`threat-x`,
			`x-threatx`,
			`x-tx-`,
			`x-threatx-id`,
			`x-threatx-cache`,
		},
		VersionPatterns: []string{
			`threatx/([0-9.]+)`,
			`x-tx-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"Signal Sciences": {
		Patterns: []string{
			`signalsciences`,
			`signal-sciences`,
			`x-signalsciences`,
			`x-ss-`,
			`x-signalsciences-id`,
			`x-signalsciences-cache`,
		},
		VersionPatterns: []string{
			`signalsciences/([0-9.]+)`,
			`x-ss-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"Shape Security": {
		Patterns: []string{
			`shapesecurity`,
			`shape-security`,
			`x-shapesecurity`,
			`x-ss-`,
			`x-shapesecurity-id`,
			`x-shapesecurity-cache`,
		},
		VersionPatterns: []string{
			`shapesecurity/([0-9.]+)`,
			`x-ss-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"PerimeterX": {
		Patterns: []string{
			`perimeterx`,
			`perimeter-x`,
			`x-perimeterx`,
			`x-px-`,
			`x-perimeterx-id`,
			`x-perimeterx-cache`,
		},
		VersionPatterns: []string{
			`perimeterx/([0-9.]+)`,
			`x-px-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"Distil Networks": {
		Patterns: []string{
			`distil`,
			`distil-networks`,
			`x-distil`,
			`x-dn-`,
			`x-distil-id`,
			`x-distil-cache`,
		},
		VersionPatterns: []string{
			`distil/([0-9.]+)`,
			`x-dn-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"DataDome": {
		Patterns: []string{
			`datadome`,
			`data-dome`,
			`x-datadome`,
			`x-dd-`,
			`x-datadome-id`,
			`x-datadome-cache`,
		},
		VersionPatterns: []string{
			`datadome/([0-9.]+)`,
			`x-dd-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"Wallarm": {
		Patterns: []string{
			`wallarm`,
			`wall-arm`,
			`x-wallarm`,
			`x-wa-`,
			`x-wallarm-id`,
			`x-wallarm-cache`,
		},
		VersionPatterns: []string{
			`wallarm/([0-9.]+)`,
			`x-wa-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"A10 Networks": {
		Patterns: []string{
			`a10`,
			`a10-networks`,
			`x-a10`,
			`x-a10-`,
			`x-a10-id`,
			`x-a10-cache`,
		},
		VersionPatterns: []string{
			`a10/([0-9.]+)`,
			`x-a10-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"Kemp Technologies": {
		Patterns: []string{
			`kemp`,
			`kemp-technologies`,
			`x-kemp`,
			`x-kt-`,
			`x-kemp-id`,
			`x-kemp-cache`,
		},
		VersionPatterns: []string{
			`kemp/([0-9.]+)`,
			`x-kt-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"NGINX App Protect": {
		Patterns: []string{
			`nginx-app-protect`,
			`nginx-app`,
			`x-nginx-app`,
			`x-nap-`,
			`x-nginx-app-id`,
			`x-nginx-app-cache`,
		},
		VersionPatterns: []string{
			`nginx-app/([0-9.]+)`,
			`x-nap-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"HAProxy": {
		Patterns: []string{
			`haproxy`,
			`ha-proxy`,
			`x-haproxy`,
			`x-hp-`,
			`x-haproxy-id`,
			`x-haproxy-cache`,
		},
		VersionPatterns: []string{
			`haproxy/([0-9.]+)`,
			`x-hp-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"Varnish": {
		Patterns: []string{
			`varnish`,
			`varnish-cache`,
			`x-varnish`,
			`x-v-`,
			`x-varnish-id`,
			`x-varnish-cache`,
		},
		VersionPatterns: []string{
			`varnish/([0-9.]+)`,
			`x-v-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"Squid": {
		Patterns: []string{
			`squid`,
			`squid-cache`,
			`x-squid`,
			`x-sq-`,
			`x-squid-id`,
			`x-squid-cache`,
		},
		VersionPatterns: []string{
			`squid/([0-9.]+)`,
			`x-sq-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"Traefik": {
		Patterns: []string{
			`traefik`,
			`traefik-waf`,
			`x-traefik`,
			`x-tf-`,
			`x-traefik-id`,
			`x-traefik-cache`,
		},
		VersionPatterns: []string{
			`traefik/([0-9.]+)`,
			`x-tf-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"Caddy": {
		Patterns: []string{
			`caddy`,
			`caddy-waf`,
			`x-caddy`,
			`x-cd-`,
			`x-caddy-id`,
			`x-caddy-cache`,
		},
		VersionPatterns: []string{
			`caddy/([0-9.]+)`,
			`x-cd-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"Envoy": {
		Patterns: []string{
			`envoy`,
			`envoy-waf`,
			`x-envoy`,
			`x-ey-`,
			`x-envoy-id`,
			`x-envoy-cache`,
		},
		VersionPatterns: []string{
			`envoy/([0-9.]+)`,
			`x-ey-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"Istio": {
		Patterns: []string{
			`istio`,
			`istio-waf`,
			`x-istio`,
			`x-is-`,
			`x-istio-id`,
			`x-istio-cache`,
		},
		VersionPatterns: []string{
			`istio/([0-9.]+)`,
			`x-is-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"Linkerd": {
		Patterns: []string{
			`linkerd`,
			`linkerd-waf`,
			`x-linkerd`,
			`x-ld-`,
			`x-linkerd-id`,
			`x-linkerd-cache`,
		},
		VersionPatterns: []string{
			`linkerd/([0-9.]+)`,
			`x-ld-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"OpenResty": {
		Patterns: []string{
			`openresty`,
			`open-resty`,
			`x-openresty`,
			`x-or-`,
			`x-openresty-id`,
			`x-openresty-cache`,
		},
		VersionPatterns: []string{
			`openresty/([0-9.]+)`,
			`x-or-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"Tengine": {
		Patterns: []string{
			`tengine`,
			`tengine-waf`,
			`x-tengine`,
			`x-te-`,
			`x-tengine-id`,
			`x-tengine-cache`,
		},
		VersionPatterns: []string{
			`tengine/([0-9.]+)`,
			`x-te-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"LiteSpeed": {
		Patterns: []string{
			`litespeed`,
			`lite-speed`,
			`x-litespeed`,
			`x-ls-`,
			`x-litespeed-id`,
			`x-litespeed-cache`,
		},
		VersionPatterns: []string{
			`litespeed/([0-9.]+)`,
			`x-ls-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"Caddy Server": { // renamed from duplicate "Caddy"
		Patterns: []string{
			`caddy`,
			`caddy-server`,
			`x-caddy`,
			`x-cd-`,
			`x-caddy-id`,
			`x-caddy-cache`,
		},
		VersionPatterns: []string{
			`caddy/([0-9.]+)`,
			`x-cd-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"Cherokee": {
		Patterns: []string{
			`cherokee`,
			`cherokee-server`,
			`x-cherokee`,
			`x-ch-`,
			`x-cherokee-id`,
			`x-cherokee-cache`,
		},
		VersionPatterns: []string{
			`cherokee/([0-9.]+)`,
			`x-ch-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"Lighttpd": {
		Patterns: []string{
			`lighttpd`,
			`lighty`,
			`x-lighttpd`,
			`x-lt-`,
			`x-lighttpd-id`,
			`x-lighttpd-cache`,
		},
		VersionPatterns: []string{
			`lighttpd/([0-9.]+)`,
			`x-lt-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"Monkey": {
		Patterns: []string{
			`monkey`,
			`monkey-server`,
			`x-monkey`,
			`x-mk-`,
			`x-monkey-id`,
			`x-monkey-cache`,
		},
		VersionPatterns: []string{
			`monkey/([0-9.]+)`,
			`x-mk-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"H2O": {
		Patterns: []string{
			`h2o`,
			`h2o-server`,
			`x-h2o`,
			`x-h2-`,
			`x-h2o-id`,
			`x-h2o-cache`,
		},
		VersionPatterns: []string{
			`h2o/([0-9.]+)`,
			`x-h2-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"G-WAN": {
		Patterns: []string{
			`gwan`,
			`g-wan`,
			`x-gwan`,
			`x-gw-`,
			`x-gwan-id`,
			`x-gwan-cache`,
		},
		VersionPatterns: []string{
			`gwan/([0-9.]+)`,
			`x-gw-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"Boa": {
		Patterns: []string{
			`boa`,
			`boa-server`,
			`x-boa`,
			`x-b-`,
			`x-boa-id`,
			`x-boa-cache`,
		},
		VersionPatterns: []string{
			`boa/([0-9.]+)`,
			`x-b-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"Zeus": {
		Patterns: []string{
			`zeus`,
			`zeus-server`,
			`x-zeus`,
			`x-z-`,
			`x-zeus-id`,
			`x-zeus-cache`,
		},
		VersionPatterns: []string{
			`zeus/([0-9.]+)`,
			`x-z-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"Roxen": {
		Patterns: []string{
			`roxen`,
			`roxen-server`,
			`x-roxen`,
			`x-rx-`,
			`x-roxen-id`,
			`x-roxen-cache`,
		},
		VersionPatterns: []string{
			`roxen/([0-9.]+)`,
			`x-rx-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"Resin": {
		Patterns: []string{
			`resin`,
			`resin-server`,
			`x-resin`,
			`x-rs-`,
			`x-resin-id`,
			`x-resin-cache`,
		},
		VersionPatterns: []string{
			`resin/([0-9.]+)`,
			`x-rs-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"Jetty": {
		Patterns: []string{
			`jetty`,
			`jetty-server`,
			`x-jetty`,
			`x-jt-`,
			`x-jetty-id`,
			`x-jetty-cache`,
		},
		VersionPatterns: []string{
			`jetty/([0-9.]+)`,
			`x-jt-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"Tomcat": {
		Patterns: []string{
			`tomcat`,
			`tomcat-server`,
			`x-tomcat`,
			`x-tc-`,
			`x-tomcat-id`,
			`x-tomcat-cache`,
		},
		VersionPatterns: []string{
			`tomcat/([0-9.]+)`,
			`x-tc-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"WebSphere": {
		Patterns: []string{
			`websphere`,
			`websphere-server`,
			`x-websphere`,
			`x-ws-`,
			`x-websphere-id`,
			`x-websphere-cache`,
		},
		VersionPatterns: []string{
			`websphere/([0-9.]+)`,
			`x-ws-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"WebLogic": {
		Patterns: []string{
			`weblogic`,
			`weblogic-server`,
			`x-weblogic`,
			`x-wl-`,
			`x-weblogic-id`,
			`x-weblogic-cache`,
		},
		VersionPatterns: []string{
			`weblogic/([0-9.]+)`,
			`x-wl-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"JBoss": {
		Patterns: []string{
			`jboss`,
			`jboss-server`,
			`x-jboss`,
			`x-jb-`,
			`x-jboss-id`,
			`x-jboss-cache`,
		},
		VersionPatterns: []string{
			`jboss/([0-9.]+)`,
			`x-jb-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"GlassFish": {
		Patterns: []string{
			`glassfish`,
			`glassfish-server`,
			`x-glassfish`,
			`x-gf-`,
			`x-glassfish-id`,
			`x-glassfish-cache`,
		},
		VersionPatterns: []string{
			`glassfish/([0-9.]+)`,
			`x-gf-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"WildFly": {
		Patterns: []string{
			`wildfly`,
			`wildfly-server`,
			`x-wildfly`,
			`x-wf-`,
			`x-wildfly-id`,
			`x-wildfly-cache`,
		},
		VersionPatterns: []string{
			`wildfly/([0-9.]+)`,
			`x-wf-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"IIS": {
		Patterns: []string{
			`iis`,
			`microsoft-iis`,
			`x-iis`,
			`x-ms-iis`,
			`x-iis-id`,
			`x-iis-cache`,
		},
		VersionPatterns: []string{
			`iis/([0-9.]+)`,
			`x-iis-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"IIS URL Rewrite": {
		Patterns: []string{
			`iis-url-rewrite`,
			`url-rewrite`,
			`x-url-rewrite`,
			`x-rewrite`,
			`x-iis-rewrite`,
		},
		VersionPatterns: []string{
			`url-rewrite/([0-9.]+)`,
			`x-rewrite-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},

	"IIS ARR": {
		Patterns: []string{
			`iis-arr`,
			`arr`,
			`x-arr`,
			`x-iis-arr`,
			`x-arr-cache`,
		},
		VersionPatterns: []string{
			`arr/([0-9.]+)`,
			`x-arr-version: ([0-9.]+)`,
		},
		BypassTechniques: []string{
			"Use different policies",
			"Modify request headers",
			"Try different protocols",
			"Use different authentication methods",
		},
	},
}

// ftp
var ftpCommonPorts = []ftpCommonPort{
	{"21", false},   // standard FTP / explicit FTPS
	{"990", true},   // implicit FTPS
	{"2121", false}, // common alternate
	{"8021", false}, // common alternate
}

var ftpNextStepMap = map[string]string{
	"anonymous_login_allowed":              "Browse anonymously; look for sensitive data; test write access manually only if in scope (STOR/MKD)",
	"anonymous_sensitive_files_visible":    "Download and review flagged files (keys, backups, configs)",
	"anonymous_world_writable_entries":     "Verify upload; check if FTP root overlaps a web root (webshell risk)",
	"vsftpd_2.3.4_backdoor_CVE-2011-2523":  "Verify with msf exploit/unix/ftp/vsftpd_234_backdoor (checks 6200/tcp)",
	"proftpd_1.3.5_mod_copy_CVE-2015-3306": "Verify with msf exploit/unix/ftp/proftpd_modcopy_exec",
	"site_cpfr_cpto_available":             "Test SITE CPFR/CPTO pre-auth on an in-scope file",
	"no_tls_support_cleartext_credentials": "Credentials travel in cleartext: report; consider sniffing/MITM during the engagement",
	"pasv_internal_ip_disclosure":          "Use leaked internal IP to map internal addressing / pivot targets",
	"banner_discloses_internal_ip":         "Use leaked internal IP to map internal addressing",
	"certificate_discloses_internal_names": "Add SAN/CN hostnames to your wordlists and scope checks",
	"certificate_self_signed":              "Self-signed cert: clients likely click through warnings (MITM-friendly)",
}
