package constants

type EvidenceType string

const (
	HasWpContentEvidence            EvidenceType = "wp_content"
	HasWpAdminEvidence              EvidenceType = "wp_admin"
	HasWpIncludesEvidence           EvidenceType = "wp_includes"
	HasWpRESTApiEvidence            EvidenceType = "wp_json"
	HasREADMEEvidence               EvidenceType = "readme"
	WpThemeEvidence                 EvidenceType = "wp_theme"
	HasGeneratorMetaTagEvidence     EvidenceType = "generator_meta_tag"
	LoginUrlEvidence                EvidenceType = "login_url"
	WpConfigUrlsEvidence            EvidenceType = "wp_config_urls"
	FoundedUsersEvidence            EvidenceType = "founded_users"
	HasHandshakeEvidence            EvidenceType = "handshake"
	ProtocolVersionEvidence         EvidenceType = "protocol_version"
	ServiceBannerEvidence           EvidenceType = "service_banner"
	OSTypeEvidence                  EvidenceType = "os_type"
	OSNameEvidence                  EvidenceType = "os_name"
	OSVersionEvidence               EvidenceType = "os_version"
	MysqlAuthPluginEvidence         EvidenceType = "mysql_auth_plugin"
	ServiceOptionsEvidence          EvidenceType = "service_options"
	DNSNSRecordsEvidence            EvidenceType = "ns_records"
	DNSMXRecordsEvidence            EvidenceType = "mx_records"
	DNSTXTRecordsEvidence           EvidenceType = "txt_records"
	DNSSRVRecordsEvidence           EvidenceType = "srv_records"
	SubdomainsEvidence              EvidenceType = "subdomains"
	RTSPSupportedMethodsEvidence    EvidenceType = "rtsp_supported_methods"
	RTSPTotalEndpointsFoundEvidence EvidenceType = "rtsp_total_endpoint_found"
	RTSPOpenEndpointsEvidence       EvidenceType = "rtsp_open_endpoints"
	RTSPNeedAuthEndpointsEvidence   EvidenceType = "rtsp_need_auth_endpoints"
)
