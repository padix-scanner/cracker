package constants

type EvidenceType string

const (
	HasWpContentEvidence        EvidenceType = "wp_content"
	HasWpAdminEvidence          EvidenceType = "wp_admin"
	HasWpIncludesEvidence       EvidenceType = "wp_includes"
	HasWpRESTApiEvidence        EvidenceType = "wp_json"
	HasREADMEEvidence           EvidenceType = "readme"
	WpThemeEvidence             EvidenceType = "wp_theme"
	HasGeneratorMetaTagEvidence EvidenceType = "generator_meta_tag"
	LoginUrlEvidence            EvidenceType = "login_url"
	WpConfigUrlsEvidence        EvidenceType = "wp_config_urls"
	FoundedUsersEvidence        EvidenceType = "founded_users"
	HasHandshakeEvidence        EvidenceType = "handshake"
	ServiceBannerEvidence       EvidenceType = "service_banner"
)
