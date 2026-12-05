package discovery

import (
	"context"
	"fmt"
	"maps"
	"net"
	"padix_cracker/internal/lib/httpx"
	C "padix_cracker/pkg/constants"
	"padix_cracker/pkg/models"
	"sort"
	"strings"
	"sync"
	"time"
)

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

type DNSHostResult struct {
	Hostname string   `json:"hostname"`
	IPs      []string `json:"ips,omitempty"`
	CNAME    string   `json:"cname,omitempty"`
}

type DNSDiscovery struct {
	Workers int
	Words   []string
}

func (DNSDiscovery) Name() models.DiscoveryName { return models.DNSDiscoveryName }
func (DNSDiscovery) Type() models.DiscoveryType { return models.DiscoveryProtocolType }

func (d DNSDiscovery) Discover(ctx context.Context, host string, ip net.IP, timeout time.Duration) ([]models.DiscoveryItem, error) {
	var result []models.DiscoveryItem = []models.DiscoveryItem{}
	domain, err := httpx.ExtractDomain(host)
	if err != nil {
		return result, err
	}
	workers := d.Workers
	if workers <= 0 {
		workers = 20
	}
	resolver := net.DefaultResolver
	var evidences map[C.EvidenceType]any = map[C.EvidenceType]any{}
	// Discover root-domain DNS records.
	rootDomainEvidences := lookupRootRecords(ctx, resolver, domain, timeout)
	maps.Copy(evidences, rootDomainEvidences)

	// Use custom or default wordlist.
	words := d.Words
	if len(words) == 0 {
		words = commonSubdomains
	}
	// Normalize and deduplicate candidates.
	seen := make(map[string]struct{})

	candidates := make([]string, 0, len(words))

	for _, word := range words {
		word = strings.TrimSpace(word)

		if word == "" {
			continue
		}

		name := strings.TrimSuffix(
			strings.ToLower(word),
			".",
		)

		// Allow full FQDNs in custom wordlists.
		if !strings.HasSuffix(name, "."+domain) {
			name += "." + domain
		}

		if _, exists := seen[name]; exists {
			continue
		}

		seen[name] = struct{}{}
		candidates = append(candidates, name)
	}
	// Concurrent DNS enumeration.
	jobs := make(chan string)
	results := make(chan DNSHostResult)

	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		wg.Add(1)

		go func() {
			defer wg.Done()

			for hostname := range jobs {
				if ctx.Err() != nil {
					return
				}

				result := lookupHost(
					ctx,
					resolver,
					hostname,
					timeout,
				)

				if len(result.IPs) == 0 && result.CNAME == "" {
					continue
				}

				results <- result
			}
		}()
	}

	go func() {
		defer close(jobs)

		for _, candidate := range candidates {
			select {
			case jobs <- candidate:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() {
		wg.Wait()
		close(results)
	}()

	var discoveredSubDomians []string = []string{}

	for result := range results {
		// =>filter www
		if result.Hostname == strings.Join([]string{"www", domain}, ".") {
			continue
		}
		var subdomainInfo = result.Hostname
		if len(result.IPs) > 0 && result.IPs[0] != ip.String() {
			subdomainInfo = fmt.Sprintf("%s (%s)", result.Hostname, result.IPs[0])
		}
		discoveredSubDomians = append(discoveredSubDomians, subdomainInfo)
	}
	if len(discoveredSubDomians) > 0 {
		evidences[C.SubdomainsEvidence] = strings.Join(discoveredSubDomians, ",")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Root domain information.
	result = append(result, models.DiscoveryItem{
		Type:       models.DiscoveryProtocolType,
		Name:       models.DNSDiscoveryName,
		Product:    domain,
		Protocol:   "DNS",
		State:      "discovered",
		Confidence: "high",
		Evidences:  evidences,
	})

	return result, nil

}

// Lookup A/AAAA and CNAME records.
func lookupHost(
	ctx context.Context,
	resolver *net.Resolver,
	hostname string,
	timeout time.Duration,
) DNSHostResult {
	result := DNSHostResult{
		Hostname: hostname,
		IPs:      []string{},
	}

	lookupCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ips, _ := resolver.LookupIPAddr(lookupCtx, hostname)

	for _, addr := range ips {
		result.IPs = append(result.IPs, addr.IP.String())
	}

	cname, err := resolver.LookupCNAME(lookupCtx, hostname)
	if err == nil {
		cname = strings.TrimSuffix(cname, ".")

		if !strings.EqualFold(cname, hostname) {
			result.CNAME = cname
		}
	}

	sort.Strings(result.IPs)

	return result
}

// Collect useful DNS records from the root domain.
func lookupRootRecords(
	ctx context.Context,
	resolver *net.Resolver,
	domain string,
	timeout time.Duration,
) map[C.EvidenceType]any {
	var evidences map[C.EvidenceType]any = map[C.EvidenceType]any{}

	lookupCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ns, _ := resolver.LookupNS(lookupCtx, domain)
	if len(ns) > 0 {
		var nsRecords []string = []string{}
		for _, record := range ns {
			nsRecords = append(nsRecords, strings.TrimSuffix(record.Host, "."))
		}
		evidences[C.DNSNSRecordsEvidence] = strings.Join(nsRecords, ",")
	}

	mx, _ := resolver.LookupMX(lookupCtx, domain)
	if len(mx) > 0 {
		var mxRecords []string = []string{}
		for _, record := range mx {
			mxRecords = append(mxRecords, strings.TrimSuffix(record.Host, "."))
		}
		evidences[C.DNSMXRecordsEvidence] = strings.Join(mxRecords, ",")

	}

	txt, _ := resolver.LookupTXT(lookupCtx, domain)
	if len(txt) > 0 {
		var txtRecords []string = []string{}
		for _, record := range mx {
			txtRecords = append(txtRecords, record.Host)
		}
		evidences[C.DNSTXTRecordsEvidence] = strings.Join(txtRecords, ":::")

	}

	// Common service discovery records.
	srvNames := []struct {
		service  string
		protocol string
	}{
		{"_sip", "_tcp"},
		{"_sip", "_udp"},
		{"_xmpp-server", "_tcp"},
		{"_xmpp-client", "_tcp"},
		{"_ldap", "_tcp"},
		{"_kerberos", "_tcp"},
		{"_submission", "_tcp"},
	}
	var srvRecords []string = []string{}

	for _, entry := range srvNames {
		_, entries, err := resolver.LookupSRV(
			lookupCtx,
			"",
			"",
			entry.service+"."+entry.protocol+"."+domain,
		)

		if err != nil {
			continue
		}

		for _, record := range entries {
			srvRecords = append(srvRecords, fmt.Sprintf(
				"%s %s %d",
				strings.TrimSuffix(record.Target, "."),
				entry.protocol,
				record.Port,
			))
		}
		if len(srvRecords) > 0 {
			evidences[C.DNSSRVRecordsEvidence] = strings.Join(srvRecords, ",")
		}
	}

	return evidences
}
