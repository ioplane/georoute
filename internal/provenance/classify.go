package provenance

import "strings"

// ClassifyProvider maps AS organization, short name, and domain strings to a
// deterministic ProviderType compatible with IoSigil and allvps.io taxonomies.
func ClassifyProvider(orgName, asName, domain string) ProviderType {
	combined := strings.ToLower(strings.TrimSpace(orgName + " " + asName + " " + domain))
	if combined == "" {
		return ProviderUnknown
	}
	for _, rule := range providerRules() {
		if containsAny(combined, rule.tokens) {
			return rule.kind
		}
	}

	return ProviderEnterprise
}

type providerRule struct {
	kind   ProviderType
	tokens []string
}

func providerRules() []providerRule {
	return []providerRule{
		{
			kind: ProviderCDN,
			tokens: []string{
				"cloudflare", "akamai", "fastly", "cloudfront", "cdn77", "imperva",
				"edgecast", "bunnycdn", "gcore", "qrator",
			},
		},
		{
			kind: ProviderVPN,
			tokens: []string{
				"vpn", "mullvad", "protonvpn", "proton ag", "nordvpn", "expressvpn",
				"surfshark", "wireguard", "tor exit", "tor-exit", "anonymous proxy",
				"bright data", "oxylabs", "smartproxy", "private internet access",
			},
		},
		{
			kind: ProviderCloud,
			tokens: []string{
				"amazon", "aws", "google cloud", "microsoft", "azure", "yandex.cloud",
				"yandex cloud", "oracle cloud", "alibaba cloud", "digitalocean",
				"linode", "vultr", "hetzner", "ovh", "scaleway", "selectel", "timeweb",
			},
		},
		{
			kind: ProviderHosting,
			tokens: []string{
				"hosting", "datacenter", "data center", "server", "colo", "colocation",
				"vps", "vds", "dedicated", "hostkey", "contabo", "netcup",
			},
		},
		{
			kind: ProviderMobile,
			tokens: []string{
				"mobile", "cellular", "wireless", "beeline", "mts", "megafon", "tele2",
				"ucell", "uzmobile", "mobiuz", "kcell", "t-mobile", "vodafone", "verizon",
			},
		},
		{
			kind: ProviderEducation,
			tokens: []string{
				"university", "college", "academic", "education", "research", "institute",
			},
		},
		{
			kind: ProviderISP,
			tokens: []string{
				"telecom", "telekom", "broadband", "fiber", "internet", "sarkor",
				"uztelecom", "rostelecom", "kazakhtelecom", "comcast", "communications", "isp",
			},
		},
	}
}

func containsAny(haystack string, needles []string) bool {
	for _, needle := range needles {
		if strings.Contains(haystack, needle) {
			return true
		}
	}

	return false
}

// PolicyForProvider maps a ProviderType to a default GoBGP routing policy code
// (201 = access/ISP/mobile/enterprise, 202 = cloud/hosting, 203 = CDN, block = VPN/proxy).
func PolicyForProvider(pt ProviderType) Policy {
	switch pt {
	case ProviderVPN:
		return PolicyBlock
	case ProviderCDN:
		return Policy203
	case ProviderCloud, ProviderHosting:
		return Policy202
	case ProviderUnknown, ProviderISP, ProviderMobile, ProviderEnterprise, ProviderEducation:
		return Policy201
	default:
		return Policy201
	}
}
