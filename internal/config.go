// Copyright (c) 2020, eQualit.ie inc.
// All rights reserved.
//
// This source code is licensed under the BSD-style license found in the
// LICENSE file in the root directory of this source tree.

package internal

import (
	"encoding/json"
	"fmt"
	"log"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

type Config struct {
	RegexesWithRates                       []RegexWithRate                `yaml:"regexes_with_rates"`
	PerSiteRegexWithRates                  map[string][]RegexWithRate     `yaml:"per_site_regexes_with_rates"`
	ServerLogFile                          string                         `yaml:"server_log_file"`
	BanningLogFile                         string                         `yaml:"banning_log_file"`
	IptablesBanSeconds                     int                            `yaml:"iptables_ban_seconds"`
	IptablesUnbannerSeconds                int                            `yaml:"iptables_unbanner_seconds"`
	KafkaBrokers                           []string                       `yaml:"kafka_brokers"`
	KafkaSecurityProtocol                  string                         `yaml:"kafka_security_protocol"`
	KafkaSslCa                             string                         `yaml:"kafka_ssl_ca"`
	KafkaSslCert                           string                         `yaml:"kafka_ssl_cert"`
	KafkaSslKey                            string                         `yaml:"kafka_ssl_key"`
	KafkaSslKeyPassword                    string                         `yaml:"kafka_ssl_key_password"`
	KafkaSaslMechanism                     string                         `yaml:"kafka_sasl_mechanism"`
	KafkaSaslUsername                      string                         `yaml:"kafka_sasl_username"`
	KafkaSaslPassword                      string                         `yaml:"kafka_sasl_password"`
	KafkaCommandTopic                      string                         `yaml:"kafka_command_topic"`
	KafkaReportTopic                       string                         `yaml:"kafka_report_topic"`
	KafkaMinBytes                          int                            `yaml:"kafka_min_bytes"`
	KafkaMaxBytes                          int                            `yaml:"kafka_max_bytes"`
	KafkaMaxWaitMs                         int                            `yaml:"kafka_max_wait_ms"`
	KafkaDialerTimeoutSeconds              int                            `yaml:"kafka_dialer_timeout_seconds"`
	KafkaDialerKeepAliveSeconds            int                            `yaml:"kafka_dialer_keep_alive_seconds"`
	PerSiteDecisionLists                   map[string]map[string][]string `yaml:"per_site_decision_lists"`
	GlobalDecisionLists                    map[string][]string            `yaml:"global_decision_lists"`
	ConfigVersion                          string                         `yaml:"config_version"`
	StandaloneTesting                      bool                           `yaml:"standalone_testing"`
	ChallengerBytes                        []byte
	PasswordPageBytes                      []byte
	TooManyRequestsPageBytes               []byte
	SitesToPasswordHashes                  map[string]string   `yaml:"password_hashes"`
	SitesToProtectedPaths                  map[string][]string `yaml:"password_protected_paths"`
	SitesToProtectedPathExceptions         map[string][]string `yaml:"password_protected_path_exceptions"`
	SitesToPasswordHashesRoaming           map[string]string   `yaml:"password_hash_roaming"`
	SitesToPasswordCookieTtlSeconds        map[string]int      `yaml:"password_persite_cookie_ttl_seconds"`
	SitesToUseUserAgentInCookie            map[string]bool     `yaml:"use_user_agent_in_cookie"`
	ExpiringDecisionTtlSeconds             int                 `yaml:"expiring_decision_ttl_seconds"`
	BlockIPTtlSeconds                      int                 `yaml:"block_ip_ttl_seconds"`
	BlockSessionTtlSeconds                 int                 `yaml:"block_session_ttl_seconds"`
	SitesToBlockIPTtlSeconds               map[string]int      `yaml:"sites_to_block_ip_ttl_seconds"`
	SitesToBlockSessionTtlSeconds          map[string]int      `yaml:"sites_to_block_session_ttl_seconds"`
	TooManyFailedChallengesIntervalSeconds int                 `yaml:"too_many_failed_challenges_interval_seconds"`
	TooManyFailedChallengesThreshold       int                 `yaml:"too_many_failed_challenges_threshold"`
	// Two step ban escalation. When false (the default), an ip that fails too many challenges
	// (sha-inv, password or AltCha) gets an iptables ban. When true, it only gets an nginx
	// block (403), applied ahead of the static lists and challenges like the iptables ban it
	// stands in for (see decisionForNginx2); too_many_403_ban_to_iptables_ban then decides
	// whether an ip that keeps coming back while blocked is escalated to an iptables ban.
	TwoStepBanEsculation bool `yaml:"two_step_ban_esculation"`
	// When true, an ip that banjax answers with more than too_many_403_ban_threshold 403s
	// within too_many_403_ban_interval_seconds gets an iptables ban. Every 403 counts, whatever
	// its trigger: failed challenges, block lists, or expiring blocks from regex rules, kafka
	// commands or baskerville. Protected ips and ips allowlisted on the requested host are
	// never counted.
	TooMany403BanToIptablesBan   bool   `yaml:"too_many_403_ban_to_iptables_ban"`
	TooMany403BanIntervalSeconds int    `yaml:"too_many_403_ban_interval_seconds"` // 0 means TooMany403BanDefaultIntervalSeconds
	TooMany403BanThreshold       int    `yaml:"too_many_403_ban_threshold"`        // 0 means TooMany403BanDefaultThreshold
	PasswordCookieTtlSeconds     int    `yaml:"password_cookie_ttl_seconds"`
	ShaInvCookieTtlSeconds       int    `yaml:"sha_inv_cookie_ttl_seconds"`
	ShaInvExpectedZeroBits       uint32 `yaml:"sha_inv_expected_zero_bits"`
	RestartTime                  int
	ReloadTime                   int
	Hostname                     string
	HmacSecret                   string `yaml:"hmac_secret"`
	// Path to the file to write gin (http server) log to. Use "-" to log to the stdout or empty
	// string to disable logging.
	GinLogFile                    string                         `yaml:"gin_log_file"`
	SitewideShaInvList            map[string]string              `yaml:"sitewide_sha_inv_list"`
	SitewideAltChaList            map[string]string              `yaml:"sitewide_altcha_list"` // checked before sitewide_sha_inv_list
	MetricsLogFileName            string                         `yaml:"metrics_log_file"`
	ShaInvChallengeHTML           string                         `yaml:"sha_inv_challenge_html"`
	PasswordProtectedPathHTML     string                         `yaml:"password_protected_path_html"`
	TooManyRequestsHTML           string                         `yaml:"too_many_requests_html"`
	Debug                         bool                           `yaml:"debug"`
	Profile                       bool                           `yaml:"profile"`
	DisableLogging                map[string]bool                `yaml:"disable_logging"`
	BanningLogFileTemp            string                         `yaml:"banning_log_file_temp"`
	DisableKafka                  bool                           `yaml:"disable_kafka"`
	DisableKafkaWriter            bool                           `yaml:"disable_kafka_writer"`
	SessionCookieHmacSecret       string                         `yaml:"session_cookie_hmac_secret"`
	SessionCookieTtlSeconds       int                            `yaml:"session_cookie_ttl_seconds"`
	SessionCookieNotVerify        bool                           `yaml:"session_cookie_not_verify"`
	SitesToDisableBaskerville     map[string]bool                `yaml:"sites_to_disable_baskerville"`
	SitesToShaInvPathExceptions   map[string][]string            `yaml:"sha_inv_path_exceptions"`
	DNet                          string                         `yaml:"dnet"`
	DNetToPartition               map[string]int                 `yaml:"dnet_to_partition"`
	PerSiteUserAgentDecisionLists map[string]map[string][]string `yaml:"per_site_user_agent_decision_lists"`
	GlobalUserAgentDecisionLists  map[string][]string            `yaml:"global_user_agent_decision_lists"`
	// When enabled, a given client (ip+host+trigger) is written to the banning log at
	// most once per DecisionLogThrottleIntervalSeconds for static/expiring list block hits.
	DecisionLogThrottleEnabled         bool `yaml:"decision_log_throttle_enabled"`
	DecisionLogThrottleIntervalSeconds int  `yaml:"decision_log_throttle_interval_seconds"`
	// Sites on which ips in the global allow list are still subject to the regex rate limits.
	// When a rule trips for such an ip, the ip gets a TooManyRequests (429, no challenge) on
	// that site only, whatever the rule's own decision is.
	SitesToRateLimitGlobalAllowlist map[string]bool `yaml:"sites_to_rate_limit_global_allowlist"`
	// Deflect Challenge: domains that answer POST /_deflect/challenge with an
	// Ed25519 signature over a client-chosen nonce, so a client can verify it is
	// really connected to a Deflect edge. A keypair is generated the first time a
	// domain appears here.
	SitesToDeflectChallenge   map[string]bool `yaml:"deflect_challenge_sites"`
	DeflectChallengeKeyDir    string          `yaml:"deflect_challenge_key_dir"`
	DeflectChallengeMaxLength int             `yaml:"deflect_challenge_max_length"`
	// Whether banjax may mint a keypair for an enabled domain that has no key
	// file yet. Off by default: in production the keys come from a provisioning
	// script, and a self-generated key whose public half nobody holds would fail
	// verification in a way indistinguishable from a compromised edge.
	DeflectChallengeGenerateMissingKeys bool `yaml:"deflect_challenge_generate_missing_keys"`
	// AltCha challenge: a stronger proof-of-work challenge than sha-inv, with its own
	// failed challenge counter, so failing it N times leads to an iptables ban independently
	// of sha-inv/password failures.
	AltChaTooManyFailedChallengesIntervalSeconds int    `yaml:"altcha_too_many_failed_challenges_interval_seconds"`
	AltChaTooManyFailedChallengesThreshold       int    `yaml:"altcha_too_many_failed_challenges_threshold"`
	AltChaCookieTtlSeconds                       int    `yaml:"altcha_cookie_ttl_seconds"`
	AltChaMaxNumber                              int64  `yaml:"altcha_max_number"` // max PBKDF2 counter; average work ~= MaxNumber/2 derivations; 0 means AltChaDefaultMaxNumber
	AltChaCost                                   int    `yaml:"altcha_cost"`       // PBKDF2 iterations per attempt; 0 means AltChaDefaultCost
	AltChaChallengeHTML                          string `yaml:"altcha_challenge_html"`
	AltChaChallengerBytes                        []byte
	APIDomains                                   map[string]bool     `yaml:"api_domains"`
	APIPaths                                     map[string][]string `yaml:"api_paths"`
	RateLimitMinRequestsPerMinute                int                 `yaml:"rate_limit_min_requests_per_minute"`
	RateLimitMaxRequestsPerMinute                int                 `yaml:"rate_limit_max_requests_per_minute"`
	// IPs (or CIDR ranges) that banjax never blocks (nginx 403 or iptables) or rate limits
	// (429), whatever decided it: kafka commands, regex rules, failed challenges, or the static
	// ip and user agent lists. Challenges still apply to them.
	ProtectedIPs []string `yaml:"protected_ips"`
	// ProtectedIPs parsed by load()
	protectedIPs protectedIPSet
}

// protectedIPSet is the parsed form of Config.ProtectedIPs.
type protectedIPSet struct {
	addrs    map[netip.Addr]bool
	prefixes []netip.Prefix
}

// parseProtectedIPs parses each entry as an ip or a CIDR range.
func parseProtectedIPs(entries []string) (protectedIPSet, error) {
	set := protectedIPSet{addrs: make(map[netip.Addr]bool)}
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if strings.Contains(entry, "/") {
			prefix, err := netip.ParsePrefix(entry)
			if err != nil {
				return protectedIPSet{}, fmt.Errorf("protected_ips: %q is not a valid ip or CIDR: %w", entry, err)
			}
			prefix, err = normalizeMappedPrefix(prefix.Masked())
			if err != nil {
				return protectedIPSet{}, fmt.Errorf("protected_ips: %q: %w", entry, err)
			}
			set.prefixes = append(set.prefixes, prefix)
			continue
		}
		addr, err := netip.ParseAddr(entry)
		if err != nil {
			return protectedIPSet{}, fmt.Errorf("protected_ips: %q is not a valid ip or CIDR: %w", entry, err)
		}
		set.addrs[addr.Unmap()] = true
	}
	return set, nil
}

// ipv4MappedPrefix is the IPv6 range holding IPv4-mapped addresses (::ffff:a.b.c.d).
var ipv4MappedPrefix = netip.MustParsePrefix("::ffff:0:0/96")

// normalizeMappedPrefix rewrites an IPv4-mapped prefix as its IPv4 equivalent
// (::ffff:192.0.2.0/120 is 192.0.2.0/24), since IsProtectedIP unmaps the addresses it checks
// and so would never match a mapped prefix. A prefix wider than /96 that overlaps the mapped
// range has no IPv4 equivalent, and is rejected rather than silently matching none of the
// IPv4 addresses it covers.
func normalizeMappedPrefix(prefix netip.Prefix) (netip.Prefix, error) {
	if prefix.Bits() >= ipv4MappedPrefix.Bits() && ipv4MappedPrefix.Contains(prefix.Addr()) {
		return netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-ipv4MappedPrefix.Bits()), nil
	}
	if prefix.Addr().Is6() && prefix.Overlaps(ipv4MappedPrefix) {
		return netip.Prefix{}, fmt.Errorf("IPv6 prefix wider than /96 covers IPv4-mapped addresses; list the IPv4 range instead")
	}
	return prefix, nil
}

// IsProtectedIP reports whether ip is listed in protected_ips, so must never be blocked.
func (c *Config) IsProtectedIP(ip string) bool {
	if len(c.protectedIPs.addrs) == 0 && len(c.protectedIPs.prefixes) == 0 {
		return false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if c.protectedIPs.addrs[addr] {
		return true
	}
	for _, prefix := range c.protectedIPs.prefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

type RegexWithRate struct {
	Rule            string
	Regex           regexp.Regexp
	Interval        time.Duration
	HitsPerInterval int
	Decision        Decision
	HostsToSkip     map[string]bool
}

func (r *RegexWithRate) UnmarshalYAML(unmarshal func(interface{}) error) error {
	var i struct {
		Rule            string          `yaml:"rule"`
		Regex           string          `yaml:"regex"`
		Interval        float64         `yaml:"interval"`
		HitsPerInterval int             `yaml:"hits_per_interval"`
		Decision        string          `yaml:"decision"`
		HostsToSkip     map[string]bool `yaml:"hosts_to_skip"`
	}

	if err := unmarshal(&i); err != nil {
		return err
	}

	regex, err := regexp.Compile(i.Regex)
	if err != nil {
		return err
	}

	// Convert from seconds as float to Duration
	interval := time.Duration(i.Interval * float64(time.Second.Nanoseconds()))

	decision, err := ParseDecision(i.Decision)
	if err != nil {
		return err
	}

	r.Rule = i.Rule
	r.Regex = *regex
	r.Interval = interval
	r.HitsPerInterval = i.HitsPerInterval
	r.Decision = decision
	r.HostsToSkip = i.HostsToSkip

	return nil
}

// BannedEntry is one /banned result. Type says which expiring list it came from and what
// IpOrSessionId holds: an ip ("ip", "ip_host"), a session id ("session"), a CIDR ("subnet"),
// or nothing for "host" (a challenge_all for the whole site) and "ua" (the User-Agent is in UA).
type BannedEntry struct {
	IpOrSessionId   string `json:"ip"`
	UA              string `json:"ua,omitempty"`
	Type            string `json:"type"`
	domain          string
	Decision        string    `json:"decision"`
	Expires         time.Time `json:"expires"`
	FromBaskerville bool      `json:"from_baskerville"`
}

func (bannedEntry BannedEntry) String() string {
	key := bannedEntry.IpOrSessionId
	if bannedEntry.Type == "ua" {
		key = bannedEntry.UA
	}
	return fmt.Sprintf("%v %v: %v until %v (baskerville: %v)",
		bannedEntry.Type,
		key,
		bannedEntry.Decision,
		bannedEntry.Expires.Format("15:04:05"),
		bannedEntry.FromBaskerville,
	)
}

type MetricsLogLine struct {
	Time                             string
	LenExpiringChallenges            int
	LenExpiringBlocks                int
	LenExpiringSitewideChallenges    int
	LenExpiringSitewideBlocks        int
	LenExpiringUAChallenges          int
	LenExpiringUABlocks              int
	LenExpiringSubnetChallenges      int
	LenExpiringSubnetBlocks          int
	LenExpiringTooManyRequests       int
	LenExpiringAltChaChallenges      int
	LenExpiringAltChaClickChallenges int
	LenIpToRegexStates               int
	LenFailedChallengeStates         int
	LenAltChaFailedChallengeStates   int
	LenExpiringRateLimits            int
	LenRateLimitWindows              int
	XHRChallenges                    uint64
	XHRChallengesBadCookie           uint64
}

func WriteMetricsToEncoder(
	metricsLogEncoder *json.Encoder,
	decisionLists *DynamicDecisionLists,
	regexStates *RegexRateLimitStates,
	failedChallengeStates *FailedChallengeRateLimitStates,
	altchaFailedChallengeStates *FailedChallengeRateLimitStates,
) {
	lenExpiringChallenges, lenExpiringBlocks, lenExpiringSitewideChallenges, lenExpiringSitewideBlocks, lenExpiringUAChallenges, lenExpiringUABlocks, lenExpiringSubnetChallenges, lenExpiringSubnetBlocks := decisionLists.Metrics()
	lenExpiringTooManyRequests := decisionLists.MetricsTooManyRequests()
	lenRegexStates := regexStates.Len()
	lenFailedChallengeStates := failedChallengeStates.Len()
	lenExpiringAltChaChallenges, lenExpiringAltChaClickChallenges := decisionLists.MetricsAltChaChallenges()
	lenAltChaFailedChallengeStates := altchaFailedChallengeStates.Len()
	lenExpiringRateLimits, lenRateLimitWindows := decisionLists.MetricsRateLimits()

	metricsLogLine := MetricsLogLine{
		Time:                             time.Now().Format(time.RFC1123),
		LenExpiringChallenges:            lenExpiringChallenges,
		LenExpiringBlocks:                lenExpiringBlocks,
		LenExpiringSitewideChallenges:    lenExpiringSitewideChallenges,
		LenExpiringSitewideBlocks:        lenExpiringSitewideBlocks,
		LenExpiringUAChallenges:          lenExpiringUAChallenges,
		LenExpiringUABlocks:              lenExpiringUABlocks,
		LenExpiringSubnetChallenges:      lenExpiringSubnetChallenges,
		LenExpiringSubnetBlocks:          lenExpiringSubnetBlocks,
		LenExpiringTooManyRequests:       lenExpiringTooManyRequests,
		LenExpiringAltChaChallenges:      lenExpiringAltChaChallenges,
		LenExpiringAltChaClickChallenges: lenExpiringAltChaClickChallenges,
		LenIpToRegexStates:               lenRegexStates,
		LenFailedChallengeStates:         lenFailedChallengeStates,
		LenAltChaFailedChallengeStates:   lenAltChaFailedChallengeStates,
		LenExpiringRateLimits:            lenExpiringRateLimits,
		LenRateLimitWindows:              lenRateLimitWindows,
		XHRChallenges:                    xhrChallengeCounters.total.Load(),
		XHRChallengesBadCookie:           xhrChallengeCounters.badCookie.Load(),
	}

	err := metricsLogEncoder.Encode(metricsLogLine)
	if err != nil {
		log.Printf("!!! failed to encode metricsLogLine %v\n", err)
		return
	}
}
