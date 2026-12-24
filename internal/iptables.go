// Copyright (c) 2020, eQualit.ie inc.
// All rights reserved.
//
// This source code is licensed under the BSD-style license found in the
// LICENSE file in the root directory of this source tree.

package internal

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-iptables/iptables"
	"github.com/gonetx/ipset"
)

func ipAndTimestampToRuleSpec(ip string, timestamp int64) []string {
	return []string{"-s", ip, "-j", "DROP", "-m", "comment",
		"--comment", fmt.Sprintf("added:%d", timestamp)}
}

// to Delete a rule returned from List, we have to fix it up a little
// basically change this string: `-A INPUT -s 1.2.3.5/32 -m comment --comment "added:1599210074" -j DROP`
// into this slice: ["-s" "1.2.3.5/32" "-m" "comment" "--comment" "added:1599210074" "-j" "DROP"]
func ruleToRuleSpec(rule string) ([]string, error) {
	entryFields := strings.Split(rule, " ")
	if len(entryFields) < 3 {
		return entryFields, errors.New("Not enough fields in this rule")
	}
	// we want to skip the "-A" and "INPUT" fields
	entryFields = entryFields[2:]
	// alright, this is a bit annoying. the entries from List() have the comment string quoted,
	// like `--comment "added:1234"`, but Delete() requires each field to be unquoted...
	for i := range entryFields {
		if strings.HasPrefix(entryFields[i], "\"added:") {
			unquotedField, err := strconv.Unquote(entryFields[i])
			if err != nil {
				return entryFields, errors.New("Unquote failed")
			}
			entryFields[i] = unquotedField
		}
	}
	return entryFields, nil
}

func RunIpBanExpirer(config *Config, wg *sync.WaitGroup) {
	ipt, err := iptables.New()
	if err != nil {
		log.Printf("iptables.New() failed: %v", err)
		return
	}

	for {
		ruleList, err := ipt.List("filter", "INPUT")
		if err != nil {
			log.Printf("List failed: %v", err)
			return
		}

		// ti := time.Now()
		// tiMs := int64(time.Nanosecond) * ti.UnixNano() / int64(time.Millisecond)
		// fmt.Printf("timeUnixMilli: %d\n", tiMs)
		// i := uint64(0)
		for _, rule := range ruleList {
			timestampRegex := regexp.MustCompile(`added:(\d*)`)
			timestampMatches := timestampRegex.FindStringSubmatch(rule)
			if len(timestampMatches) < 2 {
				continue
			}

			addedTimeInt, err := strconv.ParseInt(timestampMatches[1], 10, 64)
			if err != nil {
				log.Println("could not parse an int where the timestamp should be: ", timestampMatches[1])
				continue
			}

			addedTime := time.Unix(addedTimeInt, 0)

			if time.Now().Sub(addedTime) > (time.Second * time.Duration(config.IptablesBanSeconds)) {
				ruleSpec, err := ruleToRuleSpec(rule)
				if err != nil {
					log.Println(err)
					continue
				}

				err = ipt.Delete("filter", "INPUT", ruleSpec...)
				if err != nil {
					log.Printf("Delete failed")
					continue
				}

				// log.Println("Delete succeeded")
			}
			// i++
			// if i > 100 {
			// 	ti2 := time.Now()
			// 	ti2Ms := int64(time.Nanosecond) * ti2.UnixNano() / int64(time.Millisecond)
			// 	fmt.Printf("deleted 100 rules in %d ms\n", ti2Ms - tiMs)
			// 	tiMs = ti2Ms
			// 	i = 0
			// }
		}
		time.Sleep(time.Second * time.Duration(config.IptablesUnbannerSeconds))
	}
}

type BannerInterface interface {
	BanOrChallengeIp(config *Config, ip string, decision Decision, domain string)
	// nginx block for an ip that failed too many challenges, under two_step_ban_esculation
	BlockIpForFailedChallenges(config *Config, ip string, domain string)
	TooManyRequestsIpOnHost(config *Config, ip string, host string)
	// a regex rule's decision for one ip on one host, never iptables
	DecideIpOnHost(config *Config, ip string, host string, decision Decision)
	LogRegexBan(config *Config, logTime time.Time, ip string, ruleName string, logLine string, decision Decision)
	LogFailedChallengeBan(config *Config, ip string, challengeType string, host string, path string, tooManyFailedChallengesThreshold int,
		userAgent string, decision Decision, method string)
	LogListDecision(config *Config, ip string, userAgent string, host string, path string, method string,
		trigger string, decision Decision)
	IPSetAdd(config *Config, ip string) error
	IPSetTest(config *Config, ip string) bool
	IPSetList() (*ipset.Info, error)
	IPSetDel(ip string) error
}

type Banner struct {
	DecisionLists *DynamicDecisionLists
	Logger        *log.Logger
	LoggerTemp    *log.Logger
	AsyncLogger   *AsyncBanLogger
	LogThrottle   *LogThrottleStates
	IPSetInstance ipset.IPSet
}

func purgeNginxAuthCacheForIp(ip string) {
	client := &http.Client{}
	req, err := http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:80/auth_requests/%s*", ip), nil) // XXX
	if err != nil {
		log.Println("purgeNginxAuthCacheForIp() NewRequest() failed!")
		return
	}

	req.Host = "cache_purge"
	response, err := client.Do(req)
	if err != nil {
		log.Println("purgeNginxAuthCacheForIp() Get() failed!")
		return
	}

	body, err := io.ReadAll(response.Body)
	if err != nil {
		log.Println("ioutil.ReadAll() failed!")
		return
	}

	defer response.Body.Close()

	if !bytes.Contains(body, []byte("Successful purge")) {
		log.Println("purgeNginxAuthCacheForIp() DID NOT GET 'Successful purge' response'")
		log.Println("instead got: ", string(body))
	}
}

type LogJson struct {
	Path           string `json:"path"`
	Timestring     string `json:"timestring"`
	Trigger        string `json:"trigger"`
	Client_ua      string `json:"client_ua"`
	Client_ip      string `json:"client_ip"`
	Rule_type      string `json:"rule_type"`
	Http_method    string `json:"client_request_method"`
	Http_schema    string `json:"http_request_scheme"`
	Http_host      string `json:"client_request_host"`
	Action         string `json:"action"`
	NumberOfFails  int    `json:"number_of_fails"`
	DisableLogging int    `json:"disable_logging"`
}

func (b Banner) LogRegexBan(
	config *Config,
	logTime time.Time,
	ip string,
	ruleName string,
	logLine string,
	decision Decision,
) {
	timeString := logTime.Format("2006-01-02T15:04:05") // XXX should this be the log timestamp or time.Now()?

	// logLine = GET localhost:8081 GET /45in60 HTTP/1.1 Go-http-client/1.1
	words := strings.SplitN(logLine, " ", 6)
	if len(words) < 6 {
		log.Println("not enough words")
		return
	}

	disableLogging := 0
	if val, ok := config.DisableLogging[words[1]]; ok && val {
		disableLogging = 1
	}

	// we append "| <http status code>" at the end of banjax-format.log for special regex rule
	// here we split | and ignore everything on the right
	vertical_bar_split := strings.SplitN(words[5], "|", 2)

	logObj := LogJson{
		words[3], // path
		timeString,
		ruleName,
		strings.TrimSpace(vertical_bar_split[0]), // client_ua
		ip,
		"regex",
		words[0], // method
		"https",  // XXX nginx did not tell in log
		words[1], // host
		fmt.Sprintf("%s", decision),
		1, // there is actually no need for regex ban to have this, but put 1 here so it make sense
		disableLogging,
	}
	bytesJson, _ := json.Marshal(logObj)

	if disableLogging == 1 {
		// we still log it to file, but this will be treated differently
		// in filebeat to different ES index, and later deleted
		b.LoggerTemp.Println(string(bytesJson))
	} else {
		b.Logger.Println(string(bytesJson))
	}
}

func (b Banner) LogFailedChallengeBan(
	config *Config,
	ip string,
	challengeType string,
	host string,
	path string,
	tooManyFailedChallengesThreshold int,
	userAgent string,
	decision Decision,
	method string,
) {
	timeString := time.Now().Format("2006-01-02T15:04:05")

	disableLogging := 0
	if val, ok := config.DisableLogging[host]; ok && val {
		disableLogging = 1
	}

	logObj := LogJson{
		path,
		timeString,
		fmt.Sprintf("failed challenge %s", challengeType),
		userAgent,
		ip,
		"failed_challenge",
		method,
		"https", // XXX
		host,
		fmt.Sprintf("%s", decision),
		tooManyFailedChallengesThreshold,
		disableLogging,
	}
	bytesJson, _ := json.Marshal(logObj)

	if disableLogging == 1 {
		// we still log it to file, but this will be treated differently
		// in filebeat to different ES index, and later deleted
		b.LoggerTemp.Println(string(bytesJson))
	} else {
		b.Logger.Println(string(bytesJson))
	}
}

// LogListDecision logs a block decision coming from a static decision list
// (per-site / global, IP or User-Agent) or from a Baskerville expiring-list hit.
// Only NginxBlock / IptablesBlock decisions should be logged here; Allow and
// Challenge are not banning events. Unlike LogRegexBan / LogFailedChallengeBan
// (which fire once when a ban is created), this fires on every matching request.
func (b Banner) LogListDecision(
	config *Config,
	ip string,
	userAgent string,
	host string,
	path string,
	method string,
	trigger string, // e.g. "per_site_ip_list", "per_site_ua_list", "global_ip_list", "global_ua_list", "baskerville"
	decision Decision,
) {
	// Optional throttle: log a given client (ip+host+trigger) at most once per interval.
	// Because this fires on every blocked request, an unthrottled repeat offender would
	// produce one line per request.
	throttleKey := ""
	if config.DecisionLogThrottleEnabled && b.LogThrottle != nil {
		interval := time.Duration(config.DecisionLogThrottleIntervalSeconds) * time.Second
		if interval <= 0 {
			interval = time.Minute
		}
		throttleKey = ip + "|" + host + "|" + trigger
		if !b.LogThrottle.ShouldLog(throttleKey, interval, time.Now()) {
			return
		}
	}

	timeString := time.Now().Format("2006-01-02T15:04:05")

	disableLogging := 0
	if val, ok := config.DisableLogging[host]; ok && val {
		disableLogging = 1
	}

	logObj := LogJson{
		path,
		timeString,
		trigger, // trigger
		userAgent,
		ip,
		"decision_rendered", // rule_type
		method,
		"https", // XXX nginx did not tell in log (same as existing funcs)
		host,
		fmt.Sprintf("%s", decision),
		0, // number_of_fails: not applicable for list hits
		disableLogging,
	}
	bytesJson, _ := json.Marshal(logObj)

	// Write asynchronously to keep the disk write off nginx's auth_request critical
	// path. Falls back to a synchronous write when no async logger is configured
	// (e.g. Banner constructed directly in tests).
	if b.AsyncLogger != nil {
		// If the async queue is full the line is dropped to protect the hot path. When
		// that happens, release the throttle reservation taken above so a later request
		// for this client can be logged instead of being suppressed for the whole
		// interval over a line that never landed.
		if !b.AsyncLogger.Enqueue(string(bytesJson), disableLogging == 1) && throttleKey != "" {
			b.LogThrottle.Release(throttleKey)
		}
	} else if disableLogging == 1 {
		// we still log it to file, but this will be treated differently
		// in filebeat to different ES index, and later deleted
		b.LoggerTemp.Println(string(bytesJson))
	} else {
		b.Logger.Println(string(bytesJson))
	}
}

func (b Banner) BanOrChallengeIp(
	config *Config,
	ip string,
	decision Decision,
	domain string,
) {
	log.Println("IPTABLES: BanOrChallengeIp", ip, decision)

	expires := time.Now().Add(time.Duration(config.ExpiringDecisionTtlSeconds) * time.Second)
	b.DecisionLists.Update(
		config,
		ip,
		expires,
		decision,
		false, // not from baskerville
		domain,
		AltChaOptions{}, // regex rules use the config defaults
	)

	if decision == IptablesBlock {
		banIp(config, ip, b)
	}
}

// BlockIpForFailedChallenges is step one of two_step_ban_esculation: an nginx block, never
// iptables, which decisionForNginx2 applies ahead of the static lists and challenges.
func (b Banner) BlockIpForFailedChallenges(config *Config, ip string, domain string) {
	log.Println("BlockIpForFailedChallenges", ip, domain)

	expires := time.Now().Add(time.Duration(config.ExpiringDecisionTtlSeconds) * time.Second)
	b.DecisionLists.UpdateFailedChallengeBan(config, ip, expires, domain)
}

// TooManyRequestsIpOnHost rate limits an ip on one host only. It never touches iptables,
// since an iptables ban would cut the ip off from every site on this edge.
func (b Banner) TooManyRequestsIpOnHost(config *Config, ip string, host string) {
	log.Println("TooManyRequestsIpOnHost", ip, host)

	expires := time.Now().Add(time.Duration(config.ExpiringDecisionTtlSeconds) * time.Second)
	b.DecisionLists.UpdateByIpHost(config, ip, host, expires, TooManyRequests)
}

func (b Banner) DecideIpOnHost(config *Config, ip string, host string, decision Decision) {
	log.Println("DecideIpOnHost", ip, host, decision)

	expires := time.Now().Add(time.Duration(config.ExpiringDecisionTtlSeconds) * time.Second)
	b.DecisionLists.UpdateByHostIp(config, ip, host, expires, decision, false, AltChaOptions{})
}

func (b Banner) IPSetAdd(config *Config, ip string) error {
	return b.IPSetInstance.Add(ip, ipset.Timeout(time.Duration(config.IptablesBanSeconds)*time.Second))
}

func (b Banner) IPSetTest(config *Config, ip string) bool {
	banned, _ := b.IPSetInstance.Test(ip)
	return banned
}

func (b Banner) IPSetList() (*ipset.Info, error) {
	return b.IPSetInstance.List()
}

func (b Banner) IPSetDel(ip string) error {
	// the set holds IPv4 only, and ipset answers an IPv6 entry with an error, not "not found"
	if addr, err := netip.ParseAddr(ip); err == nil && !addr.Unmap().Is4() {
		return nil
	}
	return b.IPSetInstance.Del(ip, ipset.Exist(true)) // an entry that already expired is no error
}

// UnbanProtectedIPs removes protected ips from the iptables ipset, for ips that were banned
// before they were added to protected_ips.
func UnbanProtectedIPs(config *Config, banner BannerInterface) {
	if len(config.ProtectedIPs) == 0 || config.StandaloneTesting {
		return
	}
	info, err := banner.IPSetList()
	if err != nil {
		log.Printf("UnbanProtectedIPs: ipset list failed: %v", err)
		return
	}
	for _, entry := range info.Entries {
		// entries look like "1.2.3.4 timeout 298"
		fields := strings.Fields(entry)
		if len(fields) == 0 || !config.IsProtectedIP(fields[0]) {
			continue
		}
		if err := banner.IPSetDel(fields[0]); err != nil {
			log.Printf("UnbanProtectedIPs: ipset del %s failed: %v", fields[0], err)
			continue
		}
		log.Println("UnbanProtectedIPs: removed protected ip from ipset", fields[0])
	}
}

func banIp(config *Config, ip string, banner BannerInterface) {
	log.Println("banIp:", ip, "timeout", config.IptablesBanSeconds)
	if ip == "127.0.0.1" {
		log.Println("banIp: Not going to block localhost")
		return
	}
	if config.IsProtectedIP(ip) {
		log.Println("banIp: Not going to block protected ip", ip)
		return
	}
	if config.StandaloneTesting {
		log.Println("banIp: Not calling iptables in testing")
		return
	}
	if banner.IPSetTest(config, ip) {
		log.Println("banIp: no double ban", ip)
		return
	}
	banErr := banner.IPSetAdd(config, ip)
	if banErr != nil {
		log.Printf("banIp ipset add failed: %v", banErr)
	}
}
