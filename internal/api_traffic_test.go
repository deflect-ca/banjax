// Copyright (c) 2026, eQualit.ie inc.
// All rights reserved.
//
// This source code is licensed under the BSD-style license found in the
// LICENSE file in the root directory of this source tree.

package internal

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	apiDomainHost = "api.test"
	apiMixedHost  = "mixed.test"
	apiPageHost   = "page.test"
)

const apiBaseYaml = `
hmac_secret: secret
expiring_decision_ttl_seconds: 3600
sha_inv_cookie_ttl_seconds: 3600
sha_inv_expected_zero_bits: 10
too_many_failed_challenges_threshold: 3
too_many_failed_challenges_interval_seconds: 60
altcha_cost: 10
altcha_max_number: 5
altcha_cookie_ttl_seconds: 3600
altcha_too_many_failed_challenges_threshold: 3
altcha_too_many_failed_challenges_interval_seconds: 60
rate_limit_min_requests_per_minute: 3
rate_limit_max_requests_per_minute: 5
api_domains:
  api.test: true
api_paths:
  mixed.test:
    - /api
`

func apiTestConfig(extraYaml string) *Config {
	config := loadConfigString(apiBaseYaml + extraYaml)
	config.ChallengerBytes = shaInvChallengeEmbed
	config.AltChaChallengerBytes = altchaChallengeEmbed
	config.TooManyRequestsPageBytes = tooManyRequestsEmbed
	return config
}

type challengeSource struct {
	name     string
	hostWide bool
	yaml     func(host string) string
	setup    func(h *xhrHarness, host string)
}

var apiSessionCookie = &http.Cookie{Name: SessionCookieName, Value: "session-1"}

func challengeSources() []challengeSource {
	in := func() time.Time { return time.Now().Add(time.Hour) }
	static := func(format string) func(string) string {
		return func(host string) string { return format }
	}
	perHost := func(list string, decision string, value string) func(string) string {
		return func(host string) string {
			return list + ":\n  " + host + ":\n    " + decision + ":\n      - " + value + "\n"
		}
	}
	return []challengeSource{
		{name: "per-site ip list", yaml: perHost("per_site_decision_lists", "challenge", xhrTestIp)},
		{name: "per-site user agent list", yaml: perHost("per_site_user_agent_decision_lists", "altcha_challenge", "ua")},
		{name: "global ip list", yaml: static("global_decision_lists:\n  challenge:\n    - 1.2.3.4\n")},
		{name: "global user agent list", yaml: static("global_user_agent_decision_lists:\n  altcha_click_challenge:\n    - ua\n")},
		{name: "expiring session", setup: func(h *xhrHarness, host string) {
			h.decisionLists.UpdateBySessionId(h.config, xhrTestIp, "session-1", in(), Challenge, true, host, AltChaOptions{})
		}},
		{name: "expiring user agent", setup: func(h *xhrHarness, host string) {
			h.decisionLists.UpdateByUA(h.config, "ua", in(), AltChaChallenge, true, host, AltChaOptions{})
		}},
		{name: "expiring challenge_all", hostWide: true, setup: func(h *xhrHarness, host string) {
			h.decisionLists.UpdateByHost(h.config, host, in(), Challenge, true, AltChaOptions{})
		}},
		{name: "expiring altcha_challenge_all", hostWide: true, setup: func(h *xhrHarness, host string) {
			h.decisionLists.UpdateByHost(h.config, host, in(), AltChaChallenge, true, AltChaOptions{})
		}},
		{name: "expiring ip", setup: func(h *xhrHarness, host string) {
			h.decisionLists.Update(h.config, xhrTestIp, in(), Challenge, true, host, AltChaOptions{})
		}},
		{name: "expiring ip on host", setup: func(h *xhrHarness, host string) {
			h.decisionLists.UpdateByHostIp(h.config, xhrTestIp, host, in(), AltChaChallenge, true, AltChaOptions{})
		}},
		{name: "expiring subnet", setup: func(h *xhrHarness, host string) {
			h.decisionLists.UpdateBySubnet(h.config, netip.MustParsePrefix("1.2.3.0/24"), in(), Challenge, true, host, AltChaOptions{})
		}},
		{name: "sitewide sha-inv", hostWide: true, yaml: func(host string) string { return "sitewide_sha_inv_list:\n  " + host + ": block\n" }},
		{name: "sitewide altcha", hostWide: true, yaml: func(host string) string { return "sitewide_altcha_list:\n  " + host + ": block\n" }},
	}
}

func newSourceHarness(t *testing.T, source challengeSource, host string, extraYaml string) *xhrHarness {
	t.Helper()
	if source.yaml != nil {
		extraYaml += source.yaml(host)
	}
	h := newXHRHarness(t, apiTestConfig(extraYaml))
	if source.setup != nil {
		source.setup(h, host)
	}
	return h
}

func TestAPIDomainIgnoresChallenges(t *testing.T) {
	for _, source := range challengeSources() {
		t.Run(source.name, func(t *testing.T) {
			h := newSourceHarness(t, source, apiDomainHost, "")
			for i := 0; i < 5; i++ {
				recorder, _, result := h.servePath(apiDomainHost, "/v1/x", curlHeaders, apiSessionCookie)
				assert.Equal(t, 200, recorder.Code)
				assert.Equal(t, "APIDomainChallengeSkipped", recorder.Header().Get("X-Banjax-Decision"))
				assert.Equal(t, APIDomainChallengeSkipped, result.DecisionListResult)
				assert.Equal(t, "", recorder.Header().Get("Cache-Control"))
			}
			assert.Equal(t, "", h.banner.bannedIp)
		})
	}
}

func TestAPIDomainScope(t *testing.T) {
	challengeAll := func(h *xhrHarness, host string) {
		h.decisionLists.UpdateByHost(h.config, host, time.Now().Add(time.Hour), Challenge, true, AltChaOptions{})
	}

	t.Run("a block checked after the skipped challenge still applies", func(t *testing.T) {
		h := newXHRHarness(t, apiTestConfig(""))
		challengeAll(h, apiDomainHost)
		h.decisionLists.Update(h.config, xhrTestIp, time.Now().Add(time.Hour), NginxBlock, true, apiDomainHost, AltChaOptions{})
		recorder, _, result := h.servePath(apiDomainHost, "/", curlHeaders)
		assert.Equal(t, 403, recorder.Code)
		assert.Equal(t, ExpiringBlock, result.DecisionListResult)
	})

	t.Run("an api_domains entry set to false is off", func(t *testing.T) {
		config := apiTestConfig("")
		config.APIDomains[apiDomainHost] = false
		h := newXHRHarness(t, config)
		challengeAll(h, apiDomainHost)
		recorder, _, _ := h.servePath(apiDomainHost, "/", curlHeaders)
		assertHTMLChallenge(t, recorder)
	})

	t.Run("another host is still challenged", func(t *testing.T) {
		h := newXHRHarness(t, apiTestConfig(""))
		challengeAll(h, apiPageHost)
		recorder, _, _ := h.servePath(apiPageHost, "/api/x", curlHeaders)
		assertHTMLChallenge(t, recorder)
	})

	t.Run("a preflight keeps its own label", func(t *testing.T) {
		h := newXHRHarness(t, apiTestConfig(""))
		challengeAll(h, apiDomainHost)
		_, _, result := h.serveFrom(xhrTestIp, http.MethodOptions, apiDomainHost, "/", preflightHeaders)
		assert.Equal(t, CORSPreflightException, result.DecisionListResult)
	})

	t.Run("a reload that adds the domain ends a stored challenge", func(t *testing.T) {
		f := newHotReloadFixture(t, hotReloadBaseConfig)
		handleCommand(f.configHolder.Get(), commandMessage{Name: "challenge_all", Host: apiDomainHost}, f.dynamicDecisionLists)
		assert.Equal(t, ExpiringSiteWideChallenge, f.decide("192.0.2.40", apiDomainHost, "ua", ""))

		f.reload(t, hotReloadBaseConfig+"api_domains:\n  "+apiDomainHost+": true\n")

		assert.Equal(t, APIDomainChallengeSkipped, f.decide("192.0.2.40", apiDomainHost, "ua", ""))
	})

	t.Run("challenge commands for the domain are dropped on arrival, blocks are not", func(t *testing.T) {
		config := apiTestConfig("")
		lists := NewDynamicDecisionLists()
		for _, name := range []string{"challenge_ip", "challenge_session", "challenge_ua", "challenge_all",
			"challenge_subnet", "altcha_challenge_ip", "altcha_challenge_all"} {
			handleCommand(config, commandMessage{Name: name, Value: "192.0.2.1", Host: apiDomainHost,
				SessionId: "s", UA: "ua"}, lists)
		}
		handleCommand(config, commandMessage{Name: "challenge_subnet", Value: "192.0.2.0/24", Host: apiDomainHost}, lists)
		assertDecisionListsEmpty(t, lists)

		handleCommand(config, commandMessage{Name: "block_ip", Value: "192.0.2.1", Host: apiDomainHost, TTL: 60}, lists)
		_, ok := lists.CheckByHostIp("192.0.2.1", apiDomainHost)
		assert.True(t, ok)
	})
}

func assertTooManyRequestsJSON(t *testing.T, recorder *httptest.ResponseRecorder, decision string) {
	t.Helper()
	assert.Equal(t, 429, recorder.Code)
	assert.Contains(t, recorder.Header().Get("Content-Type"), "application/json")
	assert.Equal(t, decision, recorder.Header().Get("X-Banjax-Decision"))
	assert.Equal(t, "no-cache,no-store", recorder.Header().Get("Cache-Control"))
	var body TooManyRequestsResponse
	assert.Nil(t, json.Unmarshal(recorder.Body.Bytes(), &body))
	assert.Equal(t, "too_many_requests", body.Error)
	assert.NotEmpty(t, body.Message)
	assert.True(t, body.RetryAfter >= 1 && body.RetryAfter <= 60, body.RetryAfter)
	assert.Equal(t, strconv.Itoa(body.RetryAfter), recorder.Header().Get("Retry-After"))
}

func TestAPIPathBudgetForEveryChallengeSource(t *testing.T) {
	for _, source := range challengeSources() {
		if source.hostWide {
			continue
		}
		t.Run(source.name, func(t *testing.T) {
			h := newSourceHarness(t, source, apiMixedHost, "too_many_403_ban_to_iptables_ban: true\ntoo_many_403_ban_threshold: 1\ntoo_many_403_ban_interval_seconds: 60\n")
			for i := 0; i < 3; i++ {
				recorder, _, result := h.servePath(apiMixedHost, "/api/x", curlHeaders, apiSessionCookie)
				assert.Equal(t, 200, recorder.Code)
				assert.Equal(t, APIPathChallengeRateLimitPassed, result.DecisionListResult)
				assert.Equal(t, "APIPathChallengeRateLimitPassed", recorder.Header().Get("X-Banjax-Decision"))
			}
			for i := 0; i < 8; i++ {
				recorder, _, result := h.servePath(apiMixedHost, "/api/x", curlHeaders, apiSessionCookie)
				assertTooManyRequestsJSON(t, recorder, "APIPathChallengeRateLimited")
				assert.Equal(t, APIPathChallengeRateLimited, result.DecisionListResult)
			}
			assert.Equal(t, "", h.banner.bannedIp)
			assert.Equal(t, 0, h.failedStates.Len()+h.altchaFailedStates.Len(), "never counted as a failed challenge")

			recorder, _, _ := h.servePath(apiMixedHost, "/page", curlHeaders, apiSessionCookie)
			assertHTMLChallenge(t, recorder)
		})
	}
}

func TestAPIPathSkipsHostWideChallenges(t *testing.T) {
	for _, source := range challengeSources() {
		if !source.hostWide {
			continue
		}
		t.Run(source.name, func(t *testing.T) {
			h := newSourceHarness(t, source, apiMixedHost, "")
			for i := 0; i < 10; i++ {
				recorder, _, result := h.servePath(apiMixedHost, "/api/x", curlHeaders)
				assert.Equal(t, 200, recorder.Code)
				assert.Equal(t, "APIPathChallengeSkipped", recorder.Header().Get("X-Banjax-Decision"))
				assert.Equal(t, APIPathChallengeSkipped, result.DecisionListResult)
				for _, cookie := range recorder.Result().Cookies() {
					assert.NotEqual(t, ChallengeCookieName, cookie.Name)
					assert.NotEqual(t, AltChaCookieName, cookie.Name)
				}
			}
			_, windows := h.decisionLists.MetricsRateLimits()
			assert.Equal(t, 0, windows)

			recorder, _, _ := h.servePath(apiMixedHost, "/page", curlHeaders)
			assertHTMLChallenge(t, recorder)
		})
	}
}

// preflights, API domains and host-wide challenges on an API path are skipped before the path
// exceptions, so no exception grants early and a later block still applies
func TestSkippedChallengeComesBeforePathExceptions(t *testing.T) {
	exceptions := "sha_inv_path_exceptions:\n  mixed.test:\n    - /page\n    - /api/x\n  api.test:\n    - /page\n"
	requests := []struct {
		name, host, path, method string
		headers                  map[string]string
		skipped                  DecisionListResult
	}{
		{"preflight", apiMixedHost, "/page", http.MethodOptions, preflightHeaders, CORSPreflightException},
		{"API domain", apiDomainHost, "/page", http.MethodGet, curlHeaders, APIDomainChallengeSkipped},
		{"api path", apiMixedHost, "/api/x", http.MethodGet, curlHeaders, APIPathChallengeSkipped},
	}
	harness := func(t *testing.T, host string, blocked bool) *xhrHarness {
		h := newXHRHarness(t, apiTestConfig(exceptions))
		h.decisionLists.UpdateByHost(h.config, host, time.Now().Add(time.Hour), Challenge, true, AltChaOptions{})
		if blocked {
			h.decisionLists.UpdateByHostIp(h.config, xhrTestIp, host, time.Now().Add(time.Hour), NginxBlock, true, AltChaOptions{})
		}
		return h
	}
	for _, request := range requests {
		t.Run(request.name, func(t *testing.T) {
			recorder, _, result := harness(t, request.host, true).serveFrom(xhrTestIp, request.method, request.host, request.path, request.headers)
			assert.Equal(t, 403, recorder.Code)
			assert.Equal(t, ExpiringBlock, result.DecisionListResult)

			recorder, _, result = harness(t, request.host, false).serveFrom(xhrTestIp, request.method, request.host, request.path, request.headers)
			assert.Equal(t, 200, recorder.Code)
			assert.Equal(t, request.skipped, result.DecisionListResult)
		})
	}
	t.Run("a page request is granted by the exception, before the block", func(t *testing.T) {
		_, _, result := harness(t, apiMixedHost, true).servePath(apiMixedHost, "/page", curlHeaders)
		assert.Equal(t, PerSiteShaInvPathException, result.DecisionListResult)
	})
}

func TestAPIPathMatching(t *testing.T) {
	tests := []struct {
		name  string
		rules []string
		path  string
		isAPI bool
	}{
		{"the entry itself", []string{"/api"}, "/api", true},
		{"below the entry with a query", []string{"/api"}, "/api/x?y=1", true},
		{"a percent-encoded spelling", []string{"/api"}, "/%61pi/x", true},
		{"a longer name sharing the prefix", []string{"/api"}, "/apix", false},
		{"dot-dot out of the entry", []string{"/api"}, "/api/../admin", false},
		{"an encoded slash has no canonical form", []string{"/api"}, "/api%2F../x", false},
		{"slash matches every path", []string{"/"}, "/anything", true},
		{"slash matches a path with no canonical form", []string{"/"}, "/a%2Fb", true},
		{"a rejected entry matches nothing", []string{"/api?x"}, "/api", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := apiTestConfig("")
			config.APIPaths = map[string][]string{apiMixedHost: tt.rules}
			h := newXHRHarness(t, config)
			h.decisionLists.Update(config, xhrTestIp, time.Now().Add(time.Hour), Challenge, true, apiMixedHost, AltChaOptions{})
			recorder, _, result := h.servePath(apiMixedHost, tt.path, curlHeaders)
			if tt.isAPI {
				assert.Equal(t, APIPathChallengeRateLimitPassed, result.DecisionListResult)
			} else {
				assertHTMLChallenge(t, recorder)
			}
		})
	}
}

func TestAPIPathBudgetExemptions(t *testing.T) {
	sitewide := "sitewide_sha_inv_list:\n  mixed.test: block\n"
	own := "global_decision_lists:\n  challenge:\n    - 1.2.3.4\n"
	ownAltCha := "global_decision_lists:\n  altcha_challenge:\n    - 1.2.3.4\n"
	windows := func(h *xhrHarness) int {
		_, n := h.decisionLists.MetricsRateLimits()
		return n
	}
	spend := func(t *testing.T, h *xhrHarness, cookies ...*http.Cookie) {
		t.Helper()
		for i := 0; i < 10; i++ {
			recorder, _, _ := h.servePath(apiMixedHost, "/api/x", fetchHeaders, cookies...)
			assert.Equal(t, 200, recorder.Code)
		}
	}
	shaCookie := func() *http.Cookie {
		return &http.Cookie{Name: ChallengeCookieName, Value: SolveChallengeForTesting(NewChallengeCookie("secret", 3600, xhrTestIp))}
	}
	altchaCookie := func(t *testing.T, config *Config) *http.Cookie {
		challenge, err := CreateAltChaChallenge(config, xhrTestIp, 0)
		require.NoError(t, err)
		return &http.Cookie{Name: AltChaCookieName, Value: solveAltChaToCookie(t, challenge)}
	}

	t.Run("a valid sha-inv cookie passes without using the budget", func(t *testing.T) {
		h := newXHRHarness(t, apiTestConfig(own))
		spend(t, h, shaCookie())
		assert.Equal(t, 0, windows(h))
	})

	t.Run("a valid AltCha cookie passes both kinds without using the budget", func(t *testing.T) {
		for _, list := range []string{ownAltCha, own} {
			config := apiTestConfig(list)
			h := newXHRHarness(t, config)
			spend(t, h, altchaCookie(t, config))
			assert.Equal(t, 0, windows(h), list)
		}
	})

	t.Run("an AltCha cookie older than force-new is on the budget", func(t *testing.T) {
		config := apiTestConfig("")
		h := newXHRHarness(t, config)
		cookie := altchaCookie(t, config)
		h.decisionLists.Update(config, xhrTestIp, time.Now().Add(time.Hour), AltChaChallenge, true, apiMixedHost,
			AltChaOptions{NotBefore: time.Now().Add(time.Minute).UnixMilli()})
		_, _, result := h.servePath(apiMixedHost, "/api/x", fetchHeaders, cookie)
		assert.Equal(t, APIPathChallengeRateLimitPassed, result.DecisionListResult)
	})

	t.Run("a cookie for a later, weaker challenge does not pay for the one owed", func(t *testing.T) {
		h := newXHRHarness(t, apiTestConfig(ownAltCha+"global_user_agent_decision_lists:\n  challenge:\n    - ua\n"))
		_, _, result := h.servePath(apiMixedHost, "/api/x", fetchHeaders, shaCookie())
		assert.Equal(t, APIPathChallengeRateLimitPassed, result.DecisionListResult)
		assert.Equal(t, 1, windows(h))
	})

	t.Run("a later AltCha challenge does not undo force-new", func(t *testing.T) {
		config := apiTestConfig("")
		h := newXHRHarness(t, config)
		h.decisionLists.UpdateByUA(config, "ua", time.Now().Add(time.Hour), AltChaChallenge, true, apiMixedHost,
			AltChaOptions{NotBefore: time.Now().Add(time.Minute).UnixMilli()})
		h.decisionLists.Update(config, xhrTestIp, time.Now().Add(time.Hour), AltChaChallenge, true, apiMixedHost, AltChaOptions{})
		_, _, result := h.servePath(apiMixedHost, "/api/x", fetchHeaders, altchaCookie(t, config))
		assert.Equal(t, APIPathChallengeRateLimitPassed, result.DecisionListResult)
	})

	t.Run("an invalid cookie is on the budget", func(t *testing.T) {
		h := newXHRHarness(t, apiTestConfig(own))
		var recorder *httptest.ResponseRecorder
		for i := 0; i < 4; i++ {
			recorder, _, _ = h.servePath(apiMixedHost, "/api/x", curlHeaders, &http.Cookie{Name: ChallengeCookieName, Value: "Zm9yZ2Vk"})
		}
		assertTooManyRequestsJSON(t, recorder, "APIPathChallengeRateLimited")
	})

	t.Run("the 429 is readable by the requested host's own pages", func(t *testing.T) {
		h := newXHRHarness(t, apiTestConfig(own))
		var recorder *httptest.ResponseRecorder
		for i := 0; i < 4; i++ {
			recorder, _, _ = h.servePath(apiMixedHost, "/api/x", withHeader(fetchHeaders, "Origin", "https://mixed.test"))
		}
		assert.Equal(t, "https://mixed.test", recorder.Header().Get("Access-Control-Allow-Origin"))
	})

	t.Run("a skipped host-wide challenge does not hide a block", func(t *testing.T) {
		h := newXHRHarness(t, apiTestConfig(""))
		h.decisionLists.UpdateByHost(h.config, apiMixedHost, time.Now().Add(time.Hour), Challenge, true, AltChaOptions{})
		h.decisionLists.Update(h.config, xhrTestIp, time.Now().Add(time.Hour), NginxBlock, true, apiMixedHost, AltChaOptions{})
		recorder, _, _ := h.servePath(apiMixedHost, "/api/x", curlHeaders)
		assert.Equal(t, 403, recorder.Code)
	})

	t.Run("a protected ip is never limited", func(t *testing.T) {
		h := newXHRHarness(t, withProtectedIPs(t, apiTestConfig(own+sitewide), xhrTestIp))
		for i := 0; i < 10; i++ {
			recorder, _, result := h.servePath(apiMixedHost, "/api/x", curlHeaders)
			assert.Equal(t, 200, recorder.Code)
			assert.Equal(t, ProtectedIPException, result.DecisionListResult)
		}
		assert.Equal(t, 0, windows(h))
	})

	t.Run("a sha-inv path exception uses no budget", func(t *testing.T) {
		h := newXHRHarness(t, apiTestConfig("sha_inv_path_exceptions:\n  mixed.test:\n    - /api/x\n"))
		h.decisionLists.Update(h.config, xhrTestIp, time.Now().Add(time.Hour), Challenge, true, apiMixedHost, AltChaOptions{})
		spend(t, h)
		assert.Equal(t, 0, windows(h))
	})

	t.Run("a path exempt from a later challenge stays on the budget for an earlier one", func(t *testing.T) {
		exceptions := "password_protected_path_exceptions:\n  mixed.test:\n    - api/x\nsha_inv_path_exceptions:\n  mixed.test:\n    - /api/x\n"
		for name, tc := range map[string]struct {
			yaml     string
			expiring Decision
		}{
			"static list then expiring sha-inv": {"global_decision_lists:\n  challenge:\n    - 1.2.3.4\n", Challenge},
			"static list then expiring altcha":  {"global_decision_lists:\n  challenge:\n    - 1.2.3.4\n", AltChaChallenge},
			"static list then sitewide sha-inv": {"global_decision_lists:\n  challenge:\n    - 1.2.3.4\nsitewide_sha_inv_list:\n  mixed.test: block\n", 0},
			"static list then sitewide altcha":  {"global_decision_lists:\n  challenge:\n    - 1.2.3.4\nsitewide_altcha_list:\n  mixed.test: block\n", 0},
		} {
			h := newXHRHarness(t, apiTestConfig(exceptions+tc.yaml))
			if tc.expiring != 0 {
				h.decisionLists.Update(h.config, xhrTestIp, time.Now().Add(time.Hour), tc.expiring, true, apiMixedHost, AltChaOptions{})
			}
			_, _, result := h.servePath(apiMixedHost, "/api/x", curlHeaders)
			assert.Equal(t, APIPathChallengeRateLimitPassed, result.DecisionListResult, name)
		}
	})

	t.Run("a baskerville challenge on a baskerville-disabled host uses no budget", func(t *testing.T) {
		h := newXHRHarness(t, apiTestConfig("sites_to_disable_baskerville:\n  mixed.test: true\n"))
		h.decisionLists.UpdateByUA(h.config, "ua", time.Now().Add(time.Hour), Challenge, true, apiMixedHost, AltChaOptions{})
		h.decisionLists.Update(h.config, xhrTestIp, time.Now().Add(time.Hour), AltChaChallenge, true, apiMixedHost, AltChaOptions{})
		spend(t, h)
		assert.Equal(t, 0, windows(h))
	})

	t.Run("a challenge naming the client is on the budget under a sitewide list too", func(t *testing.T) {
		h := newXHRHarness(t, apiTestConfig(sitewide))
		h.decisionLists.Update(h.config, xhrTestIp, time.Now().Add(time.Hour), Challenge, true, apiMixedHost, AltChaOptions{})
		for i := 0; i < 3; i++ {
			_, _, result := h.servePath(apiMixedHost, "/api/x", curlHeaders)
			assert.Equal(t, APIPathChallengeRateLimitPassed, result.DecisionListResult)
		}
		recorder, _, _ := h.servePath(apiMixedHost, "/api/x", curlHeaders)
		assertTooManyRequestsJSON(t, recorder, "APIPathChallengeRateLimited")
	})

	t.Run("rate_limit_ip still limits under challenge_all", func(t *testing.T) {
		h := newXHRHarness(t, apiTestConfig(""))
		sendRateLimit(h, apiMixedHost, 4)
		h.decisionLists.UpdateByHost(h.config, apiMixedHost, time.Now().Add(time.Hour), Challenge, true, AltChaOptions{})
		for i := 0; i < 4; i++ {
			_, _, result := h.servePath(apiMixedHost, "/api/x", curlHeaders)
			assert.Equal(t, APIPathChallengeSkipped, result.DecisionListResult)
		}
		recorder, _, _ := h.servePath(apiMixedHost, "/api/x", curlHeaders)
		assertTooManyRequestsJSON(t, recorder, "ExpiringRateLimited")
	})

	t.Run("IPv6 neighbors in one /64 share a budget", func(t *testing.T) {
		h := newXHRHarness(t, apiTestConfig("global_user_agent_decision_lists:\n  challenge:\n    - ua\n"))
		serve := func(ip string) int {
			recorder, _, _ := h.serveFrom(ip, http.MethodGet, apiMixedHost, "/api/x", curlHeaders)
			return recorder.Code
		}
		for _, ip := range []string{"2001:db8:0:1::1", "2001:db8:0:1::2", "2001:db8:0:1::3"} {
			assert.Equal(t, 200, serve(ip))
		}
		assert.Equal(t, 429, serve("2001:db8:0:1:ffff::4"))
		assert.Equal(t, 200, serve("2001:db8:0:2::1"))
	})
}

func TestAPITrafficNeverIptablesBanned(t *testing.T) {
	regexYaml := `
per_site_regexes_with_rates:
  api.test:
    - {rule: ban, regex: .*ban.*, decision: iptables_block, hits_per_interval: 0, interval: 1}
    - {rule: ch, regex: .*ch.*, decision: challenge, hits_per_interval: 0, interval: 1}
    - {rule: altcha, regex: .*alt.*, decision: altcha_challenge, hits_per_interval: 0, interval: 1}
  mixed.test:
    - {rule: ban, regex: .*ban.*, decision: iptables_block, hits_per_interval: 0, interval: 1}
    - {rule: ch, regex: .*ch.*, decision: challenge, hits_per_interval: 0, interval: 1}
`
	consume := func(t *testing.T, config *Config, host string, path string) (*DynamicDecisionLists, *ipsetRecordingBanner) {
		t.Helper()
		config.StandaloneTesting = true // no real iptables
		lists, err := NewStaticDecisionLists(config)
		require.NoError(t, err)
		dynamic := NewDynamicDecisionLists()
		ipsets := &ipsetRecordingBanner{}
		banner := apiRegexBanner{newStandaloneBanner(dynamic), ipsets}
		consumeLine(logLine("192.0.2.5", host, path), NewRegexRateLimitStates(), banner, config, lists)
		return dynamic, ipsets
	}

	t.Run("a regex rule on an API domain is stored for that host only", func(t *testing.T) {
		for path, want := range map[string]Decision{"/ban": NginxBlock, "/ch": TooManyRequests, "/alt": TooManyRequests} {
			dynamic, ipsets := consume(t, apiTestConfig(regexYaml), apiDomainHost, path)
			stored, ok := dynamic.CheckRegexByHostIp("192.0.2.5", apiDomainHost)
			assert.True(t, ok, path)
			assert.Equal(t, want, stored.Decision, path)
			_, everywhere := dynamic.Check("", "192.0.2.5")
			assert.False(t, everywhere, path)
			assert.Equal(t, want, ipsets.regexBanDecision, "the ban log names what was applied")
			if want == TooManyRequests {
				assert.Equal(t, 1, dynamic.MetricsTooManyRequests())
			}
		}
	})

	t.Run("an iptables rule on an api path is an nginx block", func(t *testing.T) {
		dynamic, ipsets := consume(t, apiTestConfig(regexYaml), apiMixedHost, "/api/ban")
		stored, ok := dynamic.Check("", "192.0.2.5")
		assert.True(t, ok)
		assert.Equal(t, NginxBlock, stored.Decision)
		assert.Equal(t, NginxBlock, ipsets.regexBanDecision)
	})

	t.Run("a challenge rule on an api path stays a challenge", func(t *testing.T) {
		dynamic, _ := consume(t, apiTestConfig(regexYaml), apiMixedHost, "/api/ch")
		stored, _ := dynamic.Check("", "192.0.2.5")
		assert.Equal(t, Challenge, stored.Decision)
	})

	t.Run("an iptables rule on a page of the same site still bans", func(t *testing.T) {
		dynamic, _ := consume(t, apiTestConfig(regexYaml), apiMixedHost, "/page/ban")
		stored, _ := dynamic.Check("", "192.0.2.5")
		assert.Equal(t, IptablesBlock, stored.Decision)
	})

	t.Run("an api path is recognised in the log line with its decoded characters", func(t *testing.T) {
		for path, want := range map[string]Decision{
			"/api/my ban":           NginxBlock,
			"/api/100% ban":         NginxBlock,
			"/apix/my ban":          IptablesBlock,
			"/ban HTTP/1.1 /api/ok": IptablesBlock,
		} {
			dynamic, _ := consume(t, apiTestConfig(regexYaml), apiMixedHost, path)
			stored, _ := dynamic.Check("", "192.0.2.5")
			assert.Equal(t, want, stored.Decision, path)
		}
	})

	t.Run("nginx's log escapes are undone once before matching api_paths", func(t *testing.T) {
		for path, want := range map[string]Decision{
			`/caf\xC3\xA9/ban`: NginxBlock,
			`/caf\xC3\xA8/ban`: IptablesBlock,
			`/caf\xc3\xa9/ban`: IptablesBlock, // nginx never writes lowercase
			`/\x5Cx61pi/ban`:   IptablesBlock, // the text \x61pi, not api
		} {
			config := apiTestConfig(regexYaml)
			config.APIPaths = map[string][]string{apiMixedHost: {"/api", "/café"}}
			dynamic, _ := consume(t, config, apiMixedHost, path)
			stored, _ := dynamic.Check("", "192.0.2.5")
			assert.Equal(t, want, stored.Decision, path)
		}
	})

	t.Run("API hits do not count toward a page's iptables rule", func(t *testing.T) {
		rules := "regexes_with_rates:\n  - {rule: flood, regex: .*, decision: iptables_block, hits_per_interval: 3, interval: 60}\n"
		for _, tc := range []struct{ host, path string }{{apiDomainHost, "/v1"}, {apiMixedHost, "/api/x"}} {
			config := apiTestConfig(rules)
			config.StandaloneTesting = true
			static, err := NewStaticDecisionLists(config)
			require.NoError(t, err)
			dynamic := NewDynamicDecisionLists()
			banner := apiRegexBanner{newStandaloneBanner(dynamic), &ipsetRecordingBanner{}}
			states := NewRegexRateLimitStates()
			hit := func(host string, path string, times int) {
				for i := 0; i < times; i++ {
					consumeLine(logLine("192.0.2.5", host, path), states, banner, config, static)
				}
			}
			hit(tc.host, tc.path, 3)
			hit(apiMixedHost, "/page", 3)
			assertDecisionListsEmpty(t, dynamic)
			hit(apiMixedHost, "/page", 1)
			stored, _ := dynamic.Check("", "192.0.2.5")
			assert.Equal(t, IptablesBlock, stored.Decision, "pages alone still trip it")
		}
	})

	t.Run("a regex block and a kafka block on an API domain are stored apart", func(t *testing.T) {
		decide := func(h *xhrHarness) DecisionListResult {
			_, _, result := h.servePath(apiDomainHost, "/v1", curlHeaders)
			return result.DecisionListResult
		}
		short, long := time.Now().Add(100*time.Millisecond), time.Now().Add(time.Hour)

		h := newXHRHarness(t, apiTestConfig(""))
		h.decisionLists.UpdateByHostIp(h.config, xhrTestIp, apiDomainHost, short, NginxBlock, false, AltChaOptions{})
		assert.Equal(t, ExpiringBlock, decide(h))
		h.decisionLists.UpdateByHostIp(h.config, xhrTestIp, apiDomainHost, long, NginxBlock, true, AltChaOptions{})
		time.Sleep(150 * time.Millisecond)
		assert.Equal(t, ExpiringBlock, decide(h), "the kafka block outlives the regex one")

		h = newXHRHarness(t, apiTestConfig("sites_to_disable_baskerville:\n  api.test: true\n"))
		h.decisionLists.UpdateByHostIp(h.config, xhrTestIp, apiDomainHost, long, NginxBlock, true, AltChaOptions{})
		assert.Equal(t, NoMention, decide(h))
		h.decisionLists.UpdateByHostIp(h.config, xhrTestIp, apiDomainHost, long, NginxBlock, false, AltChaOptions{})
		assert.Equal(t, ExpiringBlock, decide(h), "a skipped kafka block does not hide the regex one")
	})

	t.Run("a protected ip is not stored on an API domain", func(t *testing.T) {
		dynamic, _ := consume(t, withProtectedIPs(t, apiTestConfig(regexYaml), "192.0.2.5"), apiDomainHost, "/ban")
		assertDecisionListsEmpty(t, dynamic)
	})

	t.Run("failed passwords on an API domain or path get an nginx block", func(t *testing.T) {
		for _, tc := range []struct {
			host, path string
			want       Decision
		}{
			{apiDomainHost, "/admin", NginxBlock},
			{apiMixedHost, "/api/admin", NginxBlock},
			{apiMixedHost, "/admin", IptablesBlock},
		} {
			h := newXHRHarness(t, apiTestConfig(`
password_protected_paths:
  api.test: [admin]
  mixed.test: [admin, api/admin]
password_hashes:
  api.test: 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8
  mixed.test: 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8
`))
			for i := 0; i < 4; i++ {
				h.servePath(tc.host, tc.path, curlHeaders)
			}
			assert.Equal(t, tc.want, h.banner.bannedDecision, tc.host+tc.path)
		}
	})

	t.Run("403s are only counted for pages", func(t *testing.T) {
		for _, tc := range []struct {
			name, host, path, method string
			headers                  map[string]string
			banned                   bool
		}{
			{"API domain", apiDomainHost, "/x", http.MethodGet, curlHeaders, false},
			{"api path", apiMixedHost, "/api/x", http.MethodGet, curlHeaders, false},
			{"subresource", apiMixedHost, "/x", http.MethodGet, fetchHeaders, false},
			{"preflight", apiMixedHost, "/x", http.MethodOptions, preflightHeaders, false},
			{"page", apiMixedHost, "/x", http.MethodGet, curlHeaders, true},
		} {
			h := newXHRHarness(t, apiTestConfig("too_many_403_ban_to_iptables_ban: true\ntoo_many_403_ban_threshold: 2\ntoo_many_403_ban_interval_seconds: 60\nglobal_decision_lists:\n  nginx_block:\n    - 1.2.3.4\n"))
			for i := 0; i < 5; i++ {
				recorder, _, _ := h.serveFrom(xhrTestIp, tc.method, tc.host, tc.path, tc.headers)
				assert.Equal(t, 403, recorder.Code)
			}
			assert.Equal(t, tc.banned, h.banner.bannedDecision == IptablesBlock, tc.name)
		}
	})
}

// the production Banner for what gets stored, with the ipset and the regex ban log recorded
type apiRegexBanner struct {
	Banner
	recorder *ipsetRecordingBanner
}

func (b apiRegexBanner) LogRegexBan(config *Config, logTime time.Time, ip string, ruleName string, logLine string, decision Decision) {
	b.recorder.LogRegexBan(config, logTime, ip, ruleName, logLine, decision)
}

func TestRateLimitConfigLoad(t *testing.T) {
	loadYaml := func(t *testing.T, extra string) (*Config, error) {
		t.Helper()
		for _, name := range []string{"KAFKA_BROKERS", "KAFKA_COMMAND_TOPIC", "KAFKA_SASL_MECHANISM", "KAFKA_SASL_USERNAME", "KAFKA_SASL_PASSWORD", "DISABLE_KAFKA"} {
			t.Setenv(name, "")
		}
		path := filepath.Join(t.TempDir(), "banjax-config.yaml")
		require.NoError(t, os.WriteFile(path, []byte(hotReloadBaseConfig+extra), 0o600))
		return load(path, 0, true, false)
	}

	t.Run("unset and negative caps default to 30 and 600", func(t *testing.T) {
		for _, extra := range []string{"", "rate_limit_min_requests_per_minute: -1\nrate_limit_max_requests_per_minute: -1\n"} {
			config, err := loadYaml(t, extra)
			require.NoError(t, err)
			assert.Equal(t, 30, config.RateLimitMinRequestsPerMinute)
			assert.Equal(t, 600, config.RateLimitMaxRequestsPerMinute)
		}
	})

	t.Run("min above max is rejected", func(t *testing.T) {
		_, err := loadYaml(t, "rate_limit_min_requests_per_minute: 700\n")
		assert.ErrorContains(t, err, "rate_limit_min_requests_per_minute")
	})

	t.Run("an api_paths entry with no canonical form is not fatal", func(t *testing.T) {
		config, err := loadYaml(t, "api_paths:\n  mixed.test: ['/a?b']\n")
		require.NoError(t, err)
		assert.False(t, config.IsAPIPath("mixed.test", "/a"))
	})
}
