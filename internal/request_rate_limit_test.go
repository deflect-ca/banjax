// Copyright (c) 2026, eQualit.ie inc.
// All rights reserved.
//
// This source code is licensed under the BSD-style license found in the
// LICENSE file in the root directory of this source tree.

package internal

import (
	"errors"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gonetx/ipset"
	"github.com/stretchr/testify/assert"
)

func sendRateLimit(h *xhrHarness, host string, requestsPerMinute int64) {
	handleCommand(h.config, commandMessage{Name: "rate_limit_ip", Value: xhrTestIp, Host: host,
		RequestsPerMinute: &requestsPerMinute}, h.decisionLists)
}

// passes counts the requests let through before the first refusal
func passes(h *xhrHarness, host string) int {
	for i := 0; i < 50; i++ {
		recorder, _, _ := h.servePath(host, "/page", curlHeaders)
		if recorder.Code != 200 {
			return i
		}
	}
	return 50
}

func TestRateLimitIP(t *testing.T) {
	t.Run("a page client gets N requests then the HTML 429", func(t *testing.T) {
		h := newXHRHarness(t, apiTestConfig(""))
		sendRateLimit(h, apiPageHost, 4)
		assert.Equal(t, 4, passes(h, apiPageHost))
		recorder, _, result := h.servePath(apiPageHost, "/page", curlHeaders)
		assert.Equal(t, 429, recorder.Code)
		assert.Contains(t, recorder.Header().Get("Content-Type"), "text/html")
		assert.Equal(t, "ExpiringRateLimited", recorder.Header().Get("X-Banjax-Decision"))
		assert.Equal(t, ExpiringRateLimited, result.DecisionListResult)
		assert.NotEmpty(t, recorder.Header().Get("Retry-After"))
		assert.Equal(t, "", h.banner.bannedIp)
	})

	t.Run("an API domain client gets JSON", func(t *testing.T) {
		h := newXHRHarness(t, apiTestConfig(""))
		sendRateLimit(h, apiDomainHost, 3)
		assert.Equal(t, 3, passes(h, apiDomainHost))
		recorder, _, _ := h.servePath(apiDomainHost, "/page", curlHeaders)
		assertTooManyRequestsJSON(t, recorder, "ExpiringRateLimited")
	})

	t.Run("Retry-After is the limit's expiry when that is sooner than the window", func(t *testing.T) {
		h := newXHRHarness(t, apiTestConfig(""))
		h.decisionLists.UpdateRateLimit(h.config, xhrTestIp, apiDomainHost, time.Now().Add(5*time.Second), 3)
		passes(h, apiDomainHost)
		recorder, _, _ := h.servePath(apiDomainHost, "/page", curlHeaders)
		seconds, err := strconv.Atoi(recorder.Header().Get("Retry-After"))
		assert.Nil(t, err)
		assert.True(t, seconds >= 1 && seconds <= 5, seconds)
	})

	t.Run("an expired limit no longer applies", func(t *testing.T) {
		h := newXHRHarness(t, apiTestConfig(""))
		h.decisionLists.UpdateRateLimit(h.config, xhrTestIp, apiPageHost, time.Now().Add(-time.Second), 3)
		assert.Equal(t, 50, passes(h, apiPageHost))
	})

	t.Run("the command ttl wins over expiring_decision_ttl_seconds", func(t *testing.T) {
		h := newXHRHarness(t, apiTestConfig(""))
		for ttl, want := range map[int]time.Duration{0: time.Hour, 5: 5 * time.Second} {
			rate := int64(3)
			handleCommand(h.config, commandMessage{Name: "rate_limit_ip", Value: xhrTestIp, Host: apiPageHost,
				RequestsPerMinute: &rate, TTL: ttl}, h.decisionLists)
			limit, ok := h.decisionLists.CheckRateLimit(xhrTestIp, apiPageHost)
			assert.True(t, ok)
			assert.WithinDuration(t, time.Now().Add(want), limit.expires, 2*time.Second)
		}
	})

	t.Run("the rate is clamped to the caps", func(t *testing.T) {
		for sent, want := range map[int64]int{1: 3, 4: 4, 100: 5, 0: 3, -7: 3} {
			h := newXHRHarness(t, apiTestConfig(""))
			sendRateLimit(h, apiPageHost, sent)
			assert.Equal(t, want, passes(h, apiPageHost), sent)
		}
	})

	t.Run("new caps after a reload apply to a stored limit", func(t *testing.T) {
		h := newXHRHarness(t, apiTestConfig(""))
		sendRateLimit(h, apiPageHost, 100)
		h.config = apiTestConfig("")
		h.config.RateLimitMaxRequestsPerMinute = 8
		assert.Equal(t, 8, passes(h, apiPageHost))
	})

	t.Run("the latest command loosens and tightens", func(t *testing.T) {
		h := newXHRHarness(t, apiTestConfig(""))
		sendRateLimit(h, apiPageHost, 3)
		assert.Equal(t, 3, passes(h, apiPageHost))
		sendRateLimit(h, apiPageHost, 5)
		assert.Equal(t, 2, passes(h, apiPageHost), "the window keeps its count")
		sendRateLimit(h, apiPageHost, 3)
		assert.Equal(t, 0, passes(h, apiPageHost))
	})

	t.Run("another host is unaffected", func(t *testing.T) {
		h := newXHRHarness(t, apiTestConfig(""))
		sendRateLimit(h, apiPageHost, 3)
		assert.Equal(t, 50, passes(h, "other.test"))
	})

	t.Run("bad commands are dropped", func(t *testing.T) {
		config := apiTestConfig("")
		lists := NewDynamicDecisionLists()
		rate := int64(3)
		for _, command := range []commandMessage{
			{Name: "rate_limit_ip", Value: xhrTestIp, Host: apiPageHost},
			{Name: "rate_limit_ip", Value: xhrTestIp, RequestsPerMinute: &rate},
			{Name: "rate_limit_ip", Value: "not-an-ip", Host: apiPageHost, RequestsPerMinute: &rate},
		} {
			handleCommand(config, command, lists)
		}
		stored, _ := lists.MetricsRateLimits()
		assert.Equal(t, 0, stored)
	})

	t.Run("under the limit a challenge still applies", func(t *testing.T) {
		h := newXHRHarness(t, apiTestConfig(""))
		sendRateLimit(h, apiPageHost, 5)
		h.decisionLists.Update(h.config, xhrTestIp, time.Now().Add(time.Hour), Challenge, true, apiPageHost, AltChaOptions{})
		recorder, _, result := h.servePath(apiPageHost, "/page", curlHeaders)
		assertHTMLChallenge(t, recorder)
		assert.Equal(t, ExpiringChallenge, result.DecisionListResult)
	})

	t.Run("under the limit a block still applies", func(t *testing.T) {
		h := newXHRHarness(t, apiTestConfig(""))
		sendRateLimit(h, apiPageHost, 5)
		h.decisionLists.Update(h.config, xhrTestIp, time.Now().Add(time.Hour), NginxBlock, true, apiPageHost, AltChaOptions{})
		recorder, _, _ := h.servePath(apiPageHost, "/page", curlHeaders)
		assert.Equal(t, 403, recorder.Code)
	})

	t.Run("an api path request counted by the limit is not counted again", func(t *testing.T) {
		h := newXHRHarness(t, apiTestConfig(""))
		sendRateLimit(h, apiMixedHost, 5)
		h.decisionLists.Update(h.config, xhrTestIp, time.Now().Add(time.Hour), Challenge, true, apiMixedHost, AltChaOptions{})
		for i := 0; i < 5; i++ {
			_, _, result := h.servePath(apiMixedHost, "/api/x", curlHeaders)
			assert.Equal(t, APIPathChallengeRateLimitPassed, result.DecisionListResult, i)
		}
		recorder, _, _ := h.servePath(apiMixedHost, "/api/x", curlHeaders)
		assertTooManyRequestsJSON(t, recorder, "ExpiringRateLimited")
	})

	for name, extra := range map[string]string{
		"an ip allowlisted on the site is exempt":    "per_site_decision_lists:\n  page.test:\n    allow:\n      - 1.2.3.4\n",
		"a globally allowlisted ip is exempt":        "global_decision_lists:\n  allow:\n    - 1.2.3.4\n",
		"a baskerville-disabled host is not limited": "sites_to_disable_baskerville:\n  page.test: true\n",
	} {
		t.Run(name, func(t *testing.T) {
			h := newXHRHarness(t, apiTestConfig(extra))
			// stored directly, as if the exemption arrived in a later reload
			h.decisionLists.UpdateRateLimit(h.config, xhrTestIp, apiPageHost, time.Now().Add(time.Hour), 3)
			assert.Equal(t, 50, passes(h, apiPageHost))
		})
	}

	t.Run("a protected ip is not stored", func(t *testing.T) {
		h := newXHRHarness(t, withProtectedIPs(t, apiTestConfig(""), xhrTestIp))
		sendRateLimit(h, apiPageHost, 3)
		stored, _ := h.decisionLists.MetricsRateLimits()
		assert.Equal(t, 0, stored)
	})

	t.Run("a limit stored before the ip was protected does not apply", func(t *testing.T) {
		h := newXHRHarness(t, apiTestConfig(""))
		sendRateLimit(h, apiPageHost, 3)
		withProtectedIPs(t, h.config, xhrTestIp)
		assert.Equal(t, 50, passes(h, apiPageHost))
		_, _, result := h.servePath(apiPageHost, "/page", curlHeaders)
		assert.Equal(t, ProtectedIPException, result.DecisionListResult)
	})
}

func TestRateLimitWindows(t *testing.T) {
	t.Run("a window lasts 60 seconds", func(t *testing.T) {
		lists := NewDynamicDecisionLists()
		start := time.Now()
		allowed, ends := lists.CountRequest("a", "h", 1, start)
		assert.True(t, allowed)
		assert.Equal(t, start.Add(time.Minute), ends)
		allowed, _ = lists.CountRequest("a", "h", 1, start.Add(59*time.Second))
		assert.False(t, allowed)
		allowed, _ = lists.CountRequest("a", "h", 1, start.Add(time.Minute))
		assert.True(t, allowed)
	})

	t.Run("a full table refuses only new clients of that host without a kafka limit", func(t *testing.T) {
		lists := NewDynamicDecisionLists()
		now := time.Now()
		for i := 0; i < maxRateLimitWindowsPerHost; i++ {
			lists.CountRequest(strconv.Itoa(i), "h", 2, now)
		}
		allowed, _ := lists.CountRequest("new", "h", 2, now)
		assert.False(t, allowed)
		allowed, _ = lists.CountRequest("0", "h", 2, now)
		assert.True(t, allowed)
		_, windows := lists.MetricsRateLimits()
		assert.Equal(t, maxRateLimitWindowsPerHost, windows)
		allowed, _ = lists.CountRequest("new", "other", 2, now)
		assert.True(t, allowed, "another host is unaffected")
		lists.UpdateRateLimit(&Config{}, "1.2.3.4", "h", now.Add(time.Hour), 2)
		allowed, _ = lists.CountRequest("1.2.3.4", "h", 2, now)
		assert.True(t, allowed, "a kafka limit keeps its rate")
	})

	t.Run("expired limits and old windows are swept", func(t *testing.T) {
		lists := NewDynamicDecisionLists()
		lists.UpdateRateLimit(&Config{}, "1.2.3.4", "old", time.Now().Add(-time.Second), 3)
		lists.UpdateRateLimit(&Config{}, "1.2.3.4", "live", time.Now().Add(time.Hour), 3)
		lists.CountRequest("a", "h", 1, time.Now().Add(-time.Minute))
		lists.CountRequest("b", "h", 1, time.Now())
		lists.removeExpired()
		limits, windows := lists.MetricsRateLimits()
		assert.Equal(t, 1, limits)
		assert.Equal(t, 1, windows)
	})
}

func TestRateLimitAdmin(t *testing.T) {
	limited := func(ip string) *DynamicDecisionLists {
		lists := NewDynamicDecisionLists()
		lists.UpdateRateLimit(&Config{}, ip, apiPageHost, time.Now().Add(time.Hour), 3)
		lists.CountRequest(ip, apiPageHost, 3, time.Now())
		lists.CountRequest(apiPathBudgetKey(ip), apiMixedHost, 3, time.Now())
		return lists
	}
	assertCleared := func(t *testing.T, lists *DynamicDecisionLists) {
		t.Helper()
		limits, windows := lists.MetricsRateLimits()
		assert.Equal(t, 0, limits)
		assert.Equal(t, 0, windows)
	}

	for _, ip := range []string{"1.2.3.4", "2001:db8::1"} {
		t.Run("unban clears the limit and windows of "+ip, func(t *testing.T) {
			lists := limited(ip)
			code, body := postUnban(t, newUnbanTestRouter(lists), url.Values{"ip": {ip}})
			assert.Equal(t, 200, code)
			assert.Equal(t, true, body["found_in_decision_list"])
			assert.Equal(t, "TooManyRequests", body["decision"])
			assertCleared(t, lists)
		})

		t.Run("unban clears "+ip+" when it only has an api_paths window", func(t *testing.T) {
			lists := NewDynamicDecisionLists()
			lists.CountRequest(apiPathBudgetKey(ip), apiMixedHost, 3, time.Now())
			code, body := postUnban(t, newUnbanTestRouter(lists), url.Values{"ip": {ip}})
			assert.Equal(t, 200, code)
			assert.Equal(t, false, body["found_in_decision_list"])
			assertCleared(t, lists)
		})

		t.Run("clear_rules clears the limit and windows of "+ip, func(t *testing.T) {
			lists := limited(ip)
			handleCommand(&Config{}, commandMessage{Name: "clear_rules", Value: ip}, lists)
			assertCleared(t, lists)
		})
	}

	t.Run("a rate limit does not hide an ipset ban from unban", func(t *testing.T) {
		gin.SetMode(gin.TestMode)
		lists := limited("1.2.3.4")
		banner := &ipsetBannedBanner{}
		holder := &ConfigHolder{}
		holder.config.Store(&Config{})
		router := gin.New()
		router.POST("/unban", unbanHandler(holder, lists, banner))

		code, _ := postUnban(t, router, url.Values{"ip": {"1.2.3.4"}})

		assert.Equal(t, 200, code)
		assert.Equal(t, []string{"1.2.3.4"}, banner.deleted)
		assertCleared(t, lists)
	})

	stored := func(lists *DynamicDecisionLists) *DynamicDecisionLists {
		lists.Update(&Config{}, "1.2.3.4", time.Now().Add(time.Hour), IptablesBlock, false, apiPageHost, AltChaOptions{})
		return lists
	}
	for name, lists := range map[string]*DynamicDecisionLists{
		"unban clears a stored iptables block whose ipset entry expired":               stored(NewDynamicDecisionLists()),
		"unban clears a stored iptables block and the limit, with no ipset entry left": stored(limited("1.2.3.4")),
	} {
		t.Run(name, func(t *testing.T) {
			code, body := postUnban(t, newUnbanTestRouter(lists), url.Values{"ip": {"1.2.3.4"}})
			assert.Equal(t, 200, code)
			assert.Equal(t, "IptablesBlock", body["decision"])
			_, ok := lists.Check("", "1.2.3.4")
			assert.False(t, ok)
			assertCleared(t, lists)
		})
	}

	t.Run("unban reports an ipset failure and keeps what is stored", func(t *testing.T) {
		gin.SetMode(gin.TestMode)
		lists := stored(limited("1.2.3.4"))
		holder := &ConfigHolder{}
		holder.config.Store(&Config{})
		router := gin.New()
		router.POST("/unban", unbanHandler(holder, lists, &ipsetFailingBanner{}))

		code, body := postUnban(t, router, url.Values{"ip": {"1.2.3.4"}})

		assert.Equal(t, 500, code)
		assert.Equal(t, false, body["unban"])
		_, ok := lists.Check("", "1.2.3.4")
		assert.True(t, ok)
		_, limitedStill := lists.CheckRateLimit("1.2.3.4", apiPageHost)
		assert.True(t, limitedStill)
	})

	t.Run("the ipset is only asked to remove IPv4", func(t *testing.T) {
		set := &recordingIPSet{}
		banner := Banner{IPSetInstance: set}
		assert.Nil(t, banner.IPSetDel("2001:db8::1"))
		assert.Nil(t, banner.IPSetDel("1.2.3.4"))
		assert.Equal(t, []string{"1.2.3.4"}, set.deleted)
	})

	t.Run("unban of an ip with nothing stored is still refused", func(t *testing.T) {
		code, body := postUnban(t, newUnbanTestRouter(NewDynamicDecisionLists()), url.Values{"ip": {"1.2.3.4"}})
		assert.Equal(t, 400, code)
		assert.Equal(t, "ip is not banned", body["error"])
	})

	t.Run("banned lists and the dump show the limit", func(t *testing.T) {
		lists := limited("1.2.3.4")
		entries := lists.CheckByDomain(apiPageHost)
		if assert.Len(t, entries, 1) {
			assert.Equal(t, "rate_limit", entries[0].Type)
			assert.Equal(t, "TooManyRequests", entries[0].Decision)
			assert.True(t, entries[0].FromBaskerville)
		}
		static, err := NewStaticDecisionLists(&Config{})
		assert.Nil(t, err)
		assert.Contains(t, FormatDecisionLists(static, lists), "1.2.3.4 page.test:\n\t3 requests per minute")
	})

	t.Run("Clear removes limits and windows", func(t *testing.T) {
		lists := limited("1.2.3.4")
		lists.Clear()
		assertCleared(t, lists)
	})
}

type ipsetBannedBanner struct{ ipsetRecordingBanner }

func (b *ipsetBannedBanner) IPSetTest(config *Config, ip string) bool { return true }

// as the production Banner when the ipset command fails: IPSetTest can only say false
type ipsetFailingBanner struct{ MockBanner }

func (b *ipsetFailingBanner) IPSetDel(ip string) error { return errors.New("ipset failed") }

type recordingIPSet struct {
	ipset.IPSet
	deleted []string
}

func (s *recordingIPSet) Del(entry string, options ...ipset.Option) error {
	s.deleted = append(s.deleted, entry)
	return nil
}
