// Copyright (c) 2026, eQualit.ie inc.
// All rights reserved.
//
// This source code is licensed under the BSD-style license found in the
// LICENSE file in the root directory of this source tree.

//go:build integration

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"testing"
	"time"

	"github.com/deflect-ca/banjax/internal"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	apiOnlyHost = "api.example.test"
	mixedHost   = "mixed.example.test"
)

type trafficKind struct {
	name    string
	host    string
	path    string
	headers map[string]string
}

var (
	apiDomainTraffic = trafficKind{name: "host in api_domains", host: apiOnlyHost, path: "/v1/items"}
	apiPathTraffic   = trafficKind{name: "path in api_paths", host: mixedHost, path: "/api/items"}
	browserTraffic   = trafficKind{name: "browser background call elsewhere", host: mixedHost, path: "/items", headers: map[string]string{
		"Sec-Fetch-Mode": "cors",
		"Sec-Fetch-Dest": "empty",
		"Sec-Fetch-Site": "same-origin",
	}}
	pageTraffic = trafficKind{name: "page", host: mixedHost, path: "/items"}
)

type trafficAnswer struct {
	status   int
	decision string
	header   http.Header
	body     string
}

func (k trafficKind) send(t *testing.T, ip string, pathSuffix string, cookie string) trafficAnswer {
	t.Helper()
	headers := ClientIP(ip)
	headers.Set("Host", k.host)
	for name, value := range k.headers {
		headers.Set(name, value)
	}
	if cookie != "" {
		headers.Set("Cookie", internal.ChallengeCookieName+"="+cookie)
	}
	resp := httpRequest(&http.Client{}, TestResource{method: "GET", name: "/auth_request?path=" + k.path + pathSuffix, headers: headers}, t)
	require.NotNil(t, resp)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return trafficAnswer{resp.StatusCode, resp.Header.Get("X-Banjax-Decision"), resp.Header, string(body)}
}

// in the fixture's challenge subnet
func ownChallengeIP() string {
	return fmt.Sprintf("198.19.%d.%d", rand.Intn(256), rand.Intn(256))
}

// "" when ip has no expiring decision; IptablesBlock is what puts it in the ipset in production
func storedDecision(t *testing.T, ip string, host string) string {
	t.Helper()
	resp := httpRequest(&http.Client{}, TestResource{method: "GET", name: "/banned?domain=" + host}, t)
	require.NotNil(t, resp)
	defer resp.Body.Close()
	var banned struct {
		Entries []internal.BannedEntry `json:"entries"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&banned))
	for _, entry := range banned.Entries {
		if entry.IpOrSessionId == ip {
			return entry.Decision
		}
	}
	return ""
}

func assertErrorJSON(t *testing.T, answer trafficAnswer, want string) {
	t.Helper()
	var body struct {
		Error string `json:"error"`
	}
	assert.NoError(t, json.Unmarshal([]byte(answer.body), &body), answer.body)
	assert.Equal(t, want, body.Error)
}

func TestAPITrafficDecisions(t *testing.T) {
	defer reloadConfig(fixtureConfigTest, 1, t)
	reloadConfig(fixtureConfigTestAPITraffic, 1, t)
	httpTester(t, []TestResource{{"GET", "/info", 200, nil, []string{"2026-12-22"}}})

	// rate_limit_min_requests_per_minute, too_many_failed_challenges_threshold and
	// too_many_403_ban_threshold in the fixture
	const threshold = 3

	t.Run("challenge decision", func(t *testing.T) {
		t.Run(apiDomainTraffic.name+" ignores it", func(t *testing.T) {
			ip := randomIP()
			for i := 0; i < threshold+2; i++ {
				answer := apiDomainTraffic.send(t, ip, "", "")
				assert.Equal(t, 200, answer.status)
				assert.Equal(t, "APIDomainChallengeSkipped", answer.decision)
				assert.Equal(t, "@access_granted", answer.header.Get("X-Accel-Redirect"))
			}
			assert.Equal(t, "", storedDecision(t, ip, apiOnlyHost))
		})

		t.Run(apiPathTraffic.name+" skips the sitewide challenge", func(t *testing.T) {
			ip := randomIP()
			for i := 0; i < threshold+2; i++ {
				answer := apiPathTraffic.send(t, ip, "", "")
				assert.Equal(t, 200, answer.status)
				assert.Equal(t, "APIPathChallengeSkipped", answer.decision)
				assert.Equal(t, "@access_granted", answer.header.Get("X-Accel-Redirect"))
			}
			assert.Equal(t, "", storedDecision(t, ip, mixedHost))
		})

		t.Run(apiPathTraffic.name+" with a challenge of its own gets a request budget and then a JSON 429", func(t *testing.T) {
			ip := ownChallengeIP()
			for i := 0; i < threshold; i++ {
				answer := apiPathTraffic.send(t, ip, "", "")
				assert.Equal(t, 200, answer.status)
				assert.Equal(t, "APIPathChallengeRateLimitPassed", answer.decision)
			}
			for i := 0; i < threshold+2; i++ {
				answer := apiPathTraffic.send(t, ip, "", "")
				assert.Equal(t, 429, answer.status)
				assert.Equal(t, "APIPathChallengeRateLimited", answer.decision)
				assert.NotEmpty(t, answer.header.Get("Retry-After"))
				assertErrorJSON(t, answer, "too_many_requests")
			}
			assert.Equal(t, "", storedDecision(t, ip, mixedHost))
		})

		t.Run(browserTraffic.name+" gets a JSON 429 that is not a failed challenge", func(t *testing.T) {
			ip := randomIP()
			for i := 0; i < threshold+2; i++ {
				answer := browserTraffic.send(t, ip, "", "")
				assert.Equal(t, 429, answer.status)
				assert.Equal(t, "APIChallengeTooManyRequests", answer.decision)
				assertErrorJSON(t, answer, "challenge_required")
			}
			assert.Equal(t, "", storedDecision(t, ip, mixedHost))
		})

		t.Run(pageTraffic.name+" gets the challenge page and is banned for failing it", func(t *testing.T) {
			ip := randomIP()
			for i := 0; i < threshold; i++ {
				answer := pageTraffic.send(t, ip, "", "")
				assert.Equal(t, 429, answer.status)
				assert.Equal(t, "SiteWideChallenge", answer.decision)
				assert.Contains(t, answer.header.Get("Content-Type"), "text/html")
				assert.Contains(t, answer.header.Get("Set-Cookie"), internal.ChallengeCookieName)
			}
			assert.Equal(t, "", storedDecision(t, ip, mixedHost))
			assert.Equal(t, 403, pageTraffic.send(t, ip, "", "").status)
			assert.Equal(t, "IptablesBlock", storedDecision(t, ip, mixedHost))
		})

		for _, kind := range []trafficKind{apiPathTraffic, browserTraffic, pageTraffic} {
			t.Run(kind.name+" passes with a valid cookie", func(t *testing.T) {
				ip := randomIP()
				if kind.name == apiPathTraffic.name {
					ip = ownChallengeIP() // under the sitewide list alone it needs no cookie
				}
				cookie := internal.SolveChallengeForTesting(internal.NewChallengeCookie("secret", 14400, ip))
				for i := 0; i < threshold+2; i++ {
					assert.Equal(t, 200, kind.send(t, ip, "", cookie).status)
				}
			})
		}
	})

	t.Run("block decision", func(t *testing.T) {
		for _, tc := range []struct {
			kind   trafficKind
			stored string
		}{
			{apiDomainTraffic, ""},
			{apiPathTraffic, ""},
			{browserTraffic, ""},
			{pageTraffic, "IptablesBlock"},
		} {
			t.Run(tc.kind.name, func(t *testing.T) {
				// in the fixture's nginx_block subnet, fresh each run: a ban outlives the test
				ip := fmt.Sprintf("198.18.%d.%d", rand.Intn(256), rand.Intn(256))
				for i := 0; i < threshold+1; i++ {
					assert.Equal(t, "", storedDecision(t, ip, tc.kind.host), "before 403 number %d", i+1)
					answer := tc.kind.send(t, ip, "", "")
					assert.Equal(t, 403, answer.status)
					assert.Equal(t, "GlobalBlock", answer.decision)
				}
				assert.Equal(t, tc.stored, storedDecision(t, ip, tc.kind.host))
			})
		}
	})

	t.Run("iptables_block regex rule", func(t *testing.T) {
		for _, tc := range []struct {
			kind   trafficKind
			stored string
		}{
			{apiDomainTraffic, "NginxBlock"},
			{apiPathTraffic, "NginxBlock"},
			{browserTraffic, "IptablesBlock"},
			{pageTraffic, "IptablesBlock"},
		} {
			t.Run(tc.kind.name, func(t *testing.T) {
				ip := randomIP()
				tc.kind.send(t, ip, "/iptables-rule", "")
				// the log tailer applies the rule in the background
				for deadline := time.Now().Add(5 * time.Second); storedDecision(t, ip, tc.kind.host) == "" && time.Now().Before(deadline); {
					time.Sleep(50 * time.Millisecond)
				}
				assert.Equal(t, tc.stored, storedDecision(t, ip, tc.kind.host))
				answer := tc.kind.send(t, ip, "", "")
				assert.Equal(t, 403, answer.status)
				assert.Equal(t, "ExpiringBlock", answer.decision)
			})
		}
	})
}
