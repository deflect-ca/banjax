// Copyright (c) 2026, eQualit.ie inc.
// All rights reserved.
//
// This source code is licensed under the BSD-style license found in the
// LICENSE file in the root directory of this source tree.

package internal

import (
	"path"
	"strings"
)

const (
	RateLimitDefaultMinRequestsPerMinute = 30
	RateLimitDefaultMaxRequestsPerMinute = 600
)

type TooManyRequestsResponse struct {
	Error      string `json:"error"`
	Message    string `json:"message"`
	RetryAfter int    `json:"retry_after"`
}

func (c *Config) IsAPIDomain(host string) bool {
	return c.APIDomains[host]
}

func (c *Config) IsAPIPath(host string, rawPath string) bool {
	if len(c.APIPaths[host]) == 0 {
		return false
	}
	canonical, hasCanonical := canonicalPath(rawPath)
	return c.matchesAPIPath(host, canonical, hasCanonical)
}

func (c *Config) matchesAPIPath(host string, canonical string, hasCanonical bool) bool {
	for _, entry := range c.APIPaths[host] {
		rule, ok := canonicalExceptionRule(entry)
		if !ok {
			continue
		}
		// "/" declares the whole host, so no spelling of a path may fall outside it
		if rule == "/" || (hasCanonical && isAtOrUnder(canonical, rule)) {
			return true
		}
	}
	return false
}

func (c *Config) IsAPIRequest(host string, rawPath string) bool {
	return c.IsAPIDomain(host) || c.IsAPIPath(host, rawPath)
}

func (c *Config) ClampRequestsPerMinute(requested int64) int {
	return int(min(max(requested, int64(c.RateLimitMinRequestsPerMinute)), int64(c.RateLimitMaxRequestsPerMinute)))
}

// rest is "GET host GET /path HTTP/1.1 ua"
func (c *Config) isAPIPathLogLine(host string, rest string) bool {
	if len(c.APIPaths[host]) == 0 {
		return false
	}
	words := strings.SplitN(rest, " ", 4)
	if len(words) < 4 {
		return false
	}
	// nginx logs $uri, which is already decoded: it can hold spaces, and decoding it again
	// would misread a literal "%". Only nginx's own log escaping is undone.
	uri, _, ok := strings.Cut(words[3], " HTTP/")
	if !ok {
		return false
	}
	uri, _, _ = strings.Cut(uri, "?")
	return c.matchesAPIPath(host, path.Clean("/"+unescapeNginxLog(uri)), true)
}

// nginx writes uppercase hex only, so anything else was in the path itself
func unescapeNginxLog(s string) string {
	if !strings.Contains(s, `\x`) {
		return s
	}
	const hexDigits = "0123456789ABCDEF"
	decoded := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) && s[i+1] == 'x' {
			high, low := strings.IndexByte(hexDigits, s[i+2]), strings.IndexByte(hexDigits, s[i+3])
			if high >= 0 && low >= 0 {
				decoded = append(decoded, byte(high<<4|low))
				i += 3
				continue
			}
		}
		decoded = append(decoded, s[i])
	}
	return string(decoded)
}
