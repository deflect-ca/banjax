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
	words := strings.SplitN(rest, " ", 4)
	if len(words) < 4 {
		return false
	}
	// nginx logs $uri, which is already decoded: it can hold spaces, and decoding it again
	// would misread a literal "%"
	uri, _, ok := strings.Cut(words[3], " HTTP/")
	if !ok {
		return false
	}
	uri, _, _ = strings.Cut(uri, "?")
	return c.matchesAPIPath(host, path.Clean("/"+uri), true)
}
