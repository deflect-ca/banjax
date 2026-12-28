// Copyright (c) 2026, eQualit.ie inc.
// All rights reserved.
//
// This source code is licensed under the BSD-style license found in the
// LICENSE file in the root directory of this source tree.

package internal

import (
	"fmt"
	"log"
	"net/netip"
	"strings"
	"time"
)

const (
	rateLimitWindowDuration = time.Minute
	// per host, so that a flood of new clients on one site can't lock out another site's
	maxRateLimitWindowsPerHost = 200000
)

type requestRateLimit struct {
	requestsPerMinute int64 // as sent: clamped per request, so a reload applies to it
	expires           time.Time
}

type rateLimitWindow struct {
	start time.Time
	count int
}

type hostToRateLimitWindows map[string]map[string]rateLimitWindow

type ipHostToRateLimit map[ipHostKey]requestRateLimit

func (m ipHostToRateLimit) String() string {
	b := strings.Builder{}
	for key, limit := range m {
		b.WriteString(fmt.Sprintf("%v %v:\n\t%v requests per minute until %v\n",
			key.ip, key.host, limit.requestsPerMinute, limit.expires.Format("15:04:05")))
	}
	return b.String()
}

// apiPathBudgetKey is the ip, or its /64 for IPv6: a client owns the whole /64.
func apiPathBudgetKey(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return addr.String()
	}
	prefix, err := addr.Prefix(64)
	if err != nil {
		return ip
	}
	return prefix.String()
}

func (h *DynamicDecisionLists) UpdateRateLimit(
	config *Config,
	ip string,
	host string,
	expires time.Time,
	requestsPerMinute int64,
) {
	if config.IsProtectedIP(ip) {
		log.Println("UpdateRateLimit: not rate limiting protected ip", ip, host)
		return
	}

	h.mutex.Lock()
	defer h.mutex.Unlock()

	h.value.rateLimits[ipHostKey{ip: ip, host: host}] = requestRateLimit{requestsPerMinute, expires}
}

func (h *DynamicDecisionLists) CheckRateLimit(ip string, host string) (requestRateLimit, bool) {
	h.mutex.Lock()
	defer h.mutex.Unlock()

	key := ipHostKey{ip: ip, host: host}
	limit, ok := h.value.rateLimits[key]
	if ok && time.Now().After(limit.expires) {
		delete(h.value.rateLimits, key)
		return requestRateLimit{}, false
	}
	return limit, ok
}

func (h *DynamicDecisionLists) CountRequest(client string, host string, limit int, now time.Time) (allowed bool, windowEnds time.Time) {
	h.mutex.Lock()
	defer h.mutex.Unlock()

	windows := h.value.rateLimitWindows[host]
	window, ok := windows[client]
	if !ok && len(windows) >= maxRateLimitWindowsPerHost {
		// a kafka rate limit has its own bound, and its client must not lose its rate to the flood
		if _, limited := h.value.rateLimits[ipHostKey{ip: client, host: host}]; !limited {
			return false, now.Add(rateLimitWindowDuration)
		}
	}
	if !ok || now.Sub(window.start) >= rateLimitWindowDuration {
		window = rateLimitWindow{start: now}
	}
	allowed = window.count < limit
	if allowed {
		window.count++
	}
	if windows == nil {
		windows = make(map[string]rateLimitWindow)
		h.value.rateLimitWindows[host] = windows
	}
	windows[client] = window
	return allowed, window.start.Add(rateLimitWindowDuration)
}

func (h *DynamicDecisionLists) CheckAnyRateLimit(ip string) (ExpiringDecision, bool) {
	h.mutex.Lock()
	defer h.mutex.Unlock()

	for key, limit := range h.value.rateLimits {
		if key.ip == ip && !time.Now().After(limit.expires) {
			return ExpiringDecision{
				Decision:        TooManyRequests,
				Expires:         limit.expires,
				IpAddress:       ip,
				fromBaskerville: true,
				domain:          key.host,
			}, true
		}
	}
	return ExpiringDecision{}, false
}

func (h *DynamicDecisionLists) MetricsRateLimits() (lenExpiringRateLimits int, lenRateLimitWindows int) {
	h.mutex.Lock()
	defer h.mutex.Unlock()

	for _, windows := range h.value.rateLimitWindows {
		lenRateLimitWindows += len(windows)
	}
	return len(h.value.rateLimits), lenRateLimitWindows
}

func (h *DynamicDecisionLists) HasRateLimitWindow(ip string) bool {
	h.mutex.Lock()
	defer h.mutex.Unlock()

	budgetKey := apiPathBudgetKey(ip)
	for _, windows := range h.value.rateLimitWindows {
		if _, ok := windows[ip]; ok {
			return true
		}
		if _, ok := windows[budgetKey]; ok {
			return true
		}
	}
	return false
}

// callers hold h.mutex
func (h *DynamicDecisionLists) removeRateLimitsByIp(ip string) {
	budgetKey := apiPathBudgetKey(ip)
	for key := range h.value.rateLimits {
		if key.ip == ip {
			delete(h.value.rateLimits, key)
		}
	}
	for _, windows := range h.value.rateLimitWindows {
		delete(windows, ip)
		delete(windows, budgetKey)
	}
}

// callers hold h.mutex
func (h *DynamicDecisionLists) removeExpiredRateLimits(now time.Time) {
	for key, limit := range h.value.rateLimits {
		if now.After(limit.expires) {
			delete(h.value.rateLimits, key)
		}
	}
	for host, windows := range h.value.rateLimitWindows {
		for client, window := range windows {
			if now.Sub(window.start) >= rateLimitWindowDuration {
				delete(windows, client)
			}
		}
		if len(windows) == 0 {
			delete(h.value.rateLimitWindows, host)
		}
	}
}
