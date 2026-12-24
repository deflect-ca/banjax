// Copyright (c) 2026, eQualit.ie inc.
// All rights reserved.
//
// This source code is licensed under the BSD-style license found in the
// LICENSE file in the root directory of this source tree.

package internal

import (
	"net/http"
	"net/url"
	"sync/atomic"

	"github.com/gin-gonic/gin"
)

const xhrChallengeContextKey = "banjax_xhr_challenge"

// not the trigger: the HTML challenge is also a 429, so nginx logs need to tell them apart
const APIChallengeTooManyRequests = "APIChallengeTooManyRequests"

// xhrChallengeCounters count XHR challenges since banjax started (not reset on reload), for
// the metrics log. badCookie counts the ones that carried a challenge cookie that failed
// validation: a browser with a stale cookie, or a client guessing cookies without being
// counted toward the failed challenge ban.
var xhrChallengeCounters struct {
	total     atomic.Uint64
	badCookie atomic.Uint64
}

type XHRChallengeResponse struct {
	Error     string `json:"error"`     // always "challenge_required"
	Challenge string `json:"challenge"` // "sha_inv", "altcha" or "altcha_click": the challenge a navigation will get
	Message   string `json:"message"`
}

// No challenge cookie is set: overwriting it from a background call could break a
// challenge being solved in another tab.
func xhrChallenge(c *gin.Context, config *Config, challengeType string, badCookie bool) {
	xhrChallengeCounters.total.Add(1)
	if badCookie {
		xhrChallengeCounters.badCookie.Add(1)
	}
	c.Header("X-Banjax-Decision", APIChallengeTooManyRequests)
	c.Header("Cache-Control", "no-cache,no-store")
	allowRequestedHostOrigin(c)
	sessionCookieEndPoint(c, config)
	c.Set(xhrChallengeContextKey, true)
	c.JSON(http.StatusTooManyRequests, XHRChallengeResponse{
		Error:     "challenge_required",
		Challenge: challengeType,
		Message:   "This request needs a browser check. Reload the page to complete it.",
	})
	c.Abort()
}

// isXHRChallenge reports whether c was answered by xhrChallenge.
func isXHRChallenge(c *gin.Context) bool {
	return c.GetBool(xhrChallengeContextKey)
}

// allowRequestedHostOrigin lets a page on the requested host read the response from a
// credentialed CORS request: when the request's Origin is the requested host (any scheme
// or port), it is echoed back with Access-Control-Allow-Credentials. Any other origin,
// including subdomains, gets no CORS headers. A same-origin request sends no Origin on GET
// and needs none.
func allowRequestedHostOrigin(c *gin.Context) {
	c.Header("Vary", "Origin")
	origin := c.Request.Header.Get("Origin")
	if origin == "" {
		return
	}
	originURL, err := url.Parse(origin)
	if err != nil || (originURL.Scheme != "http" && originURL.Scheme != "https") {
		return
	}
	requestedHost := normalizeHost(c.Request.Header.Get("X-Requested-Host"))
	if requestedHost == "" || normalizeHost(originURL.Hostname()) != requestedHost {
		return
	}
	c.Header("Access-Control-Allow-Origin", origin)
	c.Header("Access-Control-Allow-Credentials", "true")
	c.Header("Access-Control-Expose-Headers", "X-Banjax-Decision")
}
