#!/usr/bin/env bash
# Copyright (c) 2026, eQualit.ie inc.
# All rights reserved.
#
# This source code is licensed under the BSD-style license found in the
# LICENSE file in the root directory of this source tree.

set -u -o pipefail

EDGE_URL="${EDGE_URL:-http://nginx}"
API_HOST="${API_HOST:-api-test.banjax}"
MIXED_HOST="${MIXED_HOST:-api-mixed-test.banjax}"
OTHER_HOST="${OTHER_HOST:-foo.test}"
MIN_REQUESTS_PER_MINUTE="${MIN_REQUESTS_PER_MINUTE:-30}"
REQUEST_GAP_SECONDS="${REQUEST_GAP_SECONDS:-0.5}"
FILTER="${1:-}"

CLIENT_IP="$(hostname -i | awk '{print $1}')"
NATIVE_UA="okhttp/4.12.0"
FETCH_HEADERS=(-H 'Sec-Fetch-Site: same-origin' -H 'Sec-Fetch-Mode: cors' -H 'Sec-Fetch-Dest: empty')

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

SUMMARY=""
FAILED=0
CASE_FAILED=0

# The gap keeps the runner under the dev config's "22 GET in 10 seconds" iptables rule.
request() {
    local host="$1" path="$2"
    shift 2
    sleep "$REQUEST_GAP_SECONDS"
    : >"$WORK/headers"
    : >"$WORK/body"
    CODE="$(curl -s -o "$WORK/body" -D "$WORK/headers" -w '%{http_code}' --max-time 4 \
        -A "$NATIVE_UA" -H "Host: $host" "$@" "$EDGE_URL$path")"
    DECISION="$(header X-Banjax-Decision)"
    RETRY_AFTER="$(header Retry-After)"
    CONTENT_TYPE="$(header Content-Type)"
    ERROR_FIELD="$(jq -r '.error // empty' <"$WORK/body" 2>/dev/null)"
}

header() {
    awk -v name="$1" 'BEGIN { IGNORECASE = 1 } tolower($1) == tolower(name) ":" { sub(/\r$/, ""); sub(/^[^:]*: */, ""); print; exit }' "$WORK/headers"
}

expect() {
    local what="$1" want="$2" got="$3"
    if [ "$want" != "$got" ]; then
        echo "    FAIL $what: want '$want', got '$got' (HTTP $CODE, decision '${DECISION:-none}')"
        CASE_FAILED=1
    fi
}

unban() {
    local attempt
    for attempt in 1 2 3; do
        if curl -s -o /dev/null --max-time 3 -H 'Host: banjax' --data-urlencode "ip=$CLIENT_IP" "$EDGE_URL/unban"; then
            return
        fi
        echo "    edge unreachable (iptables ban?), waiting for it to expire"
        sleep 12
    done
    echo "edge unreachable after 3 attempts" >&2
    exit 3
}

run_case() {
    local name="$1" about="$2" fn="$3"
    [[ "$name" == *"$FILTER"* ]] || return 0
    unban
    CASE_FAILED=0
    echo
    echo "$name: $about"
    "$fn"
    if [ "$CASE_FAILED" = 0 ]; then
        SUMMARY+="PASS  $name"$'\n'
    else
        SUMMARY+="FAIL  $name"$'\n'
        FAILED=1
    fi
}

api_domain_skips_challenge() {
    local i
    for i in 1 2 3 4 5 6; do
        request "$API_HOST" /hello
        expect "request $i status" 200 "$CODE"
        expect "request $i decision" APIDomainChallengeSkipped "$DECISION"
    done
}

api_domain_challenge_rule() {
    request "$API_HOST" /challenge-rule
    sleep 2
    request "$API_HOST" /hello
    expect "status after the rule" 429 "$CODE"
    expect "error field" too_many_requests "$ERROR_FIELD"
    expect "has Retry-After" yes "$([ -n "$RETRY_AFTER" ] && echo yes || echo no)"
    request "$OTHER_HOST" /hello
    expect "another site" 200 "$CODE"
}

api_domain_iptables_rule() {
    local i
    request "$API_HOST" /banme
    sleep 2
    for i in 1 2 3 4 5 6; do
        request "$API_HOST" /hello
        expect "request $i status (000 is an iptables ban)" 403 "$CODE"
    done
    request "$OTHER_HOST" /hello
    expect "another site" 200 "$CODE"
}

api_path_sitewide() {
    local i
    for i in 1 2 3 4 5 6; do
        request "$MIXED_HOST" /api/resources
        expect "request $i status" 200 "$CODE"
        expect "request $i decision" APIPathChallengeSkipped "$DECISION"
    done
}

# The global "challengeme" rule gives this client a challenge of its own, for
# expiring_decision_ttl_seconds: the budget has to be spent within that.
api_path_budget() {
    local i
    request "$MIXED_HOST" /api/challengeme
    sleep 2
    for ((i = 1; i <= MIN_REQUESTS_PER_MINUTE; i++)); do
        request "$MIXED_HOST" /api/resources
        expect "request $i status" 200 "$CODE"
        expect "request $i decision" APIPathChallengeRateLimitPassed "$DECISION"
    done
    request "$MIXED_HOST" /api/resources
    expect "request over the budget" 429 "$CODE"
    expect "decision over the budget" APIPathChallengeRateLimited "$DECISION"
    expect "error field" too_many_requests "$ERROR_FIELD"
    expect "has Retry-After" yes "$([ -n "$RETRY_AFTER" ] && echo yes || echo no)"
}

api_path_iptables_rule() {
    local i
    request "$MIXED_HOST" /api/iptables-rule
    sleep 2
    for i in 1 2 3 4 5 6; do
        request "$MIXED_HOST" /api/resources
        expect "request $i status (000 is an iptables ban)" 403 "$CODE"
    done
}

browser_call_not_banned() {
    local i
    for i in 1 2 3 4 5 6; do
        request "$MIXED_HOST" /hello "${FETCH_HEADERS[@]}"
        expect "request $i status" 429 "$CODE"
        expect "request $i error field" challenge_required "$ERROR_FIELD"
        expect "request $i decision" APIChallengeTooManyRequests "$DECISION"
    done
    request "$OTHER_HOST" /hello
    expect "another site, so not banned" 200 "$CODE"
}

page_still_banned() {
    local i
    request "$MIXED_HOST" /hello
    expect "first page status" 429 "$CODE"
    expect "first page decision" SiteWideChallenge "$DECISION"
    expect "first page is html" yes "$([[ "$CONTENT_TYPE" == text/html* ]] && echo yes || echo no)"
    for i in 2 3 4 5; do
        request "$MIXED_HOST" /hello
        [ "$CODE" = 429 ] || break
    done
    expect "stopped after too many failed challenges" yes "$([ "$CODE" = 403 ] || [ "$CODE" = 000 ] && echo yes || echo no)"
}

echo "edge $EDGE_URL, client $CLIENT_IP"
unban
request "$API_HOST" /hello
if [ "$DECISION" != APIDomainChallengeSkipped ]; then
    echo "$API_HOST is not configured as an API domain under a sitewide challenge (HTTP $CODE, decision '${DECISION:-none}')" >&2
    exit 2
fi
request "$MIXED_HOST" /hello
if [ "$CODE" != 429 ] || [ "$DECISION" != SiteWideChallenge ]; then
    echo "$MIXED_HOST is not under a sitewide challenge (HTTP $CODE, decision '${DECISION:-none}')" >&2
    exit 2
fi

run_case api-domain-skips-challenge "a native client on an API domain is never challenged" api_domain_skips_challenge
run_case api-domain-challenge-rule "a challenge regex rule becomes a 429, on that domain only" api_domain_challenge_rule
run_case api-domain-iptables-rule "an iptables regex rule becomes a 403, on that domain only" api_domain_iptables_rule
run_case api-path-sitewide "a sitewide challenge does not apply on an API path" api_path_sitewide
run_case api-path-budget "a challenged native client on an API path gets a budget, then 429" api_path_budget
run_case api-path-iptables-rule "an iptables regex rule on an API path becomes a 403" api_path_iptables_rule
run_case browser-call-not-banned "a challenged background browser call gets a 429 JSON and no ban" browser_call_not_banned
run_case page-still-banned "a page client that fails challenges is still stopped" page_still_banned
unban

echo
echo "summary"
printf '%s' "$SUMMARY"
if [ -z "$SUMMARY" ]; then
    echo "no scenario matches '$FILTER'" >&2
    exit 2
fi
exit "$FAILED"
