### The `auth_request` endpoint that Nginx talks to

Nginx `proxy_pass`es to banjax, which makes a decision (Allow, Challenge, AltChaChallenge, TooManyRequests, NginxBlock, or IptablesBlock)
based on the requested host, the client IP, and the client User-Agent. In pseudocode, banjax's
decision-making works like this:

```python
api_domain = api_domains[requested_host]                       # true entries only
api_path = canonical(requested_path) is at or under api_paths[requested_host]
                                                               # "/" covers every path
api_request = api_domain or api_path
challenge_owed = False

# In every branch below that would call send_or_validate_challenge() or
# send_or_validate_altcha_challenge() (not the password page), a challenge is either host-wide
# (Kafka challenge_all / altcha_challenge_all, sitewide_altcha_list, sitewide_sha_inv_list) or
# names the client (the static IP and User-Agent lists, and the expiring session, User-Agent,
# IP, IP+host and subnet decisions).
#   if preflight, or api_domain, or (api_path and the challenge is host-wide):
#       skip it and go on to the next check
#   else if api_path and the request has no valid cookie for that challenge:
#       challenge_owed = True, skip it and go on to the next check
# The first skip comes before per_site_sha_inv_path_exceptions, the
# sites_to_disable_baskerville check and the sitewide path exceptions, so no exception grants
# early and a later block still applies.
# The second, for a challenge that names the client, comes after the exceptions and the
# baskerville skip of the expiring lists, so those grant or skip as for any other client,
# except that once challenge_owed is set a path exception no longer grants, and a cookie for a
# later challenge no longer passes: the request stays on the budget. A sha-inv challenge accepts
# a valid sha-inv or AltCha cookie, an AltCha challenge only a valid AltCha cookie.

if has_valid_password_cookie():
    return access_granted()

# path = canonical(requested_path): query dropped, percent-decoded once, dot segments and
# repeated slashes resolved. Rules match the path or anything below it, on a segment
# boundary; protected paths case-insensitively, exceptions (here and below, including
# per_site_sha_inv_path_exceptions) case-sensitively. A path with no safe canonical form
# (encoded slash, backslash, control character, leftover %, #, ;, bad escape, trailing
# dot or space on a segment) is never an exception, and is protected when any reading an
# origin might use starts with a protected path. See README "How paths are matched".
if password_protected_path[requested_host][path]:
    if password_protected_path_exceptions[requested_host][path]:
        return access_granted()
    else:
        return send_or_validate_password_page()

decision = per_site_decision_lists[requested_host][client_ip]
if decision == Allow:
    return access_granted()
if decision == Challenge:
    return send_or_validate_challenge()
if decision == AltChaChallenge:
    return send_or_validate_altcha_challenge()
if decision in [NginxBlock, IptablesBlock]:
    return access_denied()

decision = per_site_user_agent_decision_lists[requested_host][client_user_agent]
if decision == Allow:
    return access_granted()
if decision == Challenge:
    return send_or_validate_challenge()
if decision in [NginxBlock, IptablesBlock]:
    return access_denied()

decision = global_decision_lists[client_ip]
if decision == Allow and sites_to_rate_limit_global_allowlist[requested_host]:
    if expiring_ip_host_decision_lists[client_ip, requested_host] == TooManyRequests:
        return too_many_requests()
# [...] same as above

decision = global_user_agent_decision_lists[client_user_agent]
# [...] same as above

# Kafka rate_limit_ip, for this IP on this host
limit = rate_limits[client_ip, requested_host]
if limit and not sites_to_disable_baskerville[requested_host] and not protected(client_ip):
    n = clamp(limit.requests_per_minute, rate_limit_min_requests_per_minute, rate_limit_max_requests_per_minute)
    if not window[client_ip, requested_host].count_request(limit=n):
        return too_many_requests()  # ExpiringRateLimited
    # under the limit nothing is granted and nothing is skipped

# The expiring decision lists are checked narrowest scope first: session id,
# then User-Agent, then host, then IP (its Kafka entry for this host, its own entry, or a
# subnet covering it). Note that a
# "baskerville is disabled for this site" skip does not return; it falls through
# to the next check below.
# Wherever Challenge is handled below, AltChaChallenge is handled the same way, with
# send_or_validate_altcha_challenge() in place of send_or_validate_challenge().

decision = expiring_decision_lists_session_id[client_session_id]
if decision == Allow:
    return access_granted()
if decision == Challenge:
    if per_site_sha_inv_path_exceptions[requested_host][requested_path]:
        return access_granted()
    if sites_to_disable_baskerville[requested_host] and decision.from_baskerville:
        pass  # skip challenge, fall through to the User-Agent check below
    else:
        return send_or_validate_challenge()
if decision in [NginxBlock, IptablesBlock]:
    if sites_to_disable_baskerville[requested_host] and decision.from_baskerville:
        pass  # skip block, fall through to the User-Agent check below
    else:
        return access_denied()

decision = expiring_user_agent_decision_lists[(client_user_agent, requested_host)]
if decision == Challenge:
    # [...] same as above, falling through to the host check below
if decision in [NginxBlock, IptablesBlock]:
    # [...] same as above, falling through to the host check below

decision = expiring_host_decision_lists[requested_host]  # challenge_all: host-wide
if decision == Challenge:
    # [...] same as above, falling through to the IP check below

decision = expiring_decision_lists[client_ip]  # regex rules, failed challenges
# challenge_ip/block_ip/altcha_challenge_ip only apply on the host they were sent for; on a
# tie with the IP's own entry the Kafka entry (and its AltCha settings) is used
decision = max(expiring_host_ip_decision_lists[client_ip, requested_host], decision)
# a block_subnet/challenge_subnet acts as if sent for every IP in the subnet,
# so the most severe of the IP's entries and any covering subnet entry wins
decision = max(decision, expiring_decision_lists_subnet[subnet containing client_ip])
# protected IPs: blocks are dropped from all three before they are ranked
if decision == Allow:
    return access_granted()
if decision == Challenge:
    if per_site_sha_inv_path_exceptions[requested_host][requested_path]:
        return access_granted()
    if sites_to_disable_baskerville[requested_host] and decision.from_baskerville:
        pass  # skip challenge, fall through to the sitewide checks below
    else:
        return send_or_validate_challenge()
if decision == TooManyRequests:
    return too_many_requests()
if decision in [NginxBlock, IptablesBlock]:
    if sites_to_disable_baskerville[requested_host] and decision.from_baskerville:
        pass  # skip block, fall through to the sitewide checks below
    else:
        return access_denied()

# sitewide_altcha_list is checked first, so a site listed in both gets the AltCha challenge.
# Both sitewide lists are host-wide: preflights, API domains and API paths skip them
if sitewide_altcha_list[requested_host]:
    # block, no_block, block_click or no_block_click: fail_action Block or Allow, and _click
    # makes it an AltChaClickChallenge (one-click checkbox) instead of an AltChaChallenge
    fail_action = sitewide_altcha_list[requested_host].fail_action
    if password_protected_path_exceptions[requested_host][path]:  # same canonical path
        return access_granted()
    else:
        return send_or_validate_altcha_challenge(fail_action)

if sitewide_sha_inv_list[requested_host]:
    fail_action = sitewide_sha_inv_list[requested_host].fail_action  # Block or Allow
    if password_protected_path_exceptions[requested_host][path]:  # same canonical path
        return access_granted()
    else:
        return send_or_validate_challenge(fail_action)

# if nothing matched above
if challenge_owed:
    if protected(client_ip):
        return access_granted()  # ProtectedIPException, not counted
    if rate_limit_ip counted this request above:
        return access_granted()  # APIPathChallengeRateLimitPassed
    key = client_ip if IPv4 else the /64 of client_ip
    if window[key, requested_host].count_request(limit=rate_limit_min_requests_per_minute):
        return access_granted()  # APIPathChallengeRateLimitPassed
    return too_many_requests()   # APIPathChallengeRateLimited
# if a challenge was skipped: CORSPreflightException, APIDomainChallengeSkipped or
# APIPathChallengeSkipped
return access_granted()
```

The IP-based decision lists are populated from:
  * the config file, which is read at startup and reloaded on SIGHUP. See `per_site_decision_lists`
    and `global_decision_lists`. This is useful for allowlisting or blocklisting known good or bad IPs.
  * the regex-based rate-limiting rules explained in more detail below.
  * commands received over the Kafka connection. This is how Baskerville communicates with banjax.

A SIGHUP reload rebuilds only the lists that come from the config file. The decisions added at run time
(regex rules, Kafka commands, failed challenge bans) are kept until their own expiry, or until `POST /unban`
or `clear_rules` removes them. The protected IP, per-site allowlist and `sites_to_disable_baskerville`
exemptions are checked per request, so they apply to kept decisions as soon as the reload adds them
(`sites_to_disable_baskerville` only skips decisions that came from Baskerville).

The static User-Agent decision lists (`per_site_user_agent_decision_lists` and
`global_user_agent_decision_lists`) are loaded from the config file only. Each entry is either a plain
substring match or a regex pattern (detected automatically by the presence of regex metacharacters).
Patterns are pre-compiled at config load time. Decision severity order is IptablesBlock → NginxBlock →
AltChaChallenge → Challenge → Allow; the first matching pattern wins.

The expiring User-Agent and host lists are separate from those static lists. They are populated only by
Kafka commands (see below), they match the User-Agent string exactly (no substring or regex matching),
and their entries disappear when their TTL expires. An expiring User-Agent entry only applies to the
host given in the command.

`access_granted()` returns a response with a header: `X-Accel-Redirect: @access_granted` which instructs
Nginx to perform an internal redirect to the location block named `@access_granted`. That block should
`proxy_pass` to the upstream origin site.

`access_denied()` works similarly, but the `@access_denied` block might just return a "403, access denied"
response.

`too_many_requests()` is answered by banjax itself, like a challenge page: a 429 with a plain HTML page
(no JavaScript to solve, `too_many_requests_html` to override it) and a `Retry-After` header set to the
time left on the decision. A TooManyRequests decision only comes from the regex rate limits; the static
decision lists reject it. 429s also come from `rate_limit_ip` and the `api_paths` budget (below). On a
request to an API domain or API path every one of these 429s is JSON instead of the page:
`{"error": "too_many_requests", "message": "...", "retry_after": N}`, with `Retry-After: N`,
`Cache-Control: no-cache,no-store` and CORS headers for an `Origin` whose host is the requested host.

`send_or_validate_altcha_challenge()` is `send_or_validate_challenge()` with an ALTCHA v2 proof-of-work page
(cookie `deflect_altcha`, `altcha_max_number` / `altcha_cost` difficulty, `altcha_challenge_html` to override
the page). The page runs the official ALTCHA widget, loaded from jsDelivr pinned to one version with a
Subresource Integrity hash. For an AltChaChallenge it solves on page load; an AltChaClickChallenge
(`altcha_click_challenge` in the decision lists, an `altcha_challenge_*` Kafka command with
`altcha_click: true`, or a `*_click` `sitewide_altcha_list` entry) shows the widget's one-click checkbox instead, and only
solves once the visitor ticks it. The two are separate decisions so every X-Banjax-Decision
(`banjax_decision` in the nginx log) an AltChaClickChallenge produces names it: `AltChaClick` takes
the place of `AltCha` (`PerSiteAltChaClickChallenge`, `ExpiringSubnetAltChaClickChallenge`,
`SiteWideAltChaClickChallengeException`, `AltChaClickChallengePassed`,
`TooManyFailedAltChaClickChallenges`, ...). Both share the `deflect_altcha` cookie and the AltCha
failure counter, so a cookie solved for one passes the other. Either way it solves a PBKDF2/SHA-256
challenge in Web Workers: banjax picks a secret
counter in 0..`altcha_max_number`, and the client derives keys of `altcha_cost` iterations from 0 upwards
until one matches. The widget needs a secure context (`crypto.subtle`), so the AltCha challenge only
works over HTTPS; over plain HTTP the page shows a "verification failed" message. A solution is checked
with one HMAC (the challenge carries a signature of its derived key), never by re-running the key
derivation, and must carry the binding (IP or User-Agent) in its signed data.
It is a stronger, independent challenge: a solved sha-inv cookie does not pass it (while a solved
AltCha cookie does pass a sha-inv challenge, reported as `ShaChallengePassedByAltCha`), and its failures are
counted on their own against `altcha_too_many_failed_challenges_threshold` within
`altcha_too_many_failed_challenges_interval_seconds` (3 and 10 when unset or not positive, since a
zero threshold would ban on the first, cookie-less request). Exceeding it gets the IP an IptablesBlock
(an NginxBlock if the IP is allowlisted in the per-site list), like too many failed sha-inv challenges.
AltChaChallenge can be used in the static IP and User-Agent lists, in regex rules, and from Kafka.
Overall severity is Allow < Challenge < AltChaChallenge < TooManyRequests < NginxBlock < IptablesBlock.

The relevant Nginx config might look similar to:

```
location /wp-admin/ {
	error_page 500 501 502 @fail_closed;
	proxy_pass http://<banjax>/auth_request?;
}

location / {
	error_page 500 501 502 @fail_open;
	proxy_pass http://<banjax>/auth_request?;
}

location @access_denied {
	return 403 "access denied";
}

location @access_granted {
	proxy_pass http://<upstream site>;
}

location @fail_open {
	proxy_pass http://<upstream site>;
}

location @fail_closed {
	return 403 "error talking to banjax, failing closed";
}
```

It's probably a good idea to add per-block logging and caching behavior to the above.

### Kafka commands and the expiring decision lists

Baskerville (or `supporting-containers/kafka-cmd-tester` during development) sends JSON command
messages on `kafka_command_topic`. Each command writes into one of the expiring lists
checked above (the IP commands use the IP+host list, which is checked together with the IP list):

| Command | Keyed on | Decision | List |
| --- | --- | --- | --- |
| `challenge_ip` | `value` (IP) + `host` | Challenge | IP+host |
| `block_ip` | `value` (IP) + `host` | NginxBlock | IP+host |
| `challenge_subnet` | `value` (IPv4 CIDR) | Challenge | subnet |
| `block_subnet` | `value` (IPv4 CIDR) | NginxBlock | subnet |
| `challenge_session` | `session_id` | Challenge | session id |
| `block_session` | `session_id` | NginxBlock | session id |
| `challenge_ua` | `ua` + `host` | Challenge | User-Agent |
| `block_ua` | `ua` + `host` | NginxBlock | User-Agent |
| `challenge_all` | `host` | Challenge | host |
| `altcha_challenge_ip` | `value` (IP) + `host` | AltChaChallenge | IP+host |
| `altcha_challenge_subnet` | `value` (IPv4 CIDR) | AltChaChallenge | subnet |
| `altcha_challenge_session` | `session_id` | AltChaChallenge | session id |
| `altcha_challenge_ua` | `ua` + `host` | AltChaChallenge | User-Agent |
| `altcha_challenge_all` | `host` | AltChaChallenge | host |
| `rate_limit_ip` | `value` (IP) + `host` + `requests_per_minute` | rate limit (429 over it) | rate limit |
| `clear_rules` | any of `host`, `value`, `session_id`, `ua` | — | removes entries |

The `altcha_challenge_*` commands take an optional integer `altcha_max_number`: the difficulty of the
challenge served while that decision lasts, in place of `altcha_max_number` from the config. It is
clamped to 1000..20000 (out-of-range values become the nearest limit) and ignored by every other
command. They also take an optional boolean `altcha_click`: true stores an AltChaClickChallenge
(the one-click checkbox) instead of an AltChaChallenge (solves on page load). And an optional
boolean
`altcha_force_new`: true rejects AltCha cookies whose challenge was minted before the command arrived
(each challenge carries a signed `issued_at`), so clients that already passed must solve a new one;
the new cookie is then accepted. Without it a valid cookie keeps passing a new decision until it
expires. Writes still never downgrade, but an AltCha command for a key that already holds an
AltChaChallenge or AltChaClickChallenge replaces it whenever the decision, difficulty or force-new
time differs, so resending with or without `altcha_click` switches between them either way and changes the rest
(and each resent `altcha_force_new` forces another new challenge). AltChaClickChallenge ranks just
above AltChaChallenge and below TooManyRequests and the blocks.

`challenge_all` is the temporary, Kafka-driven equivalent of the `sitewide_sha_inv_list` config
entry: it challenges every request to a host until the TTL expires, without editing the config file.
The host list only acts on a Challenge, AltChaChallenge or AltChaClickChallenge decision; the
User-Agent list only acts on those three and the two block decisions (an Allow there is ignored).
The `altcha_challenge_*` commands use the same `expiring_decision_ttl_seconds` default TTL as the `challenge_*` ones.

`block_subnet` / `challenge_subnet` cover every IP in a subnet with one command, e.g. a botnet
rotating through a `/24` to evade per-IP blocks. The value is normalized to its network address
(`202.46.62.7/24` is stored as `202.46.62.0/24`); IPv6 subnets and anything broader than `/16` are
rejected. The subnet list is checked in the same step as the IP list and acts as if the command had
been sent for every IP in the subnet: when both an IP entry and one or more covering subnet entries
exist, the most severe decision wins. Subnet matches are reported as `ExpiringSubnetChallenge` /
`ExpiringSubnetAltChaChallenge` / `ExpiringSubnetAltChaClickChallenge` / `ExpiringSubnetBlock`.

Writes never downgrade an existing entry: a new decision is only stored if it is more severe than
the one already in the list for that key.

`clear_rules` takes any combination of `host`, `value` (IP, or subnet if it contains a `/`),
`session_id`, and `ua`, and clears each one it is given from the corresponding expiring list. A `ua`
is cleared only on `host` when one is given, and on every host otherwise. The `/unban` HTTP API does
the same thing for a single `ip`, `host`, `ua` (optionally scoped by `host`), or `subnet` form field.
Clearing an IP does not clear a subnet covering it, and vice versa.

`challenge_ip`, `block_ip` and `altcha_challenge_ip` challenge or block the IP only on the `host`
they were sent for; requests from the same IP to other hosts are not affected. They are still
reported as `ExpiringChallenge` / `ExpiringAltChaChallenge` / `ExpiringAltChaClickChallenge` /
`ExpiringBlock`, and listed by `/banned?domain=<host>` as type `ip`. On the command's host they are
ranked with the IP's own entry (regex rules, failed challenges, which still apply on every host)
and any covering subnet entry, and the most severe wins. A command without a `host`, with a `host`
longer than 253 characters, or whose `value` is not a single IP address (an IPv6 zone is rejected)
is dropped. The IP is stored in the form nginx sends it (an IPv4-mapped IPv6 value such as
`::ffff:1.2.3.4` becomes `1.2.3.4`, IPv6 is compressed and lowercase), and `clear_rules` `value`,
`/unban` `ip` and `/is_banned` normalize the IP the same way. Clearing an IP removes its entries on
every host, even when `clear_rules` also has a `host`. On a site in `sites_to_disable_baskerville`
these entries are skipped before the ranking, so they never hide the IP's own entry. With
`too_many_403_ban_to_iptables_ban` on, the 403s a host-scoped `block_ip` produces still count
towards the iptables ban, which applies to every host, as they do for per-site blocks.

`challenge_ua` / `block_ua` without a `host` are dropped.

`rate_limit_ip` limits one IP on one host. `host` and `value` are validated as for `challenge_ip`, and
a command without `requests_per_minute` is dropped. It works on any host, API or not. The value is stored
as sent and clamped to `rate_limit_min_requests_per_minute` .. `rate_limit_max_requests_per_minute`
(30 and 600 when unset or not positive; a min above the max fails the config load) on every request, so
a reload applies to stored limits. The latest command replaces the rate and the expiry, higher or lower,
and keeps the current window's count. Its lifetime is the command's `ttl`, else
`expiring_decision_ttl_seconds`. Protected IPs are not stored or limited, allowlisted IPs never reach the
check, and `sites_to_disable_baskerville` applies as to other commands.

`challenge_*` and `altcha_challenge_*` commands whose `host` is in `api_domains` are dropped on arrival,
including the subnet ones, which would otherwise apply on every host. `block_*` commands still apply.

Each command's lifetime comes from the config (`expiring_decision_ttl_seconds` for challenges,
`block_ip_ttl_seconds` / `block_session_ttl_seconds`, optionally overridden per site by
`sites_to_block_ip_ttl_seconds` / `sites_to_block_session_ttl_seconds` for blocks; `block_subnet`
uses the `block_ip` ones). A command may
carry a `ttl` field (in seconds) to override that on a per-message basis; any positive value wins
over the config default.

Commands for a host listed in `sites_to_disable_baskerville` are dropped on arrival, and any
Baskerville-origin decision already in an expiring list is skipped at decision time for such a host.
This includes `clear_rules`: one whose `host` is such a site is dropped as a whole, including its
`value` / `ua` / `session_id` fields.

The lengths of the expiring lists are reported in the metrics log as `LenExpiringChallenges` /
`LenExpiringBlocks` (IP, IP+host from the Kafka IP commands, and session id), `LenExpiringSitewideChallenges` / `LenExpiringSitewideBlocks`
(host), `LenExpiringUAChallenges` / `LenExpiringUABlocks` (User-Agent), and
`LenExpiringSubnetChallenges` / `LenExpiringSubnetBlocks` (subnet). `LenExpiringTooManyRequests`
(IP and IP+host). `LenExpiringRateLimits` / `LenRateLimitWindows` count stored `rate_limit_ip` limits and
open windows. `XHRChallenges` / `XHRChallengesBadCookie` count challenged subresource
requests answered with the 429 JSON error since banjax started (see below).

### Challenge-response authentication (SHA-inverse and password-protected paths)

There are currently two forms of challenge-response authentication which involve a back-and-forth
between banjax and the browser: a SHA-inverting proof-of-work challenge, and a basic password form.
The first is useful for denying access to simple bots which don't execute JavaScript, and the second is
useful for adding another layer of authentication in front of sensitive routes (for example, `wp-admin`).

`send_or_validate_password_page()` and `send_or_validate_challenge()` both basically work like:

```python
if cookie_contains_solved_challenge(cookie):
    return access_granted()
else:
    return 401, challenge page + new cookie
```

A CORS preflight skips every sha-inv and AltCha challenge in the decision order above (every
`send_or_validate_challenge()` and `send_or_validate_altcha_challenge()`, not the password page):

```python
preflight = method == "OPTIONS" and "Access-Control-Request-Method" in headers and headers["Origin"].strip()
# at each challenge in the order above:
if preflight:
    pass  # skip the challenge, fall through to the next check, like a protected IP skips a block
# at the end, if nothing later decided:
return access_granted()  # X-Banjax-Decision: CORSPreflightException, Cache-Control: no-cache,no-store
```

A browser sends no cookies on a preflight, so it could never pass a challenge, and the cross-origin
call it is for would never be made, even for a visitor who solved the challenge. The origin answers
the preflight with its own CORS policy; the call that follows carries the challenge cookie and is
challenged as usual. A preflight is not a failed challenge: it is not reported as
`ip_failed_challenge` and does not count toward either failure threshold. Because a skipped
challenge falls through, a block or Allow checked later still decides (for example an expiring IP
block behind a `challenge_all` for the host). Password pages, TooManyRequests and the regex rate
limits (which see the OPTIONS line in the nginx log) still apply. The answer is marked
`no-cache,no-store` so a cache whose key leaves out the method cannot replay the grant for a GET.

A browser subresource request (one the browser will not render as a page) that fails a sha-inv or
AltCha challenge gets a 429 JSON error in place of the HTML challenge page, and is not counted as a
failed challenge:

```python
# in send_or_validate_challenge() and send_or_validate_altcha_challenge(), after the cookie checks fail:
if is_subresource(request):
    # no challenge cookie set, not reported as ip_failed_challenge, not counted toward
    # too_many_failed_challenges_* or too_many_403_ban_*
    metrics.XHRChallenges += 1
    if challenge_cookie_present_but_invalid:
        metrics.XHRChallengesBadCookie += 1
    return 429, {"error": "challenge_required", "challenge": "sha_inv" | "altcha" | "altcha_click", "message": ...}
    # X-Banjax-Decision: APIChallengeTooManyRequests (the HTML page is also a 429, and carries
    # the trigger); no Retry-After; Cache-Control: no-cache,no-store;
    # CORS headers only for an Origin whose host is the requested host
report_failed_challenge(); count_toward_ban()
return 429, challenge page + new cookie

def is_subresource(request):
    mode, dest, site = Sec-Fetch-Mode, Sec-Fetch-Dest, Sec-Fetch-Site  # trimmed, lowercased
    if not mode:
        # older browsers, or plain http to a non-localhost host
        if (dest and dest != "empty") or site or "Sec-Fetch-User" in headers:
            return False  # partial set: no browser sends it (a lone Dest "empty" is tolerated)
        return X-Requested-With == "xmlhttprequest"
    if "Sec-Fetch-User" in headers or site in ("", "none"):
        return False  # sent only on navigations
    if mode not in ("cors", "no-cors", "same-origin", "websocket"):
        return False  # navigate, or unknown
    if dest not in SUBRESOURCE_DESTS:  # empty, image, script, style, font, audio, video, track,
        return False                   # manifest, json, worker, sharedworker, serviceworker,
                                       # audioworklet, paintworklet, report, xslt, websocket
    if mode == "websocket":
        return dest in ("websocket", "empty")  # Chromium sends websocket, Firefox empty
    return dest != "websocket"
```

Exempting a request from the ban on headers a client can forge is accepted on purpose: a page can
not show an HTML challenge to a background call, and counting it would ban a polling single-page
app that is merely waiting for its user to reload. The check is strict so a client has to forge a
whole consistent header set, and anything else (curl, an inconsistent set, an unknown destination)
keeps the HTML challenge and the ban. `XHRChallenges` and `XHRChallengesBadCookie` in the metrics
log are cumulative since start and show how often the exemption is used; a rising bad-cookie count
means challenge cookies are being guessed without being counted. Page destinations (document,
iframe, frame, embed, object) and navigations keep the HTML page. A cross-origin call to a sibling
host cannot recover from a challenge yet: the challenge cookie is host-scoped, and the 429 carries
no CORS headers for a sibling origin, so the calling script sees a network error.

If a client fails too many challenges (exceeding `too_many_failed_challenges_threshold`), they are
blocked at the iptables level (or nginx level if the IP is in a per-site allowlist). This rate-limiting
applies to both SHA-inverse and password challenges.

With `two_step_ban_esculation: true` the failed-challenge ban is only an nginx-level block
(`FailedChallengeBlock`). It is checked right after a valid password cookie and before the
password paths, the static lists and the expiring lists, so the IP is not served challenges while
it is blocked; protected IPs and IPs allowlisted on the requested host are exempt. Other expiring
blocks keep their usual place. With
`too_many_403_ban_to_iptables_ban: true`, any IP that banjax answers with more than
`too_many_403_ban_threshold` 403s within `too_many_403_ban_interval_seconds` is escalated to an
iptables ban (never for protected IPs or IPs in the per-site allowlist for the requested host).
403s for API requests, browser subresources and CORS preflights are not counted.

### API traffic

API clients (native apps, background browser calls) cannot solve a challenge, and an iptables ban
cuts them off from every site on the edge. What each kind of request gets:

| | `api_domains` host | `api_paths` path | other path, browser subresource | page |
| --- | --- | --- | --- | --- |
| host-wide challenge (`challenge_all`, sitewide lists) | ignored, later checks apply | ignored, later checks apply | valid cookie passes; otherwise 429 `challenge_required` | challenge page |
| challenge naming the client (IP, subnet, session, User-Agent) | ignored, later checks apply | valid cookie passes; otherwise later checks, then the request budget | valid cookie passes; otherwise 429 `challenge_required` | challenge page |
| block | 403 | 403 | 403 | 403 |
| those 403s count toward `too_many_403_ban_*` | no | no | no | yes |

A host-wide challenge names no client. Putting every client of an API path on a budget for it would
make all app users behind one carrier NAT address share that budget, so it does not apply there
(`X-Banjax-Decision: APIPathChallengeSkipped` when nothing else decides). The trade-off: under
`challenge_all` or a sitewide challenge, requests to `api_paths` are not slowed down unless something
names the client, so a flood of those paths has to be handled by regex rules, `rate_limit_ip` or
blocks. A static or expiring challenge for the client's IP, subnet (which counts as the IP's own),
session or User-Agent still puts it on the budget.

The request budget is `rate_limit_min_requests_per_minute` per client per host, in fixed 60 second
windows: exactly N requests pass and the next is refused. IPv4 clients are counted by address, IPv6
clients by /64. Windows are capped at 200000 per host; when a host's table is full its new clients are refused
(429), and existing windows, clients with a `rate_limit_ip` limit and other hosts carry on. A
`rate_limit_ip` window is keyed on the exact address.

Failed challenges (password pages) under an API domain or path give an nginx block in place of the
iptables ban. The regex rules convert their decisions too, using the request line in the log:

| Rule decision | on an `api_domains` host | on an `api_paths` path | elsewhere |
| --- | --- | --- | --- |
| `challenge`, `altcha_challenge`, `altcha_click_challenge` | TooManyRequests | unchanged | unchanged |
| `iptables_block` | NginxBlock | NginxBlock | unchanged |

Hits on an API domain, and hits of `iptables_block` rules on an API path, are counted per IP+host, apart
from the IP's other hits, so API calls never bring a page view closer to an iptables ban.

On an API domain the result is stored for the IP on that host only, apart from Kafka's decisions for the
same IP and host (the more serious one applies), and never reaches iptables. An
`api_paths` result is stored as for any other rule, for the IP on every host. A globally allowlisted IP
on a site in `sites_to_rate_limit_global_allowlist` keeps getting TooManyRequests as before.

Limits of this design:

  * a host-wide challenge does not protect `api_paths`: only regex rules, `rate_limit_ip`, blocks
    and challenges naming the client do,
  * an iptables ban earned on another site still covers the whole edge, API traffic included,
  * the browser headers that mark a subresource can be forged: a blocked client that sends them keeps
    getting 403s, on any site, but `too_many_403_ban_*` no longer escalates it to iptables,
  * native app calls to paths that are not listed in `api_paths` still get the HTML challenge and can
    be banned,
  * a request whose path has an encoded slash (`%2F`) or percent sign (`%25`) has no canonical form, so
    no `api_paths` entry but `/` matches it: such a call gets the HTML challenge,
  * failed password attempts are counted per IP across API and page paths, so a last attempt on a page
    can still end in an iptables ban,
  * a client can send 2N requests in a short burst across a window edge,
  * regex rules can still iptables ban browser subresource calls outside `api_paths`, because the log
    line has no request headers.

### Regex-based rate-limits

One of the ways the decision lists are populated is by tailing an Nginx access log and applying regex-based
rate-limiting rules.  The log format expected looks like this:
```
1617871463.867 1.2.3.4 GET /wp-admin/ HTTP/1.1 Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) -
```

and a rule looks like this:
```yaml
- decision: challenge
  hits_per_interval: 800
  interval: 30
  regex: .*
  rule: "All sites/methods: 800 req/30 sec"
```

Decisions correspond to those mentioned above: "allow", "challenge", "too_many_requests", "nginx_block",
"iptables_block".

The log tailing loop basically looks like this:
```python
for log_line in lines(log_file):
    for rule in rules:
        if not rule.regex.match(log_line):
            continue

        rule_state = ip_to_rule_states[ip][rule]
        if (rule_state == None) or (log_line.timestamp - rule_state.interval_start_time > rule.interval):
            rule_state = {num_hits: 1, interval_start_time: log_line.timestamp}
        else:
            rule_state.num_hits++

        if rule_state.num_hits > rule.hits_per_interval:
            global_decision_lists[ip] = rule.decision
```

The actual code has some extra stuff to deal with adding/removing iptables rules and clearing stale decisions
from the Nginx cache.

Regex-triggered decisions are stored in the expiring decision list with a TTL controlled by
`expiring_decision_ttl_seconds`. After the TTL expires, the decision is removed and any static
decision from the config file takes effect again.

IPs that a static list allows are skipped by the log tailer. The one exception is an IP in the global
allow list (exact IP or CIDR) requesting a site listed in `sites_to_rate_limit_global_allowlist`. This
is meant for verified bots, which share their IPs across every site:
  * hits are counted per IP+site rather than per IP,
  * whatever the rule's decision (other than "allow"), the IP gets TooManyRequests, stored in a
    separate IP+site expiring list, so it only applies to that one site and is never an iptables ban,
  * an IP in the site's per-site allow list stays exempt.

`/unban` and Kafka `clear_rules` for an IP also clear its IP+site entries, its `rate_limit_ip` limits on
every host and its windows (for IPv6 also the /64 window), including for a client that is only over the
`api_paths` budget. `/unban` for an IP answers 400 `ip is not banned` only when it finds nothing at
all: no list entry, rate limit, window or ipset entry. So it also removes a stored IptablesBlock
whose ipset entry has already expired, and an iptables ban when the only list entry is a rate
limit. If ipset fails it answers 500 and keeps the entries, so the ban stays on record. `/banned?domain=` lists limits as type `rate_limit`, and `/is_banned`
reports one when it finds nothing else.
