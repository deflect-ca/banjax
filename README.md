# Banjax

## Table of Contents
1. [What is Banjax](#what-is-banjax)
    1. [Backstory](#backstory)
    2. [Banjax-Go](#banjax-go)
    3. [Technology](#technology)
2. [How it Looks in a Deflect Environment](#how-it-looks-in-a-deflect-environment)
3. [Decision-Making Process](#decision-making-process)
4. [Password-protected paths](#password-protected-paths)
5. [Installation](#installation)
    1. [Talking to banjax-go from an existing Nginx (or other) setup](#talking-to-banjax-go-from-an-existing-nginx-or-other-setup)
    2. [Deploying Nginx + banjax-go in front of an existing web server](#deploying-nginx--banjax-go-in-front-of-an-existing-web-server)
    3. [Running the new Nginx + banjax-go on the same host as your existing server](#running-the-new-nginx--banjax-go-on-the-same-host-as-your-existing-server)
    4. [Running the new Nginx + banjax-go on a host other than your existing server](#running-the-new-nginx--banjax-go-on-a-host-other-than-your-existing-server)
6. [Talking to Baskerville over a Kafka connection](#talking-to-baskerville-over-a-kafka-connection)
7. [Sample Configuration](#sample-configuration)

# What is Banjax

## Backstory

Our edge architecture at Deflect for many years was Apache Trafficserver and a custom plugin called Banjax. This plugin did some basic rate-limiting on incoming requests according to a configurable set of regex patterns. If a rate-limit was exceeded, we could block further requests from that IP address, or we could serve a challenge-response page (JS-based proof-of-work, or password-based authentication).

This old plugin-based system was hooking Trafficserver&#39;s internal request-processing state machine events. This was quite hard to understand and extend, and the resulting behavior wasn&#39;t apparent or changeable in a config file.

## Banjax-Go

Banjax-go is a rewrite of this which performs the same functionality, but as a separate process rather than a plugin. We&#39;re also using it with Nginx now instead of Trafficserver, but the idea should work with any reverse proxy that supports X-Accel-Redirect. Instead of doing the regex matching on incoming requests in the Nginx/Trafficserver process, we are tailing access logs similarly to fail2ban.

Leveraging existing higher-level HTTP middleware concepts makes the whole thing easier to understand and modify. We can leverage Nginx&#39;s powerful block-based configuration format. Caching the auth request responses, adding timeout and failure-handling behavior, or treating static files specially can all be done in the Nginx config instead of with code.

## Technology

- [Go](https://golang.org/)
- [Docker](https://www.docker.com/) (each service/component is run in its own docker container)
- [Nginx](https://www.nginx.com/)
- [Kafka](https://hub.docker.com/r/wurstmeister/kafka/)
- [Baskerville](https://github.com/deflect-ca/baskerville) (optional, can be used together with Banjax to detect anomalous traffic)

# How it Looks in a Deflect Environment

The diagram below highlights the request life-cycle inside a fully-deployed Deflect DDoS infrastructure. Note the role of Banjax during a request life-cycle, and how it can also interact with other systems, such as Baskerville.

![](docs/request.png)

# Decision-Making Process

Banjax-go currently has six internal Decision types:

- Allow
- returns X-Accel-Redirect: @access\_granted to Nginx.
- NginxBlock
- returns X-Accel-Redirect: @access\_denied to Nginx.
- IptablesBlock
- returns @access\_denied _and also_ blocks that IP with iptables.
- Challenge
- returns a JS-based SHA-inverting proof-of-work page. if the request contains a cookie with a solved challenge, banjax-go returns @access\_granted. if an IP exceeds a rate limit of failed challenges, they get blocked.
- AltChaChallenge
- a stronger, independent version of Challenge using an AltCha proof-of-work page. its failures are counted separately (`altcha_too_many_failed_challenges_threshold` / `_interval_seconds`), and an IP exceeding them gets blocked with iptables.
- AltChaClickChallenge
- AltChaChallenge with a one-click "I'm not a robot" checkbox: the proof of work only starts when the visitor ticks it, instead of on page load. it is `altcha_click_challenge` in the config decision lists and `altcha_click: true` on an `altcha_challenge_*` Kafka command, and every `banjax_decision` (X-Banjax-Decision) it produces has `AltChaClick` in place of `AltCha` (`PerSiteAltChaClickChallenge`, `AltChaClickChallengePassed`, `TooManyFailedAltChaClickChallenges`, ...), so it can be told apart in the nginx logs. it shares the `deflect_altcha` cookie and the failure counter with AltChaChallenge.
- TooManyRequests
- returns a plain 429 page. the decision is only produced by the regex rate limits. `rate_limit_ip` and the `api_paths` budget (below) also answer 429, and on API requests every one of these is a JSON body instead of the page.

A CORS preflight (an `OPTIONS` request with `Access-Control-Request-Method` and a non-empty `Origin`) is never given a Challenge, AltChaChallenge or AltChaClickChallenge: browsers send no cookies on a preflight, so it could never pass one, and the cross-origin call after it would never be made. For a preflight, each challenge is skipped and the next check in the decision order runs, so a block or Allow found later still decides; if none does, banjax returns @access\_granted with `X-Banjax-Decision: CORSPreflightException` (marked `no-cache,no-store`) and the origin answers the preflight. The call that follows is challenged as usual. Preflights do not count as failed challenges. Blocks, bans, TooManyRequests and password pages still apply to them.

A challenged browser subresource request (fetch() or XMLHttpRequest, an image, script, stylesheet, font, media file, worker or WebSocket handshake) can't display the HTML challenge page, so for a Challenge, AltChaChallenge or AltChaClickChallenge it gets a `429` with `{"error": "challenge_required", "challenge": "sha_inv" | "altcha" | "altcha_click", "message": "..."}` instead, with `X-Banjax-Decision: APIChallengeTooManyRequests`. It sets no challenge cookie and is not counted as a failed challenge (no `ip_failed_challenge` report, no `too_many_failed_challenges_*` or `too_many_403_ban_*` count), so a polling single-page app is not banned while it waits for its user to reload and solve the challenge as a page. Banjax recognises such a request from Fetch Metadata: `Sec-Fetch-Mode` of `cors`, `no-cors`, `same-origin` or `websocket` with a subresource `Sec-Fetch-Dest`, `Sec-Fetch-Site` present and not `none`, and no `Sec-Fetch-User`; without `Sec-Fetch-Mode` (older browsers, plain http), only `X-Requested-With: XMLHttpRequest` marks one, and no other `Sec-Fetch-*` header may be present except `Sec-Fetch-Dest: empty`, which is tolerated alone. Any other combination, including partial or inconsistent sets and all non-browser clients, gets the HTML challenge and is counted. The metrics log counts these answers as `XHRChallenges`, and the ones that carried an invalid challenge cookie as `XHRChallengesBadCookie`. To try this and the API traffic rules below in a browser, start the dev stack and open `http://spa-test.localhost/spa` (served by `supporting-containers/test-origin`): each test on the page checks its own result.

**API traffic.** API clients can't solve challenges and should not be iptables banned for it. A host listed in `api_domains` (`host: true`) is never challenged: every challenge source is skipped (`X-Banjax-Decision: APIDomainChallengeSkipped` when nothing else decides), Kafka `challenge_*` commands for it are dropped, and regex rules turn challenges into TooManyRequests and `iptables_block` into an nginx block stored for that host only. On a site that also serves pages, list the API paths in `api_paths` (matched like `sha_inv_path_exceptions`; `/` covers everything). There a host-wide challenge (Kafka `challenge_all` / `altcha_challenge_all`, `sitewide_altcha_list`, `sitewide_sha_inv_list`) does not apply (`X-Banjax-Decision: APIPathChallengeSkipped` when nothing else decides), because all app users behind one carrier NAT address would share a budget. Only a challenge naming the client (its IP, subnet, session or User-Agent) puts it on a budget: without a valid challenge cookie it gets `rate_limit_min_requests_per_minute` requests a minute (per IPv4 address or IPv6 /64), then a JSON 429. The trade-off: under a sitewide challenge or `challenge_all`, `api_paths` requests are not slowed down unless something names the client, so a flood of those paths has to be handled by regex rules, `rate_limit_ip` or blocks. Blocks still give 403 everywhere, but 403s of API requests, browser subresources and preflights do not count toward `too_many_403_ban_*`, and failed password attempts under an API host or path give an nginx block in place of an iptables ban.

The Kafka command `rate_limit_ip` (`value`, `host`, `requests_per_minute`, optional `ttl`) limits one IP on any host; the rate is clamped to `rate_limit_min_requests_per_minute` and `rate_limit_max_requests_per_minute` (30 and 600 by default). 429s on API requests are `{"error": "too_many_requests", "message": "...", "retry_after": N}`.

Limits: host-wide challenges do not protect `api_paths`; an iptables ban earned on another site still covers the whole edge; the headers that mark a browser subresource can be forged, which keeps a blocked client at 403 instead of an iptables ban; calls whose path contains `%2F` or `%25` match no `api_paths` entry but `/`; native calls to unlisted paths still get the HTML challenge and can be banned; 2N requests can pass in a burst across a window edge; regex rules can still iptables ban browser subresource calls outside `api_paths`. See `PSEUDOCODE_DESCRIPTION.md` for the full order.

The Decision lists are populated by:

- The config file. This is useful for allowlisting or blocklisting known good or bad IPs.
- The regex-matching rate-limiting log tailer. Rules specify the regex to look for, the number of hits and time interval that determine the rate limit, and the Decision to take for future requests from that IP if the rate limit is exceeded.
- A Kafka topic. This is how Baskerville sends its ML-informed commands to Banjax-go.
- A rate limit on the number of failed challenges an IP submits. Bots will generally fail a bunch of challenges, and we want to block them after a while rather than serve them an unlimited number of challenge pages.

Decisions added at run-time (from the log tailer, Kafka, or the failed challenge rate limit) expire after some configurable amount of time. A config reload (SIGHUP) keeps them: each one lasts until its own expiry, unless `POST /unban` or the Kafka `clear_rules` command removes it first. `protected_ips`, the per-site allowlists and `sites_to_disable_baskerville` (which skips only Baskerville decisions, not regex or failed challenge ones) are checked on every request, so a reload that adds an entry takes effect at once for decisions already stored.

<img width="1384" alt="Banjax-flowchart" src="https://github.com/user-attachments/assets/ca28fc7f-bd28-49a1-8bbb-473cfdf759dd" />

# Password-protected paths

From the perspective of the JS and cookie cryptographic implementation, these work very similarly to the SHA-inverting proof-of-work challenge. But the use-cases are different: the PoW challenge is intended to filter out DDoS traffic, and so it makes sense for the Nginx configuration to fail open in case Banjax-go is unreachable. Password-protected paths should fail closed.

## How paths are matched

banjax gets the raw request path (`X-Requested-Path`, nginx's `$request_uri`), while the
origin serves whatever that path resolves to. So that every spelling of a path gets the
same decision, banjax matches a canonical form of it:

- the query string is dropped and the path is percent-decoded once
- `.` and `..` segments and repeated slashes are resolved (`/foo/../wp-admin/` is `/wp-admin`)
- a rule covers the path itself and everything below it, on a segment boundary:
  `wp-admin` protects `/wp-admin` and `/wp-admin/x`, not `/wp-admin-public`
- `password_protected_paths` match case-insensitively (`/WP-ADMIN/` is protected, since
  some origins are case-insensitive); exceptions match only in the case they are written
  in, because an exception grants access and must not widen

`password_protected_path_exceptions` (also used as the sitewide challenge exceptions) and
`sha_inv_path_exceptions` are matched the same way.

Some paths have no single safe reading, because origins resolve them differently: an
encoded slash (`%2F`), a backslash, a control character, a `%` left after one decode
(double encoding), `#`, a `;` path parameter, an invalid escape, or a segment ending in a
dot or space. Such a path is never an exception. On a site with protected paths it asks
for the password when any reading an origin might use (encoded slash kept as text or
split on, decoded again, `;` parameters and trailing dots and spaces stripped) starts with
a protected path; elsewhere on the site it is not protected.

Configured entries never stop banjax from starting or reloading. An exception with a query
string or with one of the characters above is dropped with a `CONFIG:` log line (the path
then stays protected or challenged). A protected path with such characters is kept and
logged, since dropping it would expose it.

In nginx, the location that asks banjax for protected paths must win over any regex
location (for example one for static files that skips banjax) and fail closed. The dev
config uses a case-insensitive regex location listed before the static-file one
(`location ~* ^/wp-admin` in `supporting-containers/nginx/nginx.conf`).

# Development

Create a empty `.env` file for docker-compose. `touch .env`

```
export ENABLE_AIR=1  # enable hot-reloading for dev
docker-compose up --build
```

# Installation

You should be able to get a quick demo of banjax-go + Nginx + a test origin server
running with `docker-compose up`. (See also `docker-compose.prod.yml`)

You're probably running an existing Nginx (or similar) server. We describe two options
for adding banjax-go to your setup. The first involves changing your existing Nginx
configuration to talk to banjax-go. The second involves adding a new Nginx server in
front of your existing one.

## Talking to banjax-go from an existing Nginx (or other) setup

You'll want to read the sample `nginx.conf` under `supporting_containers/nginx` and understand
how it works.

An incoming request matches a location block like this. The `proxy_pass` directive
sends the request to banjax-go.
```
location / {
    proxy_pass http://127.0.0.1:8081/auth_request?;
}
```

banjax-go responds with one of:
* A challenge page containing JS that will set cookies for authenticating subsequent requests.
  This response gets sent back to the client.
* A response with `X-Accel-Redirect` set to `@access_granted` or `@access_denied`. This header
  tells Nginx not to respond to the client yet, but to perform an internal redirect to one
  of the location blocks called `@access_granted` or `@access_denied`.
```
location @access_denied {
    return 403 "access denied";
}

location @access_granted {
    proxy_pass http://test-origin:8080;
}
```

We're only using this with Nginx, but other proxy servers seem to have a similar mechanism.

## Deploying Nginx + banjax-go in front of an existing web server

The easiest way to get started here would be to edit the sample `nginx.conf` under
`supporting_containers/nginx` to point to your origin server (change all the
`proxy_pass http://test-origin:8080;` lines).

Then use the provided `docker-compose.yml` to start Dockerized instances of Nginx and
banjax-go: `docker-compose up --build nginx banjax-next`.

Now you can make a request through this new Nginx with:
```
curl --header "Host: example.com" http://127.0.0.1:80
```
or
```
curl --resolve example.com:80:127.0.0.1 http://127.0.0.1:80
```

For non-HTTPS requests like shown here, these commands will do the same thing
(namely, ensure an HTTP Host: header gets sent to Nginx so it knows which server
block to use). For HTTPS requests, the second form of the command will also ensure
the hostname gets sent in the TLS SNI field so that Nginx knows which server key to
use for the TLS connection. For a single-site Nginx configuration with
`server_name _;`, you might not have to worry about any of this.

## Running the new Nginx + banjax-go on the same host as your existing server

You'll want to change your existing server to listen on, for example, 127.0.0.1:8080, and
configure the new Nginx to `proxy_pass` to that local address.

Binding on 127.0.0.1 will let the new Nginx connect to it over the loopback interface,
but will keep others from being to connect to it over the internet.

Then configure the new Nginx to listen on 0.0.0.0:80 (and 443).

## Running the new Nginx + banjax-go on a host other than your existing server

You'll need to point your DNS records to the new host's IP address.

And you'll configure the new Nginx to point to your existing server's IP address and port.

And you'll want to use a firewall on the existing host to that only the new Nginx is allowed
to connect to it.

# Talking to Baskerville over a Kafka connection

banjax-go can optionally send and receive messages over a Kafka bus. We use this to
communicate with our Baskerville ML anomaly detection system.

Messages sent on `kafka_command_topic` (from Baskerville to banjax-go):
* `{"name": "challenge_ip", "value": "1.2.3.4", "host": "example.com"}`
  * Tells banjax-go to challenge this IP the next time it requests `example.com`. Requests from
    the IP to other hosts are not affected. `block_ip` works the same way with an nginx block.
    A command without a `host` is dropped.
* `{"name": "altcha_challenge_ip", "value": "1.2.3.4", "host": "example.com"}`
  * Same, with the AltCha challenge. `altcha_challenge_subnet`, `altcha_challenge_session`,
    `altcha_challenge_ua` and `altcha_challenge_all` mirror their `challenge_*` counterparts.
    With `"altcha_click": true` they store an AltChaClickChallenge (one-click checkbox) instead.
* `{"name": "rate_limit_ip", "value": "1.2.3.4", "host": "example.com", "requests_per_minute": 60}`
  * Limits this IP on `example.com`; requests over the limit get a 429. See "API traffic" above.
  See [PSEUDOCODE_DESCRIPTION.md](PSEUDOCODE_DESCRIPTION.md) for the full command list.

Messages sent on `kafka_report_topic` (from banjax-go to Baskerville):
* `{"name": "ip_passed_challenge", "value_ip": "1.2.3.4", "value_site": "example.com"}`
  * Tells Baskerville an IP passed a challenge.
* `{"name": "ip_failed_challenge", [same as above]...}`
  * Tells Baskerville an IP failed a challenge.
* `{"name": "ip_banned", [same as above]...}`
  * Tells Baskerville an IP failed enough challenges to get banned.

The banning threshold is configured with:
```yaml
too_many_failed_challenges_interval_seconds: 10
too_many_failed_challenges_threshold: 3
# AltCha failures are counted and thresholded separately
altcha_too_many_failed_challenges_interval_seconds: 10
altcha_too_many_failed_challenges_threshold: 3
```

Failed challenge bans can be split into two steps:
```yaml
# true: too many failed challenges (any kind) only get an nginx block (403), not an iptables ban
two_step_ban_esculation: true
# true: an ip answered with more than too_many_403_ban_threshold 403s (for any reason)
# within too_many_403_ban_interval_seconds gets an iptables ban. Both default to 10.
too_many_403_ban_to_iptables_ban: true
too_many_403_ban_interval_seconds: 10
too_many_403_ban_threshold: 10
```
With both on, a client that fails too many challenges is first blocked by nginx, and only gets
an iptables ban if it keeps sending requests while blocked. The nginx block
(`X-Banjax-Decision: FailedChallengeBlock`) applies to every host and is checked before the
static lists and every challenge, like the iptables ban it stands in for; only protected ips, ips
allowlisted on the requested host, and a valid password cookie get past it. Protected ips and
ips allowlisted on the requested host are never escalated.

The Kafka connection is configured with:
```yaml
kafka_brokers:
  - "localhost:9092"
kafka_security_protocol: 'ssl'
kafka_ssl_ca: "/etc/banjax/caroot.pem"
kafka_ssl_cert: "/etc/banjax/certificate.pem"
kafka_ssl_key: "/etc/banjax/key.pem"
kafka_ssl_key_password: password
kafka_sasl_mechanism: SCRAM-SHA-512  # or PLAIN, SCRAM-SHA-256, none; the default when unset
kafka_sasl_username: banjax
kafka_sasl_password: dummy           # placeholder: set the real one in .env
kafka_report_topic: 'banjax_report_topic'
kafka_command_topic: 'banjax_command_topic'
```

SASL username/password auth is used by both the command reader and the report writer, on
top of the TLS client certificate when `kafka_ssl_cert` is set. `KAFKA_SASL_MECHANISM`,
`KAFKA_SASL_USERNAME` and `KAFKA_SASL_PASSWORD` in the untracked `.env` (loaded through
docker-compose `env_file`) override the yaml values, so the real password never needs to be in
the config file. Without a username and password there is no SASL; with them, the mechanism
defaults to `SCRAM-SHA-512`. `KAFKA_SASL_MECHANISM=none` (or `kafka_sasl_mechanism: none`)
turns SASL off even when a username and password are set, for a broker that has no password
yet; an empty value in `.env` cannot do this, as empty values do not override the yaml. The
TLS client certificate is a separate setting and still applies. Banjax refuses to load a config with only one of username and
password, or an unknown mechanism, and logs a warning for `PLAIN` without TLS.

# Sample Configuration

Note: See `banjax-config.yaml` in the repo for full example

```yaml
config_version: 2020-12-15_12:35:38
global_decision_lists:         # static allow/challenge/block decisions (global)
  allow:
  - 20.20.20.20
  block:
  - 30.40.50.60
  challenge:
  - 8.8.8.8
per_site_decision_lists:       # static allow/challenge/block decisions (per-site)
  example.com:
    allow:
    - 20.20.20.20
    block:
    - 30.40.50.60
    challenge:
    - 8.8.8.8
protected_ips:                 # ips/CIDRs never blocked (nginx or iptables) or rate limited
- 10.0.0.1                     # (429) from any source; challenges still apply
- 192.168.100.0/24             # IPv4-mapped forms like ::ffff:192.168.100.0/120 also work
iptables_ban_seconds: 10       # how long an iptables ban lasts
iptables_unbanner_seconds: 5   # how often the unbanning task runs
kafka_brokers:
- localhost:9092
password_hashes:               # for password_protected_paths
  example.com: <base64 string> 
password_protected_paths:      # for password_protected_paths (see "How paths are matched")
  example.com:
  - wp-admin
per_site_regexes_with_rates: # fail2ban-like challenging/blocking (per-site)
  example.com:
  - decision: block
    hits_per_interval: 10
    interval: 120
    name: UNNAMED RULE
    regex: 'GET \/search\/.*'
regexes_with_rates:            # fail2ban-like challenging/blocking (global)
- decision: block
  hits_per_interval: 0
  interval: 1
  regex: .*blockme.*
  rule: instant block
- decision: challenge
  hits_per_interval: 0
  interval: 1
  regex: .*challengeme.*
  rule: instant challenge
server_log_file: /var/log/banjax/banjax-format.log  # nginx log file with specific format
```

---

<a rel="license" href="http://creativecommons.org/licenses/by/4.0/">
<img alt="Creative Commons Licence" style="border-width:0" src="https://i.creativecommons.org/l/by/4.0/80x15.png" /></a><br />
This work is copyright (c) 2020, eQualit.ie inc., and is licensed under a <a rel="license" href="http://creativecommons.org/licenses/by/4.0/">Creative Commons Attribution 4.0 International License</a>.
