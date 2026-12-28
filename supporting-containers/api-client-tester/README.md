# api-client-tester

Sends requests the way a native app and a background browser call do, through nginx, banjax and the
log tailer, and checks that they are never answered with a page challenge they can't solve, nor banned
with iptables for it. The decisions themselves are covered by the Go tests; this tool proves the parts
only the real edge has: nginx's headers, the access log the regex rules read, and iptables.

It is a slim container with bash, curl and jq, in the `tools` profile of `docker-compose.yml`, so it
never starts with the stack.

## Running

```sh
scripts/dev up
scripts/dev tool api-client-tester              # every scenario, about a minute
scripts/dev tool api-client-tester api-path     # only scenarios whose name contains "api-path"
```

It needs these entries, which `banjax-config.yaml` has:

```yaml
api_domains:
  api-test.banjax: true
api_paths:
  api-mixed-test.banjax:
    - /api
rate_limit_min_requests_per_minute: 30
sitewide_sha_inv_list:
  api-test.banjax: block
  api-mixed-test.banjax: block
expiring_decision_ttl_seconds: 30
regexes_with_rates:              # the "instant challenge" rule
  - {decision: challenge, hits_per_interval: 0, interval: 1, regex: .*challengeme.*, rule: "instant challenge"}
per_site_regexes_with_rates:     # one rule per host, see banjax-config.yaml
  api-test.banjax: ...
  api-mixed-test.banjax: ...
```

## Scenarios

| Scenario | Client | Should stop |
| --- | --- | --- |
| `api-domain-skips-challenge` | native client on an API domain under a sitewide challenge | no |
| `api-domain-challenge-rule` | native client that trips a `challenge` regex rule on an API domain | yes, 429 JSON on that domain only |
| `api-domain-iptables-rule` | native client that trips an `iptables_block` rule on an API domain, then keeps calling | yes, 403 on that domain only, never iptables |
| `api-path-sitewide` | native client on an API path of a site under a sitewide challenge | no |
| `api-path-budget` | native client on an API path that has a challenge of its own (it trips the `challengeme` rule first) | only over the budget, 429 JSON |
| `api-path-iptables-rule` | native client that trips an `iptables_block` rule on an API path, then keeps calling | yes, 403, never iptables |
| `browser-call-not-banned` | `fetch()` headers on a path outside `api_paths` | yes, 429 `challenge_required`, never banned |
| `page-still-banned` | client that ignores the challenge page | yes, banned as before |

`rate_limit_ip` is not covered here: it needs a Kafka command (see `kafka-cmd-tester`). The Go tests cover it.

## Bans and spacing

Requests are spaced by `REQUEST_GAP_SECONDS`, because the dev config bans an IP that sends more than
22 GETs in 10 seconds. The runner clears its own IP with `POST /unban` through the dev-only `banjax`
vhost before each scenario. If the edge does not answer it waits for the iptables ban to expire.
Status `000` in a failure means no answer, usually an iptables ban.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | every scenario passed |
| 1 | a scenario failed |
| 2 | banjax is not configured for the test hosts, or no scenario matches the filter |
| 3 | the edge can't be reached |

## Environment

| Variable | Default | Purpose |
| --- | --- | --- |
| `EDGE_URL` | `http://nginx` | the edge, on the compose network |
| `API_HOST` | `api-test.banjax` | host in `api_domains` |
| `MIXED_HOST` | `api-mixed-test.banjax` | host with `/api` in `api_paths` |
| `OTHER_HOST` | `foo.test` | host with no rules, to check a decision stays on one site |
| `MIN_REQUESTS_PER_MINUTE` | `30` | must equal `rate_limit_min_requests_per_minute` |
| `REQUEST_GAP_SECONDS` | `0.5` | pause before each request |
