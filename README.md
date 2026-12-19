# nfa
network filter for agent

## HTTP path allowlist

Use a hostname such as `example.com` to allow every path on that host. Use
`example.com/API` to allow `/API` and paths below it, such as `/API/items`.
Paths are case-sensitive, query strings do not affect matching, and a trailing
slash on a rule is optional. Host wildcards also work with paths, for example
`*.example.com/API`.

Use the same entries in `--allowed-domains`, the allowlist `filter.domains` in
YAML, or the `allowed` array sent to `POST /policy`. DNS resolution works for
path-scoped hosts. Path-scoped rules apply to visible HTTP requests. HTTPS
CONNECT and transparent TLS require a hostname-only rule or an applicable
built-in bypass. An explicit path-scoped rule limits a built-in bypass host
unless a hostname-only rule also allows it.

Run the CLI scenario with `go build -o nfa . && ./e2e/http-path-allowlist.sh`.

## Persisting policy updates

`POST /policy` updates the running proxy policy. To persist those updates to a
YAML file, start the proxy with either:

```sh
nfa proxy --config config.yaml
```

To apply the iptables setup and start the proxy in one command, use:

```sh
nfa proxy --with-setup --config config.yaml
```

To apply or generate the iptables rules separately, pass the same config file:

```sh
nfa setup-iptables --apply --config config.yaml
nfa setup-iptables --output rules.v4 --config config.yaml
```

IPv4 addresses and CIDR ranges in an allowlist are added as direct TCP allows.
They bypass the transparent proxy entirely, so TLS traffic to those ranges is
not inspected or judged by SNI. Domain entries continue to be enforced by the
proxy.

or:

```sh
nfa proxy --policy-store-file config.yaml
```

`--policy-store-file` takes precedence for persistence. When it is omitted,
`--config` is used as the persistence file if present. The runtime policy is
updated only after the policy file is written successfully.

Successful `POST /policy` responses are JSON and include a SHA-256
`fingerprint` of the accepted policy. Configure a synthetic probe separately at
proxy startup with `--canary-domain network-sandbox-canary.invalid` (or
`NETWORK_FILTER_CANARY_DOMAIN`). The host is answered locally only after the
active policy classifies it: a blocked probe returns `403`, while an allowed or
count-mode probe returns `204`. The canary is not part of the policy payload or
its fingerprint, so an unintended policy can change the observed result.

## Chaining to an upstream HTTP proxy

To make nfa forward allowed outbound traffic through another HTTP proxy, start
it with:

```sh
nfa proxy --upstream-proxy http://proxy.example:8080 --config config.yaml
```

The same setting is available as `NETWORK_FILTER_UPSTREAM_PROXY` or
`upstreamProxy` in the YAML config. URLs with Basic auth are supported, for
example `http://user:password@proxy.example:8080`.

## Policy-aware DNS

The proxy also runs a caching DNS forwarder on `127.0.0.1:5353` by default.
With iptables setup enabled, outbound UDP and TCP DNS requests are redirected
to it. Queries for blocked domains receive `REFUSED` without contacting an
upstream resolver. All other outbound UDP and all non-loopback outbound IPv6
are rejected to prevent DNS, QUIC, and IPv6 bypasses.

Configure upstream resolvers and cache limits under `dns` in the YAML config,
or use `--dns-listen` and `--dns-upstream`. Generate IPv6 restore rules with:

```sh
nfa setup-iptables --output rules.v4 --output-ipv6 rules.v6 --config config.yaml
iptables-restore < rules.v4
ip6tables-restore < rules.v6
```
