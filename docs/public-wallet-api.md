# Public wallet API

The C++ node can run a second, restricted RPC listener for public wallet clients. It is separate from the normal RPC listener: the normal listener keeps its existing address and control settings, while the public listener only accepts wallet-facing reads, signed block submission, Bitcoin deposit lookup, and bounded work generation.

Enable it in `config-rpc.toml`:

```toml
[public_wallet_api]
enable = true
address = "::1"
port = 28176
requests_per_minute = 120
work_requests_per_minute = 30
max_concurrent_work = 8
trust_forwarded_for = false
```

The node binds this listener only to a loopback address. It speaks plain HTTP and has no client login, so put an HTTPS reverse proxy in front of it and expose only the proxy to the Internet. The normal RPC and WebSocket listener settings are independent and unchanged. On the `fastcoin-test` profile the usual ports are 28076 for regular RPC, 28078 for WebSocket, and 28176 for this public HTTP listener.

By default, rate limits use the address of the direct TCP peer. Behind a reverse proxy, that means all website visitors share the proxy's limit. To apply the configured per-minute limits to each visitor, set `trust_forwarded_for = true` on this public listener and have the trusted loopback proxy overwrite `X-Forwarded-For` with the visitor's actual IP (for Nginx, use `proxy_set_header X-Forwarded-For $remote_addr;`). Do not append or pass through a client-supplied value. This setting only changes rate-limit identity on the public wallet listener; it does not affect normal RPC or WebSocket behavior. The proxy should also enforce its own per-client limits. If the wallet uses live updates, route WebSocket upgrades to the node's separate WebSocket listener and keep that listener private too.

The public RPC action allowlist is `account_history`, `account_info`, `accounts_balances`, `accounts_frontiers`, `accounts_receivable`, `active_difficulty`, `block_count`, `block_info`, `blocks_info`, `confirmation_quorum`, `delegators_count`, `fastcoin_deposits`, `process`, `receivable`, `representatives_online`, `version`, and `work_generate`. Forced processing and RPC v2 are rejected. `blocks_info.receive_hash` is disabled on this listener because it can require an unbounded ledger walk when the receive index is unavailable. Wallet administration, key import/export, password operations, node stop, and other control RPCs are not available on this listener.

Requests are limited per peer address (or trusted forwarded client IP, when enabled) to 120 total and 30 work-generation requests per minute by default. Work generation is also limited to eight concurrent requests across all clients. Bodies are capped at 1 MiB. Operators can adjust the per-address limits in the config, but should keep a global concurrency limit and add stricter per-client limits at the reverse proxy.

The public API does not access the node's local wallet. Wallet clients retain their signing keys and submit signed blocks through `process`; the node still verifies signatures and block validity. Its `version` response removes `node_representative` because the regular node response derives that value from the local wallet. Website users should set a representative in wallet settings. `fastcoin_deposits` can reveal which Bitcoin addresses are being checked to the node operator and configured SPV providers, so users should understand that their chosen backend sees those queries.

Public `account_history`, `receivable`, and `accounts_receivable` requests receive a default result limit of 1,000 records and a ledger traversal budget of 1,000 records per account. Public account-balance, account-info, and delegator-count reads use the same per-account scan budget. History offsets also have a bounded lookup walk when the height index is unavailable. Explicit history and receivable counts above 1,000 are rejected. These limits prevent filtered or sorted requests from scanning unbounded ledger state. Responses that perform a budgeted scan include `scan_complete`; a value of `0` means the safety budget stopped the scan before it could return a complete result. Clients should narrow the query and retry in that case.

## Reverse proxy example

The website wallet expects same-origin HTTP at `/rpc` and WebSocket upgrades at `/ws`. Keep the node's normal RPC and WebSocket ports private. For a host-networked Nginx instance, the relevant locations are:

```nginx
location = /rpc {
  client_max_body_size 1m;
  proxy_pass http://[::1]:28176/;
  proxy_http_version 1.1;
  proxy_set_header Host $host;
  proxy_set_header X-Forwarded-For $remote_addr;
}

location = /ws {
  proxy_pass http://[::1]:28078/;
  proxy_http_version 1.1;
  proxy_set_header Upgrade $http_upgrade;
  proxy_set_header Connection "upgrade";
  proxy_read_timeout 1h;
}
```

If a separate HTTPS ingress sits in front of this Nginx instance, configure that ingress to discard any client-supplied `X-Forwarded-For` and set the header to the actual visitor IP. Since the wallet Nginx listener is loopback-only, configure its real-IP module to trust only the local ingress address and read the sanitized header. Then `$remote_addr` in the `/rpc` location is the visitor address sent to the node. Without that trusted real-IP setup, all visitors are rate-limited as the ingress host. Never trust forwarded headers from arbitrary Internet clients. Keep TLS at the public ingress and restrict access to the loopback Nginx listener.

The website also needs the node's WebSocket listener. Bind it to loopback and set `allow_all_local_accounts = false` and `allow_work_topic = false` under `[node.websocket]` before proxying `/ws` publicly. This prevents subscribers from asking for additional confirmations involving the node's locally stored wallet accounts or observing work roots generated by the node. Subscribers can still receive confirmations for accounts they explicitly request. Fastcoin `fast_` account filters are accepted on Fastcoin networks and normalized for the node's internal ledger. WebSocket input is limited to 64 KiB per message, 20 JSON nesting levels, and 4,096 retained confirmation filters. Each session is closed if its posted and queued outbound confirmations exceed 256 messages, 2 MiB, or 512 KiB for one message. Both settings default to `true` to preserve private listener behavior; disable them when proxying WebSocket access publicly.

With `trust_forwarded_for = true`, the public listener uses the forwarded IP for its per-minute buckets. This does not change the direct-peer accounting for the regular RPC listener. The public listener is restricted to loopback, so a proxy in another container must share the node's network namespace to reach it. Do not publish the node's raw RPC ports.

## Bitcoin lookup capacity

`fastcoin_deposits` requests share the node-wide lookup cap configured in `config-node.toml` under `[node]`:

```toml
[node]
fastcoin_bitcoin_max_concurrent_deposit_lookups = 16
```

The value accepts 1 through 128 and defaults to 16. This cap is shared by public and regular RPC clients. Increasing the public API's HTTP request limits does not increase this cap; tune the two limits independently. See [Bitcoin SPV providers](bitcoin-spv-providers.md) for provider behavior and capacity guidance.
