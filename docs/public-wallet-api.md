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

The node binds this listener only to a loopback address. It speaks plain HTTP and has no client login, so put an HTTPS reverse proxy in front of it and expose only the proxy to the Internet. The normal RPC and WebSocket listener settings are independent and unchanged.

By default, rate limits use the address of the direct TCP peer. Behind a reverse proxy, that means all website visitors share the proxy's limit. To apply the configured per-minute limits to each visitor, set `trust_forwarded_for = true` on this public listener and have the trusted loopback proxy overwrite `X-Forwarded-For` with the visitor's actual IP (for Nginx, use `proxy_set_header X-Forwarded-For $remote_addr;`). Do not append or pass through a client-supplied value. This setting only changes rate-limit identity on the public wallet listener; it does not affect normal RPC or WebSocket behavior. The proxy should also enforce its own per-client limits. If the wallet uses live updates, route WebSocket upgrades to the node's separate WebSocket listener and keep that listener private too.

The public RPC action allowlist is `account_history`, `account_info`, `accounts_balances`, `accounts_frontiers`, `accounts_receivable`, `active_difficulty`, `block_count`, `block_info`, `blocks_info`, `confirmation_quorum`, `delegators_count`, `fastcoin_deposits`, `process`, `receivable`, `representatives_online`, `version`, and `work_generate`. Forced processing and RPC v2 are rejected. Wallet administration, key import/export, password operations, node stop, and other control RPCs are not available on this listener.

Requests are limited per peer address (or trusted forwarded client IP, when enabled) to 120 total and 30 work-generation requests per minute by default. Work generation is also limited to eight concurrent requests across all clients. Bodies are capped at 1 MiB. Operators can adjust the per-address limits in the config, but should keep a global concurrency limit and add stricter per-client limits at the reverse proxy.

The public API does not access the node's local wallet. Wallet clients retain their signing keys and submit signed blocks through `process`; the node still verifies signatures and block validity. `fastcoin_deposits` can reveal which Bitcoin addresses are being checked to the node operator and configured SPV providers, so users should understand that their chosen backend sees those queries.
