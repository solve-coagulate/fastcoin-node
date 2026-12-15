# Agent instructions

## macOS node and wallet runs

- `nano/node/transport/tcp_channel.cpp` applies Clang's `optnone` attribute to `tcp_channel::start_sending()`, `run_sending()`, and `send_one()` as a workaround for the optimization-sensitive multi-I/O-thread crash.
- The three-function workaround is promising, not confirmed as a durable fix on this branch: it was tested on Nano V28.2, where a four-thread mainnet run stayed up for 26m55s but did not sync the ledger. Do not remove these attributes without repeating the crash investigation.
- For macOS builds without these attributes, or when stability is uncertain, use one node I/O thread: set `NANO_IO_THREADS=1` and, with a dedicated data directory, `io_threads = 1` in `[node]` in `config-node.toml`.
- Before reporting a macOS node as running, confirm its effective I/O thread count from the startup log or configuration.
