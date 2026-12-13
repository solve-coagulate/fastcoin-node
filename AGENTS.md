# Agent instructions

## macOS node and wallet runs

- Always launch Fastcoin GUI wallets and daemon nodes on macOS with one node I/O thread. Set `NANO_IO_THREADS=1` in the process environment and, when using a dedicated data directory, set `io_threads = 1` in `[node]` in `config-node.toml` too.
- This is a required runtime setting for this project: multi-threaded I/O has repeatedly crashed in local macOS runs. Do not follow older guidance that recommends multiple I/O threads; update that guidance when encountered.
- Before reporting a macOS node as running, confirm its startup log reports `IO threads overridden by NANO_IO_THREADS environment variable: 1` or inspect its effective node configuration.
