# Agent instructions

## macOS node and wallet runs

- The experimental `NANO_MACOS_TCP_SEND_COROUTINE_OPTNONE_WORKAROUND` CMake option (off by default) applies Clang's `optnone` attribute to three TCP send coroutines and is limited to Apple Clang on macOS.
- A multi-I/O-thread coroutine crash was reproduced on one Intel Mac setup. If a similar issue occurs on macOS, this opt-in workaround may be investigated; do not assume it is needed on other Macs or treat it as a confirmed fix. Evidence so far comes from a separate Nano V28.2 source, not this Fastcoin branch.
- Always launch Fastcoin GUI wallets and daemon nodes on macOS with one node I/O thread, including when this option is enabled: set `NANO_IO_THREADS=1` and, with a dedicated data directory, `io_threads = 1` in `[node]` in `config-node.toml`.
- Before reporting a macOS node as running, confirm its effective I/O thread count from the startup log or configuration.
