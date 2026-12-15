# Agent instructions

## macOS node and wallet runs

- The experimental `NANO_MACOS_TCP_SEND_COROUTINE_OPTNONE_WORKAROUND` CMake option (off by default) applies Clang's `optnone` attribute to three TCP send coroutines and is limited to Apple Clang on macOS.
- A multi-I/O-thread coroutine crash was reproduced on one Intel Mac setup. If a similar issue occurs on macOS, this opt-in workaround may be investigated; do not assume it is needed on other Macs or treat it as a confirmed fix. Evidence so far comes from a separate Nano V28.2 source, not this Fastcoin branch.
- The workaround is off by default. If a similar optimization-sensitive multi-I/O-thread crash is reproduced on macOS, developers may enable it for investigation; do not treat the one-machine result as a recommendation for all Macs.
- The workaround changes optimization in the TCP send coroutines, not node I/O-thread configuration. Use each machine's normal runtime settings unless a specific reproduction is testing another value.
- Before reporting a macOS node as running, confirm its effective I/O thread count from the startup log or configuration.
