# Agent instructions

## macOS node and wallet runs

- The experimental `NANO_MACOS_TCP_SEND_COROUTINE_OPTNONE_WORKAROUND` CMake option (off by default) applies Clang's `optnone` attribute to three TCP send coroutines and is limited to Apple Clang on macOS.
- A multi-I/O-thread coroutine crash was reproduced on one Intel Mac setup. Initial workaround evidence came from a separate Nano V28.2 source; a later Fastcoin run with the workaround enabled still crashed after about 15 minutes. If a similar issue occurs on macOS, the opt-in workaround may be investigated, but it is not a confirmed fix and should not be assumed necessary on other Macs.
- The workaround is off by default. If a similar optimization-sensitive multi-I/O-thread crash is reproduced on macOS, developers may enable it for investigation; do not treat the one-machine result as a recommendation for all Macs.
- The workaround changes optimization in the TCP send coroutines, not node I/O-thread configuration. Use each machine's normal runtime settings unless a specific reproduction is testing another value.
- Before reporting a macOS node as running, confirm its effective I/O thread count from the startup log or configuration.
