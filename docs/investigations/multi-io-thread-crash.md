# V28.2 multi-I/O-thread crash investigation

**Status:** Active; root cause not confirmed
**Updated:** 2026-12-16 (Australia/Perth)
**Scope:** Reproduce the macOS node crash with the official Nano V28.2 source and Fastcoin, compare storage backends and I/O-thread counts, and narrow the shared failure path.

## Current assessment

- The failure is reproducible in official V28.2 with both LMDB and RocksDB. It is not specific to the database backend.
- Optimized builds crash with two or four I/O threads within roughly 10–12 seconds of beta peers arriving. One-thread controls have remained healthy under active beta traffic for more than five minutes.
- LLDB is not required to trigger the issue: ordinary runs exit with code 139, and one LLDB run caught macOS malloc aborting on a double free.
- The symbolized stacks point into Boost.Asio C++20 awaitable/coroutine handling, reached through Nano's shared TCP send path. This identifies where the crash manifests, not yet why.
- A two-thread binary with only `tcp_channel.cpp` compiled at `-O0` survived five minutes. The same translation unit at `-O1` crashed in about 10 seconds. Two separate two-thread `-O2 -fno-inline` runs then survived 5m15s and 5m25s with four peers and active confirmations. This points more specifically at inlining or a timing change caused by inlining. The result repeated, but no source-level cause is proven.
- Marking `start_sending()`, `run_sending()`, and `send_one()` individually `noinline` at normal `-O2` did not preserve that result: the fresh RocksDB/beta/two-thread run exited with code 139 about 13 seconds after startup, after representatives were discovered and block processing began. These temporary attributes have been reverted.
- Applying `optnone` to all three coroutine bodies together kept the fresh RocksDB/beta/two-thread node up for 12m11s with four peers and active confirmation; it reached 916,847 cemented and 945,836 total blocks in the final sample, then stopped cleanly on SIGINT.
- Individual isolation shows the three are not all needed to clear the requested five-minute bar: `run_sending()` alone stayed up for over 14 minutes with beta traffic, but later exited 139. `start_sending()` alone and `send_one()` alone each exited 139 within roughly a minute after startup. So `run_sending()` alone delayed the crash substantially, but it is not a reliable long-term workaround.
- A fresh mainnet RocksDB run with four I/O threads and `optnone` on all three coroutine bodies stayed up without a crash and stopped cleanly on SIGINT. At the 20-minute sample it had 350,351 cemented and 355,320 total blocks; at the final sample after 26m55s it had 519,694 cemented and 524,965 total blocks, with 107 peers. Bootstrap peers remained at zero in the periodic monitor samples, so it had not synced the full ledger. The mainnet monitor estimate during this investigation was about 227M cemented blocks ([NanoTicker](https://www.nanoticker.org/)).
- The three `optnone` attributes are guarded by the opt-in CMake option `NANO_MACOS_TCP_SEND_COROUTINE_OPTNONE_WORKAROUND`, which is off by default and limited to Apple Clang on macOS. A Fastcoin Qt wallet built with the option enabled still crashed on the affected Intel Mac after 14m47s under its normal default I/O-thread settings. The crash was in `nano::async::cancelled()` on an I/O worker, with Boost.Asio awaitable and strand frames beneath it. The option is therefore not a reliable fix; the report does not identify which caller of `cancelled()` was active or establish the underlying cause.
- The Dec 16 Fastcoin run loaded a 104-block testnet ledger, connected to one preconfigured peer, and remained stable for about 14m47s before `EXC_BAD_ACCESS` at address zero. Its crashed frame was `nano::async::cancelled() (.resume) + 8`, followed by Boost.Asio awaitable pumping and strand execution. The local binary UUID matched the reported wallet, and the build cache confirms the workaround option was on. `NANO_IO_THREADS` and `[node].io_threads` were unset, so this was a default-thread-count run. This reproduces the same broad multi-threaded coroutine failure class, but the stack does not prove it is the same specific TCP send-path failure seen in earlier experiments.
- Enabling only Boost.Asio's historical `noinline` attribute on `use_awaitable` initialization for Apple Clang 15, with `tcp_channel.cpp` otherwise back at normal `-O2`, did **not** prevent the crash: RocksDB/two-thread beta exited 139 about 11 seconds after peers arrived. The broad translation-unit `-fno-inline` experiment and this narrow workaround have different outcomes.
- Marking only Nano's `async::condition::wait_for()` helper `noinline`, with normal optimized TCP code, also did **not** stabilize the run. RocksDB/two-thread beta exited with code 134 (abort) shortly after representative discovery. The node log has no allocator/assertion text, so the abort stack/message still needs capture.
- Under LLDB, the same `condition::wait_for()`-noinline variant stopped with `EXC_BAD_ACCESS` in Boost.Asio `awaitable_frame_base::pop_frame()` at `awaitable.hpp:485`, while an I/O worker completed a timer wait. The invalid access was while restoring `caller_->attached_thread_`; this points to corrupted/stale awaitable frame linkage, but does not identify who first corrupted it. LLDB changes the visible signal from the ordinary run's code 134, so the debugger is exposing the failure rather than being required to trigger it.
- Current working hypothesis: an optimization-sensitive coroutine lifetime/resumption defect in the TCP send path or its interaction with Boost.Asio and the Apple Clang 15 toolchain. No source-level root cause or fix has been established.

## Test environment

- Source: official Nano node tag `V28.2`, commit `0d8eea4524b8da626cbab50c286c48eae25c76a9` (`0d8eea4`), isolated checkout under `source/`.
- Build host: Intel iMac (model iMac20,1), 8 GB RAM, macOS Sonoma 14.8.4, Apple Clang 15.0.0, Boost 1.86.0.
- Network: Nano beta network, with a fresh data directory for each run and a unique peering port.
- Every run set `NANO_IO_THREADS` and the matching `[node].io_threads` setting. Logs confirm the environment override.
- All source, binaries, node data, and logs for this investigation are under this worktree's `build/multi-io-investigation/` directory.
- Release and symbol-enabled node builds were run with `nice`; the three coroutine annotations are controlled by an opt-in CMake option and remain disabled by default.

## Reproduction matrix

## Workarounds tested

For this investigation, a run that remains alive for at least five minutes with beta peers and active confirmation traffic counts as a pass. The ordinary optimized two-thread build usually fails in 10–12 seconds, so five-minute survival is meaningful evidence but does not establish long-term reliability.

For the five-minute threshold, all three are not required in the single run observed: `run_sending()` alone lasted more than 14 minutes. It eventually crashed, so that result is not evidence of a durable workaround.

| Change | Evidence | Assessment |
| --- | --- | --- |
| Compile only `tcp_channel.cpp` at `-O2 -fno-inline` | Two separate RocksDB/two-I/O-thread runs survived 5m15s and 5m25s under beta traffic and stopped cleanly. | Best current workaround candidate; repeatable, but only locally confirmed for V28.2, RocksDB, and this Intel Mac. |
| Mark `tcp_channel::start_sending()`, `run_sending()`, and `send_one()` `optnone`; compile the rest of `tcp_channel.cpp` at normal `-O2` | One fresh beta run survived 12m11s with four peers and active confirmation; stopped cleanly on SIGINT. | Promising narrower candidate; only one run so far. It suggests the effective change involves optimization inside these coroutine bodies, while `noinline` on the same functions alone was insufficient. |
| Mark only `tcp_channel::start_sending()` `optnone` | Fresh beta run exited with code 139 within about 20 seconds, shortly after representative discovery. | Failed. |
| Mark only `tcp_channel::run_sending()` `optnone` | Fresh beta run remained active for more than 14 minutes with four peers and block confirmation, then exited with code 139. | Clears the five-minute threshold by itself, but not a durable fix; this run later reproduced the crash. |
| Mark only `tcp_channel::send_one()` `optnone` | Fresh beta run exited with code 139 within the first minute, shortly after representative discovery. | Failed. |
| Compile only `tcp_channel.cpp` at `-O0` | One RocksDB/two-I/O-thread run survived five minutes under beta traffic and stopped cleanly. | Also passed the threshold once; less repeated evidence and larger performance cost. |
| Compile only `tcp_channel.cpp` at `-O1` | Crashed with code 139 in about 10 seconds. | Failed. |
| Mark only `tcp_channel::start_sending()`, `run_sending()`, and `send_one()` `noinline`; compile the rest at normal `-O2` | Fresh RocksDB/beta/two-I/O-thread run exited with code 139 about 13 seconds after startup. | Failed. Narrowing the workaround to these three coroutine functions was insufficient. |
| Mark only Asio `use_awaitable::do_init()` `noinline` | Crashed with code 139 in about 11 seconds. | Failed; the historical Apple-Clang workaround did not transfer to this reproduction. |
| Mark only Nano `async::condition::wait_for()` `noinline` | Aborted with code 134; under LLDB, faulted in Asio `awaitable_frame_base::pop_frame()`. | Failed. |
| Set node I/O threads to 1 | LMDB and RocksDB each stayed up for more than five minutes with beta traffic. | Runtime configuration workaround with strongest simplicity; does not diagnose the multi-thread failure. |

These are diagnostic workarounds, not production recommendations: we have not tested longer durations, other macOS releases, other compiler versions, or other machines. The failed function-level experiment suggests the whole-TU flag's effect is broader than suppressing inlining at those three coroutine entry points, or that it changes timing elsewhere in the translation unit.

| Backend | I/O threads | Binary/settings | Result |
| --- | ---: | --- | --- |
| LMDB | 4 | Normal Release build, beta | Repeated code 139 crash shortly after beta representatives arrived. |
| LMDB | 4 | Normal Release build under LLDB, beta | macOS allocator reported `Double free`; aborting I/O thread stack included `nano::transport::tcp_channel::run_sending()`. |
| LMDB | 4 | RelWithDebInfo (`-O2`) under LLDB, beta | `EXC_BAD_ACCESS` in `boost::asio::detail::awaitable_thread::entry_point()` with null `this`; another I/O thread faulted copying the callback in `tcp_socket::async_write()`. |
| LMDB | 1 | Beta, fresh data | Stayed up 5m16s with peers and beta block processing; stopped cleanly. |
| RocksDB 9.7.2 | 4 | Normal run, beta | Exited 139 about 11 seconds after launch, after beta representative discovery. |
| RocksDB 9.7.2 | 4 | RelWithDebInfo under LLDB, beta | I/O threads stopped in Asio `awaitable_thread::entry_point()` during coroutine final suspension; one in `nano::async::condition::wait_for()`. |
| RocksDB 9.7.2 | 1 | Beta, fresh data | Stayed up 5m10s with four peers; reported 374,974 confirmed blocks at the five-minute sample; stopped cleanly. |
| RocksDB 9.7.2 | 2 | Normal RelWithDebInfo (`-O2`), beta | Exited 139 about 12 seconds after launch. |
| RocksDB 9.7.2 | 2 | `tcp_channel.cpp` only at `-O0`; other objects unchanged | Stayed up five minutes with four peers and active block confirmation; stopped cleanly. |
| RocksDB 9.7.2 | 2 | `tcp_channel.cpp` only at `-O1`; other objects unchanged | Exited 139 about 10 seconds after beta representatives arrived. |
| RocksDB 9.7.2 | 2 | Three TCP channel coroutine functions (`start_sending`, `run_sending`, `send_one`) marked `noinline`; normal `-O2` elsewhere | Fresh beta run on port 55283 exited 139 about 13 seconds after startup, after representative discovery and block processing began. |
| RocksDB 9.7.2 | 2 | Same three coroutine bodies marked `optnone`; normal `-O2` elsewhere | Stayed up 12m11s on beta with four peers and active confirmations; final sample had 916,847 cemented and 945,836 total blocks; stopped cleanly. |
| RocksDB | 4 | Mainnet, three TCP channel coroutine bodies marked `optnone`, fresh ledger, port 57777 | Stayed up without a crash. At 20m01s: 350,351 cemented / 355,320 total. At clean stop after 26m55s: 519,694 cemented / 524,965 total, 107 peers. Bootstrap peer count remained zero, so it was not synced. |
| RocksDB 9.7.2 | 2 | Only `tcp_channel::start_sending()` marked `optnone` | Exited 139 within about 20 seconds after startup. |
| RocksDB 9.7.2 | 2 | Only `tcp_channel::run_sending()` marked `optnone` | Stayed up for more than 14 minutes with four peers and active confirmations, then exited 139. |
| RocksDB 9.7.2 | 2 | Only `tcp_channel::send_one()` marked `optnone` | Exited 139 within the first minute after startup. |
| RocksDB 9.7.2 | 2 | `tcp_channel.cpp` only at `-O2 -fno-inline`; other objects unchanged | Two runs stayed up 5m15s and 5m25s with four peers and active confirmations; both stopped cleanly. |
| RocksDB 9.7.2 | 2 | Normal `-O2` plus only Asio's `use_awaitable::do_init` noinline workaround enabled for Apple Clang 15 | Exited 139 about 11 seconds after beta representatives arrived. Temporary header edit has since been reverted. |
| RocksDB 9.7.2 | 2 | Only Nano `async::condition::wait_for()` marked `noinline`; otherwise normal optimized build | Exited 134 (abort) shortly after beta representative discovery; no message was written to the node log. |
| RocksDB 9.7.2 | 2 | Same `condition::wait_for()`-noinline build under LLDB | Stopped on `EXC_BAD_ACCESS` in Asio `awaitable_frame_base::pop_frame()` at `awaitable.hpp:485`, restoring a corrupted/invalid caller frame link. |

## Additional investigation (2026-12-15)

- The node uses one shared `io_context`; `thread_runner` calls `io_context.run()` from the configured number of I/O worker threads. TCP channels and sockets each create an Asio strand from that context's executor. The channel send coroutine is spawned on its strand, and socket reads/writes bind completion handlers to the socket strand. This is the intended Asio serialization pattern, so the crash is not explained by an obvious missing strand at the observed send path.
- The most similar upstream search result was [Boost.Asio issue #346](https://github.com/boostorg/asio/issues/346), which reports a coroutine resuming outside its strand in a custom completion operation. Its reproducer manually invokes a handler from a detached worker thread and is based on stackful `boost::asio::spawn`; this node's failing path uses C++20 `awaitable` and binds socket completions to a strand. Treat it as a related failure pattern only, not a match or a known explanation.
- A newer Nano development PR, [#5266](https://github.com/nanocurrency/nano-node/pull/5266), identifies a separate `async::task` lifecycle hazard: move-assigning over a running task discards its future handle while the coroutine can continue using its owner. V28.2 has the unchecked move assignment, so this is worth auditing. In the V28.2 call sites found so far, the two assignments are `tcp_channel::start()` and `tcp_listener::start()`: the channel starts from its constructor, and listener start asserts its task is not already joinable. That makes the reported overwrite hazard a real weakness in the shared helper, but not an established trigger for these crashes. The PR also adds join guards for calls from the same I/O context or after that context stops; the reproduction crashes occur during active traffic, not during shutdown or join.
- The upstream Nano V28.2 release notes do not list a multi-I/O-thread coroutine crash among the release's known fixes. The issue search did not surface a Nano report matching these stacks. This is a limited search result, not evidence that no report exists.
- The only compiler available locally is Apple Clang 15.0.0 from Command Line Tools. No alternate Clang version is installed for a compiler comparison.
- The function-level `noinline` run used a fresh data directory at `build/multi-io-investigation/run-data-rocksdb-2io-narrow-noinline/`, RocksDB, beta, two I/O threads, and peering port 55283. The sandboxed launches failed to open the LMDB wallet store with `Operation not permitted`; the user-requested node run was then launched with elevated execution, still writing data and logs only inside the worktree. It started with the expected `NANO_IO_THREADS=2` override and exited 139 about 13 seconds after launch. The node log ends at 02:55:08 local after a 02:54:55 start; the launch session returned exit code 139.
- Two pre-existing root-level crash artifacts were inspected. `nano_node_crash_report.txt` is an old RocksDB trace containing repeated unusable symbol names, and `nano_node_backtrace.dump` is a 216-byte binary blob without decodable stack information. Neither adds reliable evidence to this investigation.

The current evidence therefore remains consistent with an optimization-sensitive coroutine lifetime/resumption problem, but neither the upstream Asio issue nor a compiler bug has been established as the cause.

The `-O0`, `-O1`, and `-O2 -fno-inline` variants are diagnostic builds made in `source/build-symbols/`. The original symbol-enabled optimized binary was copied to `source/build-symbols/nano_node-relwithdebinfo` before these experiments. The generated `build.ninja` in that diagnostic build directory was edited only to change the compile flags for `tcp_channel.cpp`.

## Stack and source locations

- In `nano/node/transport/tcp_channel.cpp`, `run_sending()` awaits `send_one()` for queued messages, and `send_one()` invokes `tcp_socket::async_write()`.
- LLDB's symbolized LMDB run located one fault at `tcp_channel.cpp:130` while `send_one()` reached coroutine final suspension; the stack then entered Boost.Asio's awaitable frame machinery (`awaitable.hpp:703`).
- Another I/O thread was faulting at `tcp_socket.cpp:169`, copying the callback captured by the posted write handler.
- The RocksDB LLDB run similarly stopped in `nano::async::condition::wait_for()` at `async.hpp:121`, again while Asio's `awaitable_thread::entry_point()` had a null `this`.
- Nano's async unit-test fixture at `nano/core_test/async.cpp:17-24` creates `thread_runner` with one I/O thread. Its `task_join_multithread` test uses several waiter threads but still runs the `io_context` on one thread, so it does not cover multi-threaded I/O execution.

## Artifacts

- Isolated source checkout: `source/`
- Original Release binary: `source/build/nano_node`
- Original RelWithDebInfo binary backup: `source/build-symbols/nano_node-relwithdebinfo`
- Current diagnostic binary: `source/build-symbols/nano_node`
- Function-level noinline diagnostic binary: `source/build-symbols/nano_node-tcp-channel-coroutines-noinline` (the regular diagnostic binary was restored from the saved baseline afterward)
- Coroutine `optnone` diagnostic binary: `source/build-symbols/nano_node-tcp-channel-coroutines-optnone`
- Isolated `optnone` binaries: `source/build-symbols/nano_node-start-sending-optnone`, `source/build-symbols/nano_node-run-sending-optnone`, and `source/build-symbols/nano_node-send-one-optnone`
- Isolated `optnone` run output: `build/multi-io-investigation/run-data-rocksdb-2io-start-optnone/console.log`, `build/multi-io-investigation/run-data-rocksdb-2io-run-optnone/console.log`, and `build/multi-io-investigation/run-data-rocksdb-2io-send-optnone/console.log`
- Function-level noinline run log: `build/multi-io-investigation/run-data-rocksdb-2io-narrow-noinline/log/log_2026-12-15_02-54-54_810257.log`
- Coroutine `optnone` run log: `build/multi-io-investigation/run-data-rocksdb-2io-tcp-optnone/console.log`
- Four-thread mainnet run log: `build/multi-io-investigation/run-data-mainnet-rocksdb-4io-3optnone-20m/console.log`
- Repeated optimized LMDB double-free stack: `source/lldb-v28.2-crash-3.txt`
- Symbolized LMDB crash: `source/lldb-v28.2-symbolized.txt`
- Earlier full optimized LLDB capture: `source/lldb-v28.2-crash-3.txt`
- Node logs are in each run's `run-data-*/log/` directory. The two no-inline runs are `source/run-data-rocksdb-2io-noinline/log/log_2026-12-15_01-59-09_661782.log` and `source/run-data-rocksdb-2io-noinline-repeat/log/log_2026-12-15_02-05-02_233235.log`.

## Open questions / next checks

1. Find which operation first gives the invalid frame linkage; the crash currently surfaces when Asio resumes/completes timer-backed awaitables.
2. Find a way to separate an inlining-related code-generation effect from timing changes; broad `-fno-inline` in `tcp_channel.cpp` repeated as stable, but narrow helper noinline changes did not prevent failure.
3. Compare with a newer Apple Clang toolchain when available; the current build uses Apple Clang 15.0.0.
4. Keep the root cause provisional until a reproducible source-level defect or a sanitizer/debugger allocation history identifies the invalid lifetime or double-free owner.
5. Audit all `async::task` move/assignment and lifecycle call sites against Nano PR #5266, and determine whether another path can overwrite a running task during ordinary multi-threaded traffic.
6. Continue checking the upstream Nano/Boost.Asio history for a report that matches the actual C++20 awaitable + strand path.

## External research lead

Boost.Asio 1.86's local changelog records an older workaround for an apparent Apple Clang coroutine code-generation bug; its source applies `noinline` to `use_awaitable` initialization only for Apple Clang 13. This does not establish that the present Clang 15 failure is the same bug. LLVM also tracked and fixed a separate coroutine final-suspend miscompilation in 2022; that report is a pattern match only, not proof of relevance here: [LLVM issue #56329](https://github.com/llvm/llvm-project/issues/56329).

The callback-based TCP send stack replaces the coroutine send path. The experimental macOS optimization workaround has been removed.
