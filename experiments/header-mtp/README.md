# Stack-based median-time-past experiment

`stack-mtp-window.patch` replaces the per-header `Vec` allocation used to collect the 11 median-time-past timestamps with a fixed stack array. Sorting and the median selection remain the same. It adds a regression test proving that a candidate at the window median is rejected.

The candidate passed the SPV crate tests and full Fastcoin node build. A clean sync reached 104 cemented blocks with zero unchecked in 64.00 seconds, versus the 63.07-second record; this run did not show an improvement. Benchmark data remains in `target/fastcoin-header-mtp/`.
