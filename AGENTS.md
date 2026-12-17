# Agent instructions

## TCP socket changes and derived branches

Use default build and runtime settings for this branch and its descendants on all machines. The TCP socket changes address the earlier multi-I/O-thread issues.

- Leave `NANO_IO_THREADS` unset and omit `io_threads` from TOML.
- Do not add or enable the macOS coroutine workaround.
- Verify the effective I/O thread count in startup logs when running the node.
- Keep investigation logs, test artifacts and build outputs inside the repository.
