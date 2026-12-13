# Agent instructions

## macOS node and wallet runs

- Always launch Fastcoin GUI wallets and daemon nodes on macOS with one node I/O thread. Set `NANO_IO_THREADS=1` in the process environment and, when using a dedicated data directory, set `io_threads = 1` in `[node]` in `config-node.toml` too.
- This is a required runtime setting for this project: multi-threaded I/O has repeatedly crashed in local macOS runs. Do not follow older guidance that recommends multiple I/O threads; update that guidance when encountered.
- Before reporting a macOS node as running, confirm its startup log reports `IO threads overridden by NANO_IO_THREADS environment variable: 1` or inspect its effective node configuration.

## Pushing branches to GitHub

- Check `git remote -v` before pushing. This checkout's `origin` uses HTTPS, and Git uses the macOS `osxkeychain` credential helper. The connected GitHub app account is separate from Git's HTTPS push credentials.
- Remote branches from earlier work do not prove that this shell still has a usable Git credential; credential availability can differ across sessions or expire. Check the active transport and credential helper before concluding why a push worked previously.
- Push a branch with `git push origin <branch>` when Git has a valid GitHub credential. A sandbox/network permission escalation does not supply a missing GitHub login.
- If Git reports `could not read Username for 'https://github.com': Device not configured`, check `gh auth status -h github.com` if the GitHub CLI is installed. If checking `git credential fill`, pipe it through a filter that reports only whether credential fields are present; never print its raw output.
- Restore Git transport authentication before retrying: authenticate GitHub CLI with `gh auth login -h github.com -p https`, then configure Git with `gh auth setup-git`; alternatively configure a working SSH key and switch `origin` to its SSH URL. Verify the selected transport before retrying the push.
- Do not claim a push succeeded unless `git push` succeeds and the remote ref points to the intended commit. Do not recreate commits through GitHub's REST Git-data API as a substitute for pushing; that changes commit IDs and can discard the branch's commit history.
