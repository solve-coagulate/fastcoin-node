#!/usr/bin/env python3
"""Run a Fastcoin Testnet4 node and its verifier in the foreground."""

import argparse
from pathlib import Path
import signal
import subprocess
import sys
import time


ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("node_binary", type=Path)
    args = parser.parse_args()
    node = args.node_binary.resolve()
    if not node.is_file():
        parser.error(f"node binary not found: {node}")

    data = ROOT / "build" / "fastcoin-test"
    commands = [
        ("verifier", ["sh", ROOT / "tools/run_fastcoin_electrum_verifier.sh",
                      "--network", "testnet4", "--port", "8761",
                      "--data-dir", data / "electrum"]),
        ("node", [node, "--daemon", "--network", "fastcoin-test",
                  "--data_path", data / "node"]),
    ]
    stopped = False

    def stop(signum, frame):
        nonlocal stopped
        stopped = True

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    children = []
    try:
        for name, command in commands:
            if stopped:
                return 0
            children.append((name, subprocess.Popen(command, start_new_session=True)))
        while not stopped:
            for name, process in children:
                code = process.poll()
                if code is not None:
                    print(f"{name} exited ({code})", file=sys.stderr)
                    return code if code > 0 else 1
            time.sleep(0.2)
        return 0
    except OSError as exc:
        print(exc, file=sys.stderr)
        return 1
    finally:
        for _, process in children:
            if process.poll() is None:
                process.send_signal(signal.SIGINT)
        deadline = time.monotonic() + 20
        for _, process in children:
            try:
                process.wait(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


if __name__ == "__main__":
    sys.exit(main())
