"""Measure what an MCP server costs an agent before it does any work.

Usage:
    python scripts/measure_mcp.py <server command...>

Examples:
    python scripts/measure_mcp.py python -m antardrishti mcp
    python scripts/measure_mcp.py node node_modules/rea-agents/scripts/rea.mjs mcp

Prints the number of tools, the size of the tools/list response, a rough token
estimate (bytes / 4), how the bytes split between descriptions, input and
output schemas, and how many $ref / const keywords strict clients must handle.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time


def main() -> int:
    cmd = sys.argv[1:]
    if not cmd:
        print(__doc__)
        return 2
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

    def send(obj: dict) -> None:
        proc.stdin.write((json.dumps(obj) + "\n").encode())
        proc.stdin.flush()

    def recv(want: int) -> tuple[dict, int]:
        while True:
            line = proc.stdout.readline()
            if not line:
                raise SystemExit("server exited before answering")
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            if msg.get("id") == want:
                return msg, len(line)

    t0 = time.time()
    send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "measure", "version": "1"}}})
    recv(1)
    send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    listed, size = recv(2)
    elapsed = time.time() - t0
    tools = listed["result"]["tools"]
    split = {"description": 0, "inputSchema": 0, "outputSchema": 0, "other": 0}
    for tool in tools:
        for key, value in tool.items():
            split[key if key in split else "other"] += len(json.dumps(value))
    blob = json.dumps(tools)
    largest = sorted(((len(json.dumps(t)), t["name"]) for t in tools), reverse=True)[:5]
    print(f"startup + tools/list: {elapsed:.1f}s")
    print(f"tools: {len(tools)}")
    print(f"tools/list bytes: {size:,} (~{size // 4:,} tokens at 4 bytes/token)")
    print("bytes by field: " + ", ".join(f"{k}={v:,}" for k, v in split.items()))
    refs, consts = blob.count('"$ref"'), blob.count('"const"')
    print(f"$ref: {refs:,}  const: {consts:,}")
    print("largest tools: " + ", ".join(f"{n} ({s:,} B)" for s, n in largest))
    proc.kill()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
