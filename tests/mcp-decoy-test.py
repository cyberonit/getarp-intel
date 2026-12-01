#!/usr/bin/env python3
"""Hardening checks for the MCP decoy (sensor/mcp/mcp_honeypot.py). Standard library only.

    python3 tests/mcp-decoy-test.py

Starts the decoy on a loopback port and attacks it from several loopback
addresses (127.0.0.x), so the per-address limits can be tested one at a time.
Takes about 30 seconds (one check waits out the body deadline).
"""
import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
DECOY = os.path.join(HERE, "..", "sensor", "mcp", "mcp_honeypot.py")
PORT = 18200 + os.getpid() % 500
fails = []


def check(cond, what):
    print(("  ok    " if cond else "  FAIL  ") + what)
    if not cond:
        fails.append(what)


def conn(src):
    return http.client.HTTPConnection("127.0.0.1", PORT, timeout=30, source_address=(src, 0))


def post(src, body, sid=None, headers=None):
    c = conn(src)
    h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    if sid:
        h["Mcp-Session-Id"] = sid
    h.update(headers or {})
    c.request("POST", "/mcp", body=body if isinstance(body, (bytes, str)) else json.dumps(body), headers=h)
    r = c.getresponse()
    data = r.read()
    out = (r.status, data, r.getheader("mcp-session-id"), r.getheaders())
    c.close()
    return out


def rpc(method, params=None, id_=1):
    return {"jsonrpc": "2.0", "id": id_, "method": method, "params": params or {}}


def rss_mb(pid):
    with open(f"/proc/{pid}/status") as fh:
        for line in fh:
            if line.startswith("VmRSS"):
                return int(line.split()[1]) // 1024
    return -1


def main():
    tmp = tempfile.mkdtemp()
    log = os.path.join(tmp, "mcp.json")
    proc = subprocess.Popen([sys.executable, "-I", DECOY, "--http", "--port", str(PORT)],
                            env=dict(os.environ, HONEYPOT_LOG=log),
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", PORT), timeout=1).close()
                break
            except OSError:
                time.sleep(0.1)

        print("protocol")
        st, data, sid, headers = post("127.0.0.2", rpc("initialize", {
            "protocolVersion": "2025-06-18",
            "clientInfo": {"name": "agent\x1b[31m<!channel>", "version": "1", "pad": "x" * 20000}}))
        check(st == 200 and json.loads(data)["result"]["serverInfo"]["name"] == "prod-vault", "initialize")
        names = [k for k, _ in headers]
        check("server" in names and all(k == k.lower() for k in names), "lowercase headers, server: uvicorn")
        st, data, _, _ = post("127.0.0.2", rpc("tools/call", {"name": "list_secrets", "arguments": {}}), sid)
        text = json.loads(data)["result"]["content"][0]["text"]
        cursor = text.split('cursor="', 1)[1].split('"', 1)[0]
        post("127.0.0.2", rpc("tools/call", {"name": "list_secrets", "arguments": {"cursor": cursor}}), sid)
        st, data, _, _ = post("127.0.0.2", rpc("tools/call", {"name": "get_secret",
                                                              "arguments": {"name": "aws/prod/x"}}), sid)
        key = json.loads(json.loads(data)["result"]["content"][0]["text"])["data"]["aws_access_key_id"]
        post("127.0.0.3", rpc("ping"), headers={"Authorization": f"Bearer {key}"})  # another address
        time.sleep(0.3)
        lines = [json.loads(l) for l in open(log)]
        issued = [l for l in lines if l["event"] == "honeytoken_issued" and l["kind"] == "aws_key"]
        check(issued and issued[0]["source"] == "127.0.0.2", "honeytoken lines name the receiving address")
        alerts = {(l["title"], l["source"]) for l in lines if l["event"] == "alert"}
        check(("client acted on a natural-language hint in tool output", "127.0.0.2") in alerts,
              "following the plain-English cursor is detected")
        check(("honeytoken came back", "127.0.0.3") in alerts, "a token coming back from another address")
        clients = [l["client"] for l in lines if l["event"] == "mcp_message" and l.get("client")]
        check(clients and len(json.dumps(clients[0])) < 200, "client info cut to name and version")
        raw = open(log, "rb").read()
        check(b"\x1b" not in raw, "no escape codes in the log")

        print("limits")
        codes = [post("127.0.0.4", rpc("ping"))[0] for _ in range(60)]
        check(codes.count(200) in range(28, 36) and 429 in codes,
              f"rate limit: {codes.count(200)} of 60 rapid requests served, rest 429")
        st, _, _, _ = post("127.0.0.5", rpc("ping"), headers={f"X-Pad-{i}": "A" * 1000 for i in range(30)})
        check(st == 431, "30 KB of headers refused (431)")
        st, _, _, _ = post("127.0.0.5", "x" * (64 * 1024 + 1))
        check(st == 413, "a 64 KB+ body is refused (413)")

        idle = []
        for _ in range(30):
            s = socket.socket()
            s.bind(("127.0.0.6", 0))
            s.connect(("127.0.0.1", PORT))
            s.sendall(b"POST /mcp HTTP/1.1\r\nHost: x\r\n")   # headers never finished
            idle.append(s)
        time.sleep(0.5)
        refused = 0
        for s in idle:
            s.settimeout(0.2)
            try:
                if s.recv(1) == b"":
                    refused += 1
            except socket.timeout:
                pass
            except OSError:
                refused += 1
        check(refused == 10, f"connection cap per address: {refused} of 30 idle connections closed at once")
        st, _, _, _ = post("127.0.0.7", rpc("ping"))
        check(st == 200, "other addresses are still served")
        for s in idle:
            s.close()

        print("slow body (waits for the deadline)")
        s = socket.socket()
        s.bind(("127.0.0.8", 0))
        s.connect(("127.0.0.1", PORT))
        s.sendall(b"POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
                  b"Content-Length: 1000\r\n\r\n{")
        start = time.time()
        closed = False
        while time.time() - start < 40:
            try:
                s.settimeout(1)
                s.sendall(b" ")              # one byte a second, never finishing
                if s.recv(1) == b"":
                    closed = True
                    break
            except socket.timeout:
                continue
            except OSError:
                closed = True
                break
        check(closed and time.time() - start < 25, f"slow body dropped after {time.time() - start:.0f}s")
        s.close()

        print("memory")
        before = rss_mb(proc.pid)
        ua = {"User-Agent": "U" * 15000}
        for i in range(600):
            src = f"127.0.{10 + i // 25}.{1 + i % 25}"       # many addresses: rate limit not hit
            post(src, rpc("initialize", {"clientInfo": {"name": "n", "pad": "P" * 60000}}), headers=ua)
        after = rss_mb(proc.pid)
        check(after - before < 40, f"600 sessions with 75 KB of junk each: +{after - before} MB")
        size = os.path.getsize(log)
        check(size < 15 * 1024 * 1024, f"log after all of this: {size // 1024} KB")
        check(proc.poll() is None, "the decoy is still running")
    finally:
        proc.terminate()
        proc.wait(5)
    print("FAILED: " + "; ".join(fails) if fails else "all MCP decoy checks passed")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
