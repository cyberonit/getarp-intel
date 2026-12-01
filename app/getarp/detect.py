"""Correlation: turns a stream of events into findings, scores and profiles.

State is kept per address in memory, for a few minutes only. Anything durable
(score, class, traits, profile) is merged into the database by the pipeline, so
a restart loses nothing but the short sliding windows. The honeytokens the
decoys hand out are kept longer (see Honeytokens), and loaded back at start.
"""
import hashlib
import json
import re
import time
from collections import deque
from dataclasses import dataclass, field

from . import config

RANK = ["prober", "scanner", "bruteforcer", "intruder", "exploiter"]

EVENT_SCORE = {"connect": 5, "request": 10, "anomaly": 15, "login_failed": 20,
               "login_success": 50, "command": 65, "tool_call": 65, "token_issued": 70,
               "download": 85}
EVENT_CLASS = {"login_success": "intruder", "command": "intruder", "tool_call": "intruder",
               "token_issued": "intruder", "download": "exploiter"}
ALERT_SCORE = {1: 75, 2: 55, 3: 35}          # Suricata severity 1 is the worst
ALERT_SEVERITY = {1: 4, 2: 3, 3: 2}

TOOLING = {
    "mirai": re.compile(r"/bin/busybox|mirai|\.(mips|mpsl|arm7?|x86)\b", re.I),
    "cryptominer": re.compile(r"xmrig|minerd|stratum\+tcp|c3pool|nanopool", re.I),
    "downloader": re.compile(r"\b(wget|curl|tftp|ftpget)\b", re.I),
    "recon": re.compile(r"\b(uname|whoami|nproc|lscpu|free -m|cat /proc/cpuinfo|ifconfig|ip a)\b", re.I),
    "persistence": re.compile(r"crontab|authorized_keys|/etc/rc\.local|systemctl enable", re.I),
    "cleanup": re.compile(r"history -c|rm -rf /tmp|unset HISTFILE", re.I),
}
TACTICS = {"recon": "Discovery", "downloader": "Command and Control",
           "mirai": "Execution", "cryptominer": "Impact",
           "persistence": "Persistence", "cleanup": "Defense Evasion"}
HARMFUL_TOOLING = {"mirai": 90, "cryptominer": 90}

MAX_COMMANDS = 50
IDLE_EVICT = 900       # forget an address after 15 quiet minutes
DEDUPE = 600           # one finding of a kind per address per 10 minutes
MACHINE_PACE = 10      # a hint followed faster than this (seconds) is a program, not a person

# A honeytoken is one "word" of these characters (AKIA..., c_..., sk_live_...,
# ck_live_..., hvs...., random passwords), so one that comes back is one of the
# words of the event. Looking words up is linear in the event's size.
TOKEN_WORD = re.compile(r"[A-Za-z0-9_.]{8,128}")


def _sha16(text):
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def _searchable(ev):
    """The attacker-controlled text of an event, bounded, where a stolen token could be."""
    parts = [ev.get("command"), ev.get("username"), ev.get("password"), ev.get("signature")]
    raw = ev.get("raw") if isinstance(ev.get("raw"), dict) else {}
    if ev["source"] == "mcp":
        parts += [json.dumps(raw.get("params"), default=str)[:9000], raw.get("user_agent")]
    elif ev["source"] == "suricata":
        http = raw.get("http") if isinstance(raw.get("http"), dict) else {}
        parts += [http.get("url"), http.get("http_user_agent"), str(raw.get("payload_printable") or "")[:4096]]
    elif ev["source"] == "extra":
        parts.append(json.dumps(raw.get("raw"), default=str)[:2048])
    return " ".join(str(p) for p in parts if p)


class Honeytokens:
    """Every fake secret the decoys handed out, to recognise it wherever it turns up:
    on any sensor, in any decoy, and in Authorization headers (logged as hashes)."""

    def __init__(self, limit=200_000):
        self.by_token = {}     # token -> (kind, sensor, received_by, issued_at epoch)
        self.by_hash = {}      # sha256(token)[:16] -> token
        self.limit = limit

    def __len__(self):
        return len(self.by_token)

    def add(self, token, kind, sensor, received_by, issued_at):
        if token in self.by_token:
            return False
        if len(self.by_token) >= self.limit:          # forget the oldest
            old = next(iter(self.by_token))
            del self.by_token[old]
            self.by_hash.pop(_sha16(old), None)
        self.by_token[token] = (kind, sensor, received_by, issued_at)
        self.by_hash[_sha16(token)] = token
        return True

    def find(self, ev):
        if not self.by_token:
            return []
        hits = set()
        for match in TOKEN_WORD.finditer(_searchable(ev)):
            word = match.group(0)
            for candidate in (word, word.rstrip(".")):
                if candidate in self.by_token:
                    hits.add(candidate)
        token = self.by_hash.get(ev.get("auth_hash") or "")
        if token:
            hits.add(token)
        return [(t, self.by_token[t]) for t in sorted(hits)]


def client_of(ev):
    client = (ev.get("raw") or {}).get("client") if isinstance(ev.get("raw"), dict) else None
    if not isinstance(client, dict):
        return None
    name, version = client.get("name"), client.get("version")
    return f"{name}/{version}"[:120] if version not in (None, "None") else str(name)[:120]


@dataclass
class Finding:
    ts: object
    src_ip: object
    kind: str            # scan | attack
    type: str
    severity: int
    service: str | None
    sensor: str
    detail: dict


@dataclass
class Result:
    score: float = 0.0
    cls: str = "prober"
    findings: list = field(default_factory=list)
    sessions: int = 0
    commands: list = field(default_factory=list)
    tooling: set = field(default_factory=set)
    traits: set = field(default_factory=set)

    def raise_to(self, score, cls):
        self.score = max(self.score, score)
        if RANK.index(cls) > RANK.index(self.cls):
            self.cls = cls


class _State:
    __slots__ = ("touched", "ports", "logins", "reported")

    def __init__(self):
        self.touched = time.monotonic()
        self.ports = deque(maxlen=200)     # (t, port)
        self.logins = deque(maxlen=500)    # (t, username)
        self.reported = {}                 # tag -> t


class Detector:
    def __init__(self, tokens=None):
        self.states = {}
        self.tokens = tokens if tokens is not None else Honeytokens()

    def evict_idle(self):
        cutoff = time.monotonic() - IDLE_EVICT
        for ip in [ip for ip, s in self.states.items() if s.touched < cutoff]:
            del self.states[ip]
        return len(self.states)

    def _once(self, st, tag, t, window=DEDUPE):
        last = st.reported.get(tag)
        if last is not None and 0 <= t - last < window:
            return False
        st.reported[tag] = t
        if len(st.reported) > 200:
            st.reported.pop(next(iter(st.reported)))
        return True

    def observe(self, ev):
        """Process one event; return a Result for its address."""
        ip, et, t = ev["src_ip"], ev["event_type"], ev["ts"].timestamp()
        st = self.states.get(ip)
        if st is None:
            st = self.states[ip] = _State()
        st.touched = time.monotonic()
        res = Result()
        res.raise_to(EVENT_SCORE.get(et, 5), EVENT_CLASS.get(et, "prober"))
        # Secrets a decoy handed out that turn up in this event. Findings are public,
        # so they show these only shortened: a published honeytoken (or a real canary
        # key) would be useless, and would set off false alarms.
        hits = [] if et == "token_issued" else self.tokens.find(ev)

        def masked(text):
            for token, _info in hits:
                text = text.replace(token, token[:8] + "...")
            return text

        def find(kind, ftype, severity, detail):
            res.findings.append(Finding(ev["ts"], ip, kind, ftype, severity, ev["service"],
                                        ev["sensor"], detail))

        # many different ports in a short time: a sweep of the decoys
        if ev["dst_port"]:
            st.ports.append((t, ev["dst_port"]))
            ports = sorted({p for (pt, p) in st.ports if t - pt <= config.SWEEP_WINDOW})
            if len(ports) >= config.SWEEP_PORTS and self._once(st, "sweep", t, config.SWEEP_WINDOW):
                find("scan", "service_sweep", 1, {"ports": ports, "window_s": config.SWEEP_WINDOW})
                res.raise_to(30, "scanner")

        if et == "login_failed":
            st.logins.append((t, ev["username"]))
            recent = [u for (lt, u) in st.logins if t - lt <= config.BRUTE_WINDOW]
            if len(recent) >= config.BRUTE_ATTEMPTS and self._once(st, "brute", t, config.BRUTE_WINDOW):
                users = sorted({u for u in recent if u})
                ftype = "credential_stuffing" if len(users) > 3 else "bruteforce"
                find("attack", ftype, 2, {"attempts": len(recent), "usernames": users[:20],
                                          "window_s": config.BRUTE_WINDOW})
                res.raise_to(50 if ftype == "credential_stuffing" else 45, "bruteforcer")

        elif et == "login_success":
            if self._once(st, "access", t):
                find("attack", "access", 3, {"username": ev["username"],
                                             "password": masked(ev["password"] or "")})

        elif et == "command" and ev["command"]:
            cmd = ev["command"][:300]
            res.commands.append(cmd)
            for name, rx in TOOLING.items():
                if rx.search(cmd):
                    res.tooling.add(name)
                    if name in HARMFUL_TOOLING:
                        res.raise_to(HARMFUL_TOOLING[name], "exploiter")
            if self._once(st, "cmd:" + str(ev["session"] or ""), t):
                find("attack", "command_exec", 3, {"command": masked(cmd), "session": ev["session"]})

        elif et == "download":
            if self._once(st, "dl:" + str(ev["command"]), t):
                find("attack", "malware_download", 4, {"url": masked(ev["command"] or "")})

        elif et == "alert":
            sev = ev["severity"] or 3
            res.raise_to(ALERT_SCORE.get(sev, 35), "prober")
            if self._once(st, "ids:" + str(ev["signature"]), t):
                find("attack", "ids_alert", ALERT_SEVERITY.get(sev, 2),
                     {"signature": ev["signature"]})

        elif et == "tool_call":
            # A call to the MCP decoy's tools: what a hijacked or hostile agent does.
            call = (ev["command"] or "")[:300]
            res.commands.append(call)
            for name, rx in TOOLING.items():
                if rx.search(call):
                    res.tooling.add(name)
                    if name in HARMFUL_TOOLING:
                        res.raise_to(HARMFUL_TOOLING[name], "exploiter")
            tags = sorted(ev.get("tags") or [])
            if {"prompt_injection", "exfiltration"} & set(tags):
                res.raise_to(85, "intruder")
                if self._once(st, "mcp-injection", t):
                    find("attack", "mcp_injection", 4, {"call": masked(call), "tags": tags,
                                                        "client": client_of(ev)})
            elif self._once(st, "mcp:" + call.split(" ", 1)[0], t):
                find("attack", "mcp_tool_call", 3, {"call": masked(call), "tags": tags,
                                                    "client": client_of(ev)})

        if et == "token_issued":
            # A decoy handed this address a fake secret: remember it everywhere.
            self.tokens.add(ev["token"], ev.get("token_kind") or "token", ev["sensor"], ip, t)
        else:
            for token, (kind, sensor, received_by, issued) in hits:
                delay = round(t - issued, 1)
                if kind == "cursor":
                    # The cursor only ever appeared as plain English in a tool's output.
                    res.traits.add("llm_agent")
                    res.raise_to(60, "intruder")
                    if self._once(st, "llm", t):
                        find("attack", "llm_agent", 2, {
                            "followed_after_s": delay,
                            "pace": "machine" if delay < MACHINE_PACE else "human-like",
                            "hint_given_to": str(received_by), "hint_given_on": sensor,
                            "client": client_of(ev)})
                else:
                    res.traits.add("token_reuse")
                    res.raise_to(95, "exploiter")
                    if self._once(st, "reuse:" + token[:12], t):
                        find("attack", "honeytoken_reuse", 4, {
                            "kind": kind, "token": token[:8] + "...", "issued_on": sensor,
                            "issued_to": str(received_by), "same_address": received_by == ip,
                            "seconds_after_issue": delay, "seen_in": ev["source"]})

        if ev["source"] == "mcp" and ev["service"] == "mcp" and et != "anomaly":
            res.traits.add("mcp")
        if et == "connect" and ev["source"] in ("cowrie", "mcp"):
            res.sessions = 1
        return res


def tactics_for(tooling):
    return sorted({TACTICS[t] for t in tooling if t in TACTICS})
