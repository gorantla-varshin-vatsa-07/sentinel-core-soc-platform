#!/usr/bin/env python3
"""Sentinel Core collector agent — stdlib only, Linux and Windows.

Linux  : tails log files (auth.log/secure/kern.log/syslog, or any JSON Lines file) and ships new lines.
Windows: polls Windows Event Log channels with the built-in `wevtutil` (Security, System, Sysmon) and ships
         events as JSON. Run from an elevated prompt to read the Security channel.

Every batch goes to POST {server}/api/ingest/events with `Authorization: Bearer <source token>`; a heartbeat
(POST /api/ingest/heartbeat) reports health so the portal can show Connected / Stale / Not connected.
Read positions are kept in a state file, so restarts resume without re-sending (the server de-duplicates anyway).

Examples
  python3 socshield_agent.py --server https://soc.example.com --token sss_... --file /var/log/auth.log
  python  socshield_agent.py --server http://127.0.0.1:8080 --token sss_... --windows-channel Security
  python3 socshield_agent.py ... --once           # one collection pass, then exit (cron / testing)
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import subprocess
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

VERSION = "1.0.0"
NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def post(server: str, path: str, token: str, body: dict, timeout: float = 15) -> dict:
    req = urllib.request.Request(server.rstrip("/") + path, data=json.dumps(body).encode("utf-8"), method="POST",
                                 headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}",
                                          "User-Agent": f"socshield-agent/{VERSION}"})
    # Use a direct connection for the SOC server unless HTTPS_PROXY is explicitly wanted
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({})) if os.getenv("SOCSHIELD_AGENT_USE_PROXY") != "1" \
        else urllib.request.build_opener()
    with opener.open(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8") or "{}")


# ---------------------------------------------------------------- Linux / generic files
class FileTail:
    def __init__(self, path: str, state: dict, from_start: bool):
        self.path, self.state, self.from_start = path, state, from_start

    def read_new(self, max_lines: int = 2000) -> tuple[list[str], dict]:
        p = Path(self.path)
        info = {"name": self.path, "ok": True}
        try:
            st = p.stat()
        except OSError as exc:
            return [], {**info, "ok": False, "error": f"cannot stat: {exc.strerror}"}
        key = self.path
        pos = self.state.get(key, {}).get("pos")
        inode = self.state.get(key, {}).get("inode")
        if pos is None:
            pos = 0 if self.from_start else st.st_size
        if inode is not None and inode != st.st_ino or st.st_size < pos:   # rotated or truncated
            pos = 0
        lines: list[str] = []
        try:
            with p.open("r", encoding="utf-8", errors="replace") as f:
                f.seek(pos)
                while len(lines) < max_lines:
                    line = f.readline()
                    if not line or not line.endswith("\n"):
                        break
                    lines.append(line.rstrip("\n"))
                new_pos = f.tell()
        except OSError as exc:
            return [], {**info, "ok": False, "error": f"cannot read: {exc.strerror} (run with sufficient permissions)"}
        self._pending = {"pos": new_pos, "inode": st.st_ino}
        if not lines:
            self.commit()
        return lines, info

    def commit(self) -> None:
        """Advance the read position only after the server accepted the batch (no data loss on outages)."""
        if getattr(self, "_pending", None):
            self.state[self.path] = self._pending


# ---------------------------------------------------------------- Windows Event Log
def winevent_xml_to_dict(xml_text: str) -> dict | None:
    """Converts one <Event> XML (wevtutil /f:xml) to the JSON shape the portal's windows parser understands."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None
    sysn = root.find("e:System", NS)
    if sysn is None:
        return None
    g = lambda tag: sysn.find(f"e:{tag}", NS)  # noqa: E731
    prov = g("Provider")
    tc = g("TimeCreated")
    data = {}
    ed = root.find("e:EventData", NS)
    if ed is not None:
        for d in ed.findall("e:Data", NS):
            if d.get("Name"):
                data[d.get("Name")] = d.text
    ud = root.find("e:UserData", NS)
    if ud is not None:
        for el in ud.iter():
            if el.text and el.text.strip() and len(list(el)) == 0:
                data[el.tag.split("}")[-1]] = el.text
    return {"EventID": int(g("EventID").text) if g("EventID") is not None else None,
            "TimeCreated": tc.get("SystemTime") if tc is not None else None,
            "Computer": g("Computer").text if g("Computer") is not None else None,
            "Channel": g("Channel").text if g("Channel") is not None else None,
            "ProviderName": prov.get("Name") if prov is not None else None,
            "RecordId": int(g("EventRecordID").text) if g("EventRecordID") is not None else None,
            "EventData": data}


def split_events(xml_blob: str) -> list[str]:
    out, start = [], 0
    while True:
        i = xml_blob.find("<Event ", start)
        if i < 0:
            i = xml_blob.find("<Event>", start)
        if i < 0:
            return out
        j = xml_blob.find("</Event>", i)
        if j < 0:
            return out
        out.append(xml_blob[i:j + 8])
        start = j + 8


class WinChannel:
    def __init__(self, channel: str, state: dict, from_start: bool):
        self.channel, self.state, self.from_start = channel, state, from_start

    def read_new(self, max_events: int = 500) -> tuple[list[dict], dict]:
        info = {"name": self.channel, "channel": self.channel, "ok": True}
        last = self.state.get(f"win:{self.channel}", {}).get("record")
        if last is None and not self.from_start:
            query = "*[System[TimeCreated[timediff(@SystemTime) <= 60000]]]"
        elif last is None:
            query = "*"
        else:
            query = f"*[System[(EventRecordID > {int(last)})]]"
        try:
            r = subprocess.run(["wevtutil", "qe", self.channel, f"/q:{query}", "/f:xml", f"/c:{max_events}", "/rd:false"],
                               capture_output=True, text=True, timeout=30, encoding="utf-8", errors="replace")
        except (OSError, subprocess.TimeoutExpired) as exc:
            return [], {**info, "ok": False, "error": f"wevtutil failed: {exc}"}
        if r.returncode != 0:
            msg = r.stderr.strip() or "wevtutil error"
            if "Access is denied" in msg:
                msg += " (run the agent from an elevated prompt / as SYSTEM to read Security)"
            return [], {**info, "ok": False, "error": msg[:300]}
        events = [e for e in (winevent_xml_to_dict(x) for x in split_events(r.stdout)) if e]
        self._pending = {"record": max(e["RecordId"] or 0 for e in events)} if events else None
        return events, info

    def commit(self) -> None:
        if getattr(self, "_pending", None):
            self.state[f"win:{self.channel}"] = self._pending


# ---------------------------------------------------------------- main loop
def run(args) -> int:
    state_path = Path(args.state)
    state = json.loads(state_path.read_text(encoding="utf-8")) if state_path.exists() else {}
    files = [FileTail(f, state, args.from_start) for f in args.file]
    chans = [WinChannel(c, state, args.from_start) for c in args.windows_channel]
    if not files and not chans:
        print("nothing to collect: pass --file and/or --windows-channel", file=sys.stderr)
        return 2
    osname = f"{platform.system()} {platform.release()}"
    while True:
        statuses, err = [], None
        for ft in files:
            lines, st = ft.read_new()
            statuses.append(st)
            if lines:
                fmt = "jsonl" if lines[0].lstrip().startswith("{") else "auto"
                try:
                    r = post(args.server, "/api/ingest/events", args.token, {"lines": lines, "format": fmt, "timezone": args.timezone})
                    print(f"[{time.strftime('%H:%M:%S')}] {ft.path}: sent {len(lines)} lines -> stored {r.get('stored')}, "
                          f"incidents {r.get('incidents_created')}", flush=True)
                    ft.commit()
                except (urllib.error.URLError, OSError) as exc:
                    err = f"send failed (will retry): {exc}"
                    print(err, file=sys.stderr, flush=True)
        for wc in chans:
            events, st = wc.read_new()
            statuses.append(st)
            if events:
                try:
                    r = post(args.server, "/api/ingest/events", args.token, {"records": events, "format": "windows_json"})
                    print(f"[{time.strftime('%H:%M:%S')}] {wc.channel}: sent {len(events)} events -> stored {r.get('stored')}", flush=True)
                    wc.commit()
                except (urllib.error.URLError, OSError) as exc:
                    err = f"send failed (will retry): {exc}"
                    print(err, file=sys.stderr, flush=True)
        try:
            post(args.server, "/api/ingest/heartbeat", args.token,
                 {"hostname": platform.node(), "os": osname, "agent_version": VERSION, "log_sources": statuses,
                  "error": err or next((s.get("error") for s in statuses if not s["ok"]), None)})
        except (urllib.error.URLError, OSError) as exc:
            print(f"heartbeat failed: {exc}", file=sys.stderr, flush=True)
        state_path.write_text(json.dumps(state), encoding="utf-8")
        if args.once:
            return 0
        time.sleep(args.interval)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Sentinel Core collector agent")
    ap.add_argument("--server", required=True, help="portal URL, e.g. https://soc.example.com")
    ap.add_argument("--token", default=os.getenv("SOCSHIELD_SOURCE_TOKEN"), help="source token (or SOCSHIELD_SOURCE_TOKEN)")
    ap.add_argument("--file", action="append", default=[], help="log file to tail (repeatable)")
    ap.add_argument("--windows-channel", action="append", default=[], help="Windows event channel (repeatable)")
    ap.add_argument("--interval", type=float, default=10, help="seconds between collection passes")
    ap.add_argument("--timezone", default=os.getenv("TZ", "UTC"), help="zone for syslog timestamps without offset")
    ap.add_argument("--state", default=str(Path.home() / ".socshield_agent_state.json"))
    ap.add_argument("--from-start", action="store_true", help="send existing file content on first run (default: only new lines)")
    ap.add_argument("--once", action="store_true", help="single pass, then exit")
    args = ap.parse_args(argv)
    if not args.token:
        ap.error("--token is required")
    return run(args)


if __name__ == "__main__":
    sys.exit(main())
