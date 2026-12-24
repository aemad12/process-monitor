#!/usr/bin/env python3
"""
Process Monitor with Suspicious Activity Detection
CET212 - Operating Systems - Fall 2026

A small "top" clone that reads the /proc virtual file system, shows live
process and system information, and scores every process for suspicious
behaviour.  Standard library only (os, time, curses, signal, ...).

Run:        python3 monitor.py
Full view:  sudo python3 monitor.py        (needed to inspect other users' processes)
One shot:   python3 monitor.py --once      (prints a report instead of the live UI)
"""
import os

os.environ.setdefault("ESCDELAY", "25")  # make the Esc key respond quickly

import argparse
import csv
import curses
import datetime
import math
import pathlib
import pwd
import shutil
import signal
import subprocess
import sys
import threading
import time
from collections import deque

try:
    import syslog
except ImportError:  # not available on every platform
    syslog = None

# ---------------------------------------------------------------------------
# Settings (change these to tune the tool)
# ---------------------------------------------------------------------------
CLK_TCK = os.sysconf("SC_CLK_TCK")      # CPU ticks per second, usually 100
BASE_DIR = pathlib.Path(__file__).resolve().parent
ALERT_LOG = BASE_DIR / "alerts.log"     # alerts are appended here
USAGE_CSV = BASE_DIR / "usage_log.csv"  # written when recording is on (key r)

CPU_LIMIT = 80.0          # CPU% above this counts as "high"
SUSTAINED_SECONDS = 10    # ...for at least this long
WARN_SCORE = 3            # score >= 3  -> Suspicious
HIGH_SCORE = 6            # score >= 6  -> High alert

# Process names that are never scored (add your own trusted programs here).
WHITELIST = set()

TEMP_DIRS = ("/tmp/", "/dev/shm/", "/var/tmp/")
SYSTEM_PREFIXES = ("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/",
                   "/opt/", "/snap/", "/app/", "/nix/")
SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "fish", "csh", "tcsh"}
SERVICE_PREFIXES = ("nginx", "apache", "httpd", "php-fpm", "lighttpd",
                    "mysqld", "mariadbd", "postgres", "tomcat", "gunicorn",
                    "uwsgi")
PRIV_LAUNCHERS = {"sudo", "su", "pkexec", "doas", "login", "sshd",
                  "gdm-session-wor", "systemd", "runuser"}
KNOWN_SYSTEM_NAMES = {"systemd", "systemd-journald", "systemd-logind",
                      "systemd-udevd", "systemd-resolved", "NetworkManager",
                      "rsyslogd", "dbus-daemon", "dbus-broker", "firewalld",
                      "chronyd", "polkitd", "auditd", "crond", "gdm"}
KERNEL_THREAD_PREFIXES = ("kworker", "ksoftirqd", "kthreadd", "migration/",
                          "rcu_", "watchdog/", "kswapd", "cpuhp/")

STATES = {"R": "Running", "S": "Sleeping", "D": "Disk wait",
          "Z": "Zombie", "T": "Stopped", "I": "Idle", "t": "Traced"}

SORTS = {
    "cpu": (lambda p: p["cpu"], True),
    "mem": (lambda p: p["rss_kb"], True),
    "pid": (lambda p: p["pid"], False),
    "risk": (lambda p: (p["score"], p["cpu"]), True),
}

RISK_ORDER = {"OK": 0, "WARN": 1, "HIGH": 2}
ESC = 27


# ---------------------------------------------------------------------------
# Per-process data (/proc/[pid]/...)
# ---------------------------------------------------------------------------
def list_pids():
    """Every numeric folder in /proc is a running process."""
    return sorted(int(n) for n in os.listdir("/proc") if n.isdigit())


def read_process(pid):
    """Return a dict describing one process, or None if it vanished."""
    try:
        with open(f"/proc/{pid}/stat") as f:
            data = f.read()
        with open(f"/proc/{pid}/status") as f:
            status = f.read()
    except (FileNotFoundError, ProcessLookupError, PermissionError):
        return None

    # The name sits inside (...) and may contain spaces or ").
    # So split at the FIRST "(" and the LAST ")".
    start, end = data.index("("), data.rindex(")")
    name = data[start + 1:end]
    fields = data[end + 2:].split()

    state = fields[0]            # field 3
    ppid = int(fields[1])        # field 4
    utime = int(fields[11])      # field 14, CPU ticks in user mode
    stime = int(fields[12])      # field 15, CPU ticks in kernel mode
    starttime = int(fields[19])  # field 22, when the process started

    info = {}
    for line in status.splitlines():
        key, _, value = line.partition(":")
        info[key] = value.strip()

    # Kernel threads have no VmRSS line, so default to 0.
    rss_kb = int(info.get("VmRSS", "0 kB").split()[0])
    threads = int(info.get("Threads", "1"))
    uid = int(info.get("Uid", "0").split()[0])

    return {"pid": pid, "name": name, "state": state, "ppid": ppid,
            "rss_kb": rss_kb, "threads": threads, "uid": uid,
            "cpu_ticks": utime + stime, "cpu": 0.0,
            "key": (pid, starttime),   # PID + start time = unique identity
            "exe": None, "exe_state": "none",
            "score": 0, "reasons": [], "risk": "OK", "prefix": ""}


def sample():
    """Read all processes, keyed by PID, with a timestamp."""
    procs = {}
    for pid in list_pids():
        p = read_process(pid)
        if p:
            procs[pid] = p
    return procs, time.monotonic()


def add_cpu_percent(before, t1, after, t2):
    """Fill in p['cpu'] for processes that exist in both samples."""
    seconds = max(t2 - t1, 1e-6)
    for pid, p in after.items():
        old = before.get(pid)
        if old and old["key"] == p["key"]:
            delta = p["cpu_ticks"] - old["cpu_ticks"]
            p["cpu"] = max(0.0, delta / (CLK_TCK * seconds) * 100)
        else:
            p["cpu"] = 0.0  # new process, no earlier sample
    return after


def read_exe(pid):
    """Return (path, status). status: ok / denied / none (kernel thread, gone)."""
    try:
        return os.readlink(f"/proc/{pid}/exe"), "ok"
    except PermissionError:
        return None, "denied"
    except OSError:
        return None, "none"


def read_cmdline(pid):
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            raw = f.read().replace(b"\0", b" ").strip()
        return raw.decode(errors="replace")
    except OSError:
        return ""


def read_fds(pid, limit=200):
    """Open file descriptors as [(fd, target)], or None if not readable."""
    try:
        names = sorted(os.listdir(f"/proc/{pid}/fd"), key=int)
    except OSError:
        return None
    out = []
    for n in names[:limit]:
        try:
            out.append((n, os.readlink(f"/proc/{pid}/fd/{n}")))
        except OSError:
            continue
    return out


def user_name(uid):
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


# ---------------------------------------------------------------------------
# System-wide data
# ---------------------------------------------------------------------------
def read_meminfo():
    """Return memory numbers in MB from /proc/meminfo."""
    values = {}
    with open("/proc/meminfo") as f:
        for line in f:
            key, _, rest = line.partition(":")
            values[key] = int(rest.split()[0])  # value in kB
    total = values["MemTotal"]
    available = values.get("MemAvailable", values.get("MemFree", 0))
    swap_total = values.get("SwapTotal", 0)
    swap_used = swap_total - values.get("SwapFree", 0)
    return {"total": total / 1024, "used": (total - available) / 1024,
            "swap_total": swap_total / 1024, "swap_used": swap_used / 1024}


def read_cpu_times():
    """Return (idle, total) CPU ticks from the first line of /proc/stat."""
    with open("/proc/stat") as f:
        fields = [int(x) for x in f.readline().split()[1:]]
    # user nice system idle iowait irq softirq steal
    idle = fields[3] + fields[4]   # idle + iowait
    total = sum(fields[:8])        # guest time is already inside user time
    return idle, total


def cpu_usage(before, after):
    """Overall CPU % between two read_cpu_times() results."""
    d_idle = after[0] - before[0]
    d_total = after[1] - before[1]
    if d_total <= 0:
        return 0.0
    return (1 - d_idle / d_total) * 100


def read_loadavg():
    """Return the 1, 5 and 15 minute load averages."""
    with open("/proc/loadavg") as f:
        parts = f.read().split()
    return float(parts[0]), float(parts[1]), float(parts[2])


# ---------------------------------------------------------------------------
# Detection engine: every indicator adds points to a process's score
# ---------------------------------------------------------------------------
def edit_distance(a, b):
    """Number of single-character edits needed to turn a into b."""
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1,
                           prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def fake_name_reason(name, exe, exe_state, is_kernel_thread=False):
    """Return a reason string if the name imitates a system process."""
    if name != name.strip():
        return "name has leading or trailing spaces"
    if name.startswith("["):
        return "name imitates a kernel thread ([...])"
    if exe_state == "ok" and name.startswith(KERNEL_THREAD_PREFIXES):
        return "user program named like a kernel thread"
    if is_kernel_thread:   # real kernel threads (parent PID 2) are never impostors
        return None
    if name not in KNOWN_SYSTEM_NAMES and len(name) >= 5:
        for known in KNOWN_SYSTEM_NAMES:
            if len(known) >= 5 and edit_distance(name, known) == 1:
                return f"name looks like '{known}'"
    return None


def risk_level(score):
    if score >= HIGH_SCORE:
        return "HIGH"
    if score >= WARN_SCORE:
        return "WARN"
    return "OK"


def update_detection(procs, state, needed_samples, self_pid):
    """Score every process.  `state` remembers CPU streaks between refreshes."""
    by_pid = {p["pid"]: p for p in procs}
    streaks = state.setdefault("cpu", {})
    alive = set()

    for p in procs:
        key = p["key"]
        alive.add(key)
        streaks[key] = streaks.get(key, 0) + 1 if p["cpu"] > CPU_LIMIT else 0

        exe, exe_state = read_exe(p["pid"])
        p["exe"], p["exe_state"] = exe, exe_state
        score, reasons = 0, []

        if p["pid"] == self_pid or p["name"] in WHITELIST or p["state"] == "Z":
            p["score"], p["reasons"], p["risk"] = 0, [], "OK"
            continue

        # 1. Executable deleted / fileless / running from a temp directory
        if exe:
            deleted = exe.endswith(" (deleted)")
            path = exe[:-len(" (deleted)")] if deleted else exe
            if path.startswith("/memfd:"):
                score += 5
                reasons.append("runs from memory (memfd, fileless)")
            elif deleted:
                if path.startswith(SYSTEM_PREFIXES):
                    score += 1
                    reasons.append("binary replaced on disk (maybe an update)")
                else:
                    score += 5
                    reasons.append("executable file was deleted")
            if path.startswith(TEMP_DIRS):
                score += 4
                reasons.append("runs from a temp directory")

        # 2. Odd parent / privilege relationships
        parent = by_pid.get(p["ppid"])
        if parent:
            pname = parent["name"]
            if p["name"] in SHELLS and pname.startswith(SERVICE_PREFIXES):
                score += 4
                reasons.append(f"shell started by service '{pname}'")
            if (p["uid"] == 0 and 1000 <= parent["uid"] < 65534
                    and pname not in PRIV_LAUNCHERS
                    and p["name"] not in PRIV_LAUNCHERS):
                score += 2
                reasons.append("root process started by a normal user")

        # 3. Name imitating a system process
        why = fake_name_reason(p["name"], exe, exe_state,
                               p["pid"] == 2 or p["ppid"] == 2)
        if why:
            score += 3
            reasons.append(why)

        # 4. Sustained high CPU
        if streaks[key] >= needed_samples:
            score += 2
            reasons.append(f"CPU above {CPU_LIMIT:.0f}% for "
                           f"{SUSTAINED_SECONDS}s or more")

        p["score"], p["reasons"], p["risk"] = score, reasons, risk_level(score)

    for key in list(streaks):          # forget processes that are gone
        if key not in alive:
            del streaks[key]


# ---------------------------------------------------------------------------
# Alerts: alerts.log, syslog and desktop notifications
# ---------------------------------------------------------------------------
def send_notification(title, body):
    """Desktop pop-up with notify-send (runs in the background)."""
    if not shutil.which("notify-send"):
        return
    cmd = ["notify-send", "-u", "critical", "-i", "dialog-warning", title, body]
    uid = os.environ.get("SUDO_UID")
    if os.geteuid() == 0 and uid:      # started with sudo: talk to the user's desktop
        cmd = ["sudo", "-u", f"#{uid}",
               f"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus"] + cmd

    def worker():
        try:
            subprocess.run(cmd, timeout=5, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError):
            pass

    threading.Thread(target=worker, daemon=True).start()


class Alerter:
    """Writes one alert per process when its risk level goes up."""

    def __init__(self, log_path, notify=True, use_syslog=True):
        self.log_path = log_path
        self.notify = notify
        self.use_syslog = use_syslog and syslog is not None
        self.seen = {}                 # process key -> highest level already alerted
        self.recent = deque(maxlen=5)  # last messages for the screen
        self.error = ""

    def check(self, procs):
        alive = set()
        for p in procs:
            alive.add(p["key"])
            level = RISK_ORDER[p["risk"]]
            if level and level > self.seen.get(p["key"], 0):
                self.seen[p["key"]] = level
                self.fire(p)
        for key in list(self.seen):
            if key not in alive:
                del self.seen[key]

    def fire(self, p):
        stamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        reasons = "; ".join(p["reasons"]) or "-"
        line = (f"{stamp} | {p['risk']} | pid={p['pid']} | name={p['name']} | "
                f"score={p['score']} | exe={p['exe'] or '-'} | {reasons}")
        try:
            with open(self.log_path, "a") as f:
                f.write(line + "\n")
        except OSError as e:
            self.error = f"cannot write {self.log_path}: {e.strerror}"
        if self.use_syslog:
            try:
                syslog.openlog("process-monitor")
                syslog.syslog(syslog.LOG_WARNING, line)
            except Exception:
                pass
        if self.notify and p["risk"] == "HIGH":
            send_notification("Possible compromise detected",
                              f"PID {p['pid']} ({p['name']}) score {p['score']}: "
                              f"{reasons}"[:200])
        self.recent.append(f"{stamp[11:]} {p['risk']} PID {p['pid']} "
                           f"{p['name']} (score {p['score']})")


# ---------------------------------------------------------------------------
# CSV usage log (optional extension, key r)
# ---------------------------------------------------------------------------
def log_usage(path, procs, mem, cpu, load):
    new_file = not path.exists()
    top = max(procs, key=lambda p: p["cpu"]) if procs else None
    with open(path, "a", newline="") as f:
        w = csv.writer(f)
        if new_file:
            w.writerow(["time", "cpu_percent", "mem_used_mb", "mem_total_mb",
                        "swap_used_mb", "load1", "processes", "warn", "high",
                        "top_process", "top_cpu"])
        w.writerow([datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    f"{cpu:.1f}", f"{mem['used']:.0f}", f"{mem['total']:.0f}",
                    f"{mem['swap_used']:.0f}", f"{load[0]:.2f}", len(procs),
                    sum(p["risk"] == "WARN" for p in procs),
                    sum(p["risk"] == "HIGH" for p in procs),
                    top["name"] if top else "", f"{top['cpu']:.1f}" if top else ""])


# ---------------------------------------------------------------------------
# Views: filter, sort, tree, selection, signals
# ---------------------------------------------------------------------------
def tree_order(procs):
    """Depth-first order (parent, then children) and set p['prefix']."""
    by_pid = {p["pid"] for p in procs}
    children = {}
    for p in procs:
        if p["ppid"] in by_pid and p["ppid"] != p["pid"]:
            children.setdefault(p["ppid"], []).append(p)
    roots = sorted((p for p in procs
                    if p["ppid"] not in by_pid or p["ppid"] == p["pid"]),
                   key=lambda p: p["pid"])
    out = []

    def walk(p, prefix, last, is_root):
        p["prefix"] = "" if is_root else prefix + ("`- " if last else "|- ")
        out.append(p)
        kids = sorted(children.get(p["pid"], []), key=lambda q: q["pid"])
        child_prefix = "" if is_root else prefix + ("   " if last else "|  ")
        for i, kid in enumerate(kids):
            walk(kid, child_prefix, i == len(kids) - 1, False)

    for root in roots:
        walk(root, "", True, True)
    return out


def make_view(procs, filter_text, sort_name, tree, alerts_only):
    """Apply tree/sort, then the name/PID filter and the alerts-only filter."""
    if tree:
        rows = tree_order(procs)
    else:
        key_func, reverse = SORTS[sort_name]
        rows = sorted(procs, key=key_func, reverse=reverse)
        for p in rows:
            p["prefix"] = ""
    if filter_text:
        t = filter_text.lower()
        rows = [p for p in rows if t in p["name"].lower() or t == str(p["pid"])]
    if alerts_only:
        rows = [p for p in rows if p["risk"] != "OK"]
    return rows


def fix_selection(view, selected_pid, scroll, visible):
    """Keep the selected row valid and on screen."""
    if not view:
        return None, 0
    pids = [p["pid"] for p in view]
    idx = pids.index(selected_pid) if selected_pid in pids else 0
    visible = max(1, visible)
    if idx < scroll:
        scroll = idx
    elif idx >= scroll + visible:
        scroll = idx - visible + 1
    scroll = max(0, min(scroll, max(0, len(view) - visible)))
    return pids[idx], scroll


def move_selection(view, selected_pid, delta):
    """Return the PID that is `delta` rows away from the selected one."""
    if not view:
        return None
    pids = [p["pid"] for p in view]
    idx = pids.index(selected_pid) if selected_pid in pids else 0
    idx = max(0, min(len(pids) - 1, idx + delta))
    return pids[idx]


def send_signal(p, sig):
    """Send a signal to a process and return a message for the status line."""
    label = signal.Signals(sig).name
    if p["pid"] == 1:
        return "Refused: PID 1 (init) must never be killed"
    if p["pid"] == os.getpid():
        return "Refused: that is this monitor itself (press q to quit)"
    if p["pid"] == 2 or p["ppid"] == 2:
        return "Refused: kernel threads cannot be killed"
    try:
        os.kill(p["pid"], sig)
        return f"Sent {label} to PID {p['pid']} ({p['name']})"
    except ProcessLookupError:
        return "That process has already exited"
    except PermissionError:
        return "Permission denied: you can only signal your own processes"


def build_info(p, by_pid):
    """Text lines for the detail panel of one process."""
    parent = by_pid.get(p["ppid"])
    lines = [
        f"Process {p['name']}  (PID {p['pid']})",
        "",
        f"Parent      : {p['ppid']} ({parent['name'] if parent else '?'})",
        f"State       : {STATES.get(p['state'], p['state'])}",
        f"User        : {user_name(p['uid'])} (uid {p['uid']})",
        f"CPU / Memory: {p['cpu']:.1f}% / {p['rss_kb'] / 1024:.1f} MB, "
        f"{p['threads']} thread(s)",
        f"Executable  : {p['exe'] or ('(permission denied)' if p['exe_state'] == 'denied' else '(none: kernel thread or gone)')}",
        f"Command line: {read_cmdline(p['pid']) or '-'}",
        "",
        f"Risk score  : {p['score']}  [{p['risk']}]"]
    if p["reasons"]:
        lines += [f"  - {r}" for r in p["reasons"]]
    else:
        lines.append("  - no suspicious indicators")
    fds = read_fds(p["pid"])
    lines.append("")
    if fds is None:
        lines.append("Open files  : (permission denied - run with sudo)")
    else:
        lines.append(f"Open files  : {len(fds)}")
        lines += [f"  {fd:>4} -> {target}" for fd, target in fds]
    return lines


# ---------------------------------------------------------------------------
# Live screen (curses)
# ---------------------------------------------------------------------------
def init_colors():
    """Return a dict of display attributes."""
    attrs = {"sel": curses.A_REVERSE, "WARN": curses.A_BOLD,
             "HIGH": curses.A_BOLD | curses.A_UNDERLINE, "OK": 0,
             "title": curses.A_BOLD}
    if curses.has_colors():
        curses.start_color()
        try:
            curses.use_default_colors()
            bg = -1
        except curses.error:
            bg = curses.COLOR_BLACK
        curses.init_pair(1, curses.COLOR_BLACK, curses.COLOR_CYAN)
        curses.init_pair(2, curses.COLOR_YELLOW, bg)
        curses.init_pair(3, curses.COLOR_RED, bg)
        curses.init_pair(4, curses.COLOR_GREEN, bg)
        attrs.update({"sel": curses.color_pair(1),
                      "WARN": curses.color_pair(2) | curses.A_BOLD,
                      "HIGH": curses.color_pair(3) | curses.A_BOLD,
                      "title": curses.color_pair(4) | curses.A_BOLD})
    return attrs


def put(stdscr, row, text, attr=0, col=0):
    """Write text, cut to the window width, ignoring edge errors."""
    height, width = stdscr.getmaxyx()
    if 0 <= row < height and col < width - 1:
        try:
            stdscr.addnstr(row, col, text, width - 1 - col, attr)
        except curses.error:
            pass


def draw(stdscr, ui):
    stdscr.erase()
    height, width = stdscr.getmaxyx()
    colors = ui["colors"]
    mem, load, procs = ui["mem"], ui["load"], ui["procs"]

    put(stdscr, 0, f"CPU: {ui['cpu']:5.1f}%   Load: "
                   f"{load[0]:.2f} {load[1]:.2f} {load[2]:.2f}   "
                   f"Processes: {len(procs)}", colors["title"])
    put(stdscr, 1, f"Mem: {mem['used']:.0f} / {mem['total']:.0f} MB   "
                   f"Swap: {mem['swap_used']:.0f} / {mem['swap_total']:.0f} MB")

    # Alert summary line
    high = sum(p["risk"] == "HIGH" for p in procs)
    warn = sum(p["risk"] == "WARN" for p in procs)
    col = 0
    put(stdscr, 2, "Alerts: ", 0, col)
    col += 8
    if not (high or warn):
        put(stdscr, 2, "none", colors["title"], col)
        col += 6
    if high:
        put(stdscr, 2, f"{high} HIGH", colors["HIGH"], col)
        col += len(f"{high} HIGH") + 2
    if warn:
        put(stdscr, 2, f"{warn} WARN", colors["WARN"], col)
        col += len(f"{warn} WARN") + 2
    if ui["recent"]:
        put(stdscr, 2, f"Last: {ui['recent'][-1]}", 0, col + 1)
    elif os.geteuid() != 0:
        put(stdscr, 2, "[limited: run with sudo to inspect all processes]", 0, col + 1)

    put(stdscr, 3, ui["status"], curses.A_BOLD)

    header = (f"{'PID':>7} {'PPID':>7} {'STATE':<9} {'CPU%':>6} {'MEM(MB)':>8} "
              f"{'THR':>4} {'SCORE':>5} {'RISK':<5} NAME")
    put(stdscr, 4, header.ljust(width), curses.A_REVERSE)

    visible = height - 6
    for i, p in enumerate(ui["view"][ui["scroll"]:ui["scroll"] + max(0, visible)]):
        state = STATES.get(p["state"], p["state"])
        risk = "-" if p["risk"] == "OK" else p["risk"]
        line = (f"{p['pid']:>7} {p['ppid']:>7} {state:<9} {p['cpu']:>6.1f} "
                f"{p['rss_kb'] / 1024:>8.1f} {p['threads']:>4} {p['score']:>5} "
                f"{risk:<5} {p['prefix']}{p['name']}")
        attr = colors["sel"] if p["pid"] == ui["selected"] else colors[p["risk"]]
        put(stdscr, 5 + i, line.ljust(width), attr)

    put(stdscr, height - 1,
        " c/m/p/s sort  t tree  a alerts  / filter  i info  k/K kill  "
        "r csv  space pause  q quit", curses.A_REVERSE)
    stdscr.refresh()


def info_screen(stdscr, lines):
    """Scrollable detail panel; any other key closes it."""
    stdscr.timeout(-1)
    top = 0
    while True:
        stdscr.erase()
        height, _ = stdscr.getmaxyx()
        for i, text in enumerate(lines[top:top + height - 1]):
            put(stdscr, i, text, curses.A_BOLD if top + i == 0 else 0)
        put(stdscr, height - 1, " Up/Down/PgUp/PgDn: scroll   any other key: close ",
            curses.A_REVERSE)
        stdscr.refresh()
        key = stdscr.getch()
        page = max(1, height - 2)
        limit = max(0, len(lines) - (height - 1))
        if key == curses.KEY_DOWN:
            top = min(limit, top + 1)
        elif key == curses.KEY_UP:
            top = max(0, top - 1)
        elif key == curses.KEY_NPAGE:
            top = min(limit, top + page)
        elif key == curses.KEY_PPAGE:
            top = max(0, top - page)
        elif key == curses.KEY_RESIZE:
            continue
        else:
            break
    stdscr.timeout(100)


def run(stdscr, args):
    curses.curs_set(0)
    stdscr.timeout(100)           # getch() waits at most 100 ms
    colors = init_colors()
    alerter = Alerter(ALERT_LOG, notify=not args.no_notify)
    needed = max(1, math.ceil(SUSTAINED_SECONDS / args.interval))
    self_pid = os.getpid()
    det_state = {}

    sort_name, tree, alerts_only, paused = "cpu", False, False, False
    mode = "normal"               # "normal", "filter" or "confirm"
    filter_text = ""
    selected_pid, scroll = None, 0
    message, message_until = "", 0.0
    target, target_sig = None, None
    recording = False

    # First reading, then a short wait so the first screen has real CPU%.
    prev, t_prev = sample()
    cpu_prev = read_cpu_times()
    time.sleep(1)

    procs, mem, cpu, load = [], read_meminfo(), 0.0, (0.0, 0.0, 0.0)
    last_refresh = 0.0
    need_draw = True
    view = []

    while True:
        now = time.monotonic()

        if not paused and now - last_refresh >= args.interval:
            after, t_now = sample()
            cpu_now = read_cpu_times()
            add_cpu_percent(prev, t_prev, after, t_now)
            cpu = cpu_usage(cpu_prev, cpu_now)
            prev, t_prev, cpu_prev = after, t_now, cpu_now
            procs = list(after.values())
            update_detection(procs, det_state, needed, self_pid)
            alerter.check(procs)
            mem, load = read_meminfo(), read_loadavg()
            if recording:
                try:
                    log_usage(USAGE_CSV, procs, mem, cpu, load)
                except OSError as e:
                    recording = False
                    message, message_until = f"CSV error: {e.strerror}", now + 4
            last_refresh = now
            need_draw = True

        if message and now > message_until:
            message = ""
            need_draw = True

        if need_draw:
            height, _ = stdscr.getmaxyx()
            view = make_view(procs, filter_text, sort_name, tree, alerts_only)
            selected_pid, scroll = fix_selection(view, selected_pid, scroll,
                                                 height - 6)
            if mode == "filter":
                status = f"Filter: {filter_text}_   (Enter: apply, Esc: clear)"
            elif mode == "confirm":
                status = (f"Send {signal.Signals(target_sig).name} to PID "
                          f"{target['pid']} ({target['name']})?  y = yes, n = no")
            elif message:
                status = message
            else:
                parts = []
                if filter_text:
                    parts.append(f"filter '{filter_text}' ({len(view)} matches)")
                if alerts_only:
                    parts.append("alerts only")
                if tree:
                    parts.append("tree view")
                else:
                    parts.append(f"sorted by {sort_name}")
                if paused:
                    parts.append("PAUSED")
                if recording:
                    parts.append(f"recording to {USAGE_CSV.name}")
                if alerter.error:
                    parts.append(alerter.error)
                status = "  |  ".join(parts)
            draw(stdscr, {"colors": colors, "mem": mem, "load": load,
                          "procs": procs, "cpu": cpu, "status": status,
                          "recent": alerter.recent, "view": view,
                          "scroll": scroll, "selected": selected_pid})
            need_draw = False

        key = stdscr.getch()
        if key == -1:             # no key pressed, keep looping
            continue
        if key == curses.KEY_RESIZE:
            need_draw = True
            continue

        # ----- typing a filter -----
        if mode == "filter":
            if key in (10, 13, curses.KEY_ENTER):
                mode = "normal"
            elif key == ESC:
                filter_text = ""
                mode = "normal"
            elif key in (curses.KEY_BACKSPACE, 127, 8):
                filter_text = filter_text[:-1]
            elif 32 <= key <= 126:
                filter_text += chr(key)
            need_draw = True

        # ----- waiting for y/n -----
        elif mode == "confirm":
            if key in (ord("y"), ord("Y")):
                message = send_signal(target, target_sig)
                message_until = now + 4
                last_refresh = now - args.interval + 1.0   # refresh in ~1 second
            else:
                message, message_until = "Cancelled", now + 2
            mode, target = "normal", None
            need_draw = True

        # ----- normal keys -----
        else:
            height, _ = stdscr.getmaxyx()
            chosen = [p for p in view if p["pid"] == selected_pid]
            if key in (ord("q"), ord("Q")):
                break
            elif key in (ord("c"), ord("C")):
                sort_name, tree = "cpu", False
            elif key in (ord("m"), ord("M")):
                sort_name, tree = "mem", False
            elif key in (ord("p"), ord("P")):
                sort_name, tree = "pid", False
            elif key in (ord("s"), ord("S")):
                sort_name, tree = "risk", False
            elif key in (ord("t"), ord("T")):
                tree = not tree
            elif key in (ord("a"), ord("A")):
                alerts_only = not alerts_only
            elif key == ord(" "):
                paused = not paused
            elif key in (ord("r"), ord("R")):
                recording = not recording
                message = (f"Recording to {USAGE_CSV}" if recording
                           else "Recording stopped")
                message_until = now + 3
            elif key == ord("/"):
                mode = "filter"
            elif key == ESC:
                filter_text = ""
            elif key in (ord("i"), ord("I"), 10, 13, curses.KEY_ENTER):
                if chosen:
                    by_pid = {p["pid"]: p for p in procs}
                    info_screen(stdscr, build_info(chosen[0], by_pid))
            elif key == ord("k") and chosen:
                target, target_sig, mode = chosen[0], signal.SIGTERM, "confirm"
            elif key == ord("K") and chosen:
                target, target_sig, mode = chosen[0], signal.SIGKILL, "confirm"
            elif key == curses.KEY_DOWN:
                selected_pid = move_selection(view, selected_pid, 1)
            elif key == curses.KEY_UP:
                selected_pid = move_selection(view, selected_pid, -1)
            elif key == curses.KEY_NPAGE:
                selected_pid = move_selection(view, selected_pid, height - 6)
            elif key == curses.KEY_PPAGE:
                selected_pid = move_selection(view, selected_pid, -(height - 6))
            elif key == curses.KEY_HOME:
                selected_pid = move_selection(view, selected_pid, -10 ** 9)
            elif key == curses.KEY_END:
                selected_pid = move_selection(view, selected_pid, 10 ** 9)
            need_draw = True


# ---------------------------------------------------------------------------
# One-shot report (no curses): useful for testing and for the written report
# ---------------------------------------------------------------------------
def run_once(args):
    before, t1 = sample()
    cpu_before = read_cpu_times()
    time.sleep(args.wait)
    after, t2 = sample()
    cpu_after = read_cpu_times()
    add_cpu_percent(before, t1, after, t2)
    procs = list(after.values())
    update_detection(procs, {}, max(1, math.ceil(SUSTAINED_SECONDS / args.interval)),
                     os.getpid())
    Alerter(ALERT_LOG, notify=False).check(procs)
    mem = read_meminfo()
    load = read_loadavg()

    print(f"CPU: {cpu_usage(cpu_before, cpu_after):.1f}%   "
          f"Load: {load[0]:.2f} {load[1]:.2f} {load[2]:.2f}   "
          f"Processes: {len(procs)}")
    print(f"Mem: {mem['used']:.0f} / {mem['total']:.0f} MB   "
          f"Swap: {mem['swap_used']:.0f} / {mem['swap_total']:.0f} MB")
    if os.geteuid() != 0:
        print("(not root: other users' executables cannot be inspected)")

    def table(rows):
        print(f"{'PID':>7} {'PPID':>7} {'CPU%':>6} {'MEM(MB)':>8} "
              f"{'SCORE':>5} {'RISK':<5} NAME")
        for p in rows:
            print(f"{p['pid']:>7} {p['ppid']:>7} {p['cpu']:>6.1f} "
                  f"{p['rss_kb'] / 1024:>8.1f} {p['score']:>5} "
                  f"{('-' if p['risk'] == 'OK' else p['risk']):<5} {p['name']}")
            for reason in p["reasons"]:
                print(f"{'':>7}   - {reason}")

    flagged = sorted((p for p in procs if p["risk"] != "OK"),
                     key=lambda p: -p["score"])
    print("\nFlagged processes:")
    if flagged:
        table(flagged)
    else:
        print("  none")
    print("\nTop 10 by CPU:")
    table(sorted(procs, key=lambda p: -p["cpu"])[:10])


def main():
    ap = argparse.ArgumentParser(
        description="Process monitor with suspicious-activity detection")
    ap.add_argument("--interval", type=float, default=2.0,
                    help="seconds between screen updates (default 2)")
    ap.add_argument("--no-notify", action="store_true",
                    help="disable desktop notifications")
    ap.add_argument("--once", action="store_true",
                    help="print one report and exit (no live screen)")
    ap.add_argument("--wait", type=float, default=1.0,
                    help="seconds between the two samples in --once mode")
    args = ap.parse_args()
    args.interval = max(0.5, args.interval)

    if args.once:
        run_once(args)
    else:
        curses.wrapper(run, args)


if __name__ == "__main__":
    main()
