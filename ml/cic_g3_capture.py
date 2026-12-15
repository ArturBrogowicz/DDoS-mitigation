#!/usr/bin/env python3
"""Equivalence capture on the namespace testbed: the sensor's flow map read once per second, and
a packet capture of the same ingress, so that ml/cic_extract.py can be checked against the
sensor (ml/cic_g3_compare.py). Needs root, network namespaces, nginx, XDP and generated traffic:
it is a VM workload and runs only through the step tooling.

    sudo -n ./venv/bin/python -B ml/cic_g3_capture.py --seconds 600 --out DIR
    ./venv/bin/python ml/cic_g3_capture.py --out DIR --plan        # prints the plan, runs nothing

What it does:

* builds the testbed with the helpers of test_distributed_suite.py (bridge, server namespace,
  legitimate clients with their netem profiles, botnet namespaces, nginx + gunicorn) and attaches
  the unchanged xdp_ddos_filter.c to veth_server in SKB mode, as capture_testbed_dataset.py does;
  no control_plane daemon runs and nothing is banned;
* starts `ip netns exec server_ns tcpdump -i veth_server -Q in -w DIR/server.pcap tcp` (ingress
  only, as the XDP program sees it; nanosecond stamps when this tcpdump offers them; a 256 MiB
  capture buffer, --tcpdump-buffer-kib);
* drives the legitimate clients for the whole run and repeated attack waves (an HTTP flood from
  two bots, then slowloris and R.U.D.Y. style slow connections from four, staggered by 4 s);
  the flood is `wrk -t1` with 6 and 4 connections, each connection pausing --flood-delay-ms
  (default 5 ms) between requests, so that it cannot exceed 1,000 / 5 * 10 = 2,000 requests/s
  (about 6,000 packets/s towards the server at most) and stays far above the 30 requests/s of
  the Nginx limit, so its flows still carry a packet within 50 ms of every read;
* reads flow_map once per second with no sampling and no cap and writes one JSONL line per poll
  with the CLOCK_MONOTONIC and CLOCK_REALTIME stamps before and after the read and, for every
  flow, its key and its raw counters (the map's time fields are CLOCK_MONOTONIC, the packet
  stamps CLOCK_REALTIME; ports are converted to host order);
* stops all traffic (legitimate clients and attackers) `--quiet-seconds` (default 20, at least
  10) before the end and keeps polling, so that the last reads show a quiet map and the
  comparison can check the end state;
* stops tcpdump by its PID with SIGINT in a `finally` and records its "dropped by kernel" count.

Size of a 600 s run (estimate, scaled from the first attempt, whose unpaced flood, `wrk -t2` with
50 and 30 connections, brought 87.57 million packets to the filter in 400 s of flood, 219,000
packets/s, and wrote 189 bytes of Nginx log per packet received and 116 bytes of server.pcap per
packet captured); taking at most 3 packets towards the server per request, the flood sends at most
2,000 * 3 = 6,000 packets/s * 400 s = 2.4 million packets, plus about 0.6 million of the other
traffic: 3.0 million packets, 3.4 % of the first attempt. server.pcap is then at most 3.0 million
* 176 bytes (snap length 160 plus the 16-byte record header) = 0.53 GB, probably about 0.35 GB;
the two Nginx logs together grow by at most 2.4 million * 189 bytes = 0.45 GB (they are not
truncated by this script); flow_polls.jsonl grows with the number of flows in the map and is
expected well below the 1.16 GB of the first attempt.

Writes only under --out. Side effects of the suite's own helpers, stated here because they reach
outside --out: importing test_distributed_suite registers its cleanup (a pkill sweep of
gunicorn, nginx, wrk, hping3 and control_plane processes, and the deletion of the server_ns,
legit_* and bot_* namespaces and the ddos_br0 bridge), which this script also calls at the start
and at the end; nginx writes its logs under /var/log/nginx. The tracked dummy_app.py is not
rewritten (only the suite's start_server_services does that, and it is not used).

Exit status: 0 complete, 1 error, 2 bad arguments or --out not empty, 3 stopped early by the
free-space guard (the data written so far are consistent).
"""
import argparse
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import textwrap
import time

FORMAT_VERSION = 1
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)

SERVER_NS = "server_ns"
SRV_VETH = "veth_server"
SERVER_IP = "10.0.0.1"
PROFILES = ("perfect", "broadband", "mobile_3g", "mobile_bad")
FLOW_COLUMNS = ("src_ip", "dst_ip", "src_port", "dst_port", "proto", "first_seen_ns",
                "last_seen_ns", "iat_max_ns", "fwd_packets", "fwd_payload_bytes", "fwd_hdr_bytes",
                "fwd_pkt_len_max", "init_win")
POLLS_FILE = "flow_polls.jsonl"
PCAP_FILE = "server.pcap"
TCPDUMP_STDERR = "tcpdump.stderr.txt"
META_FILE = "capture_meta.json"
SCRIPTS_DIR = "scripts"

# Start offsets inside a wave, as in the capture tool's 10 / 14 / 18 s stagger.
FLOOD_OFFSET, SLOW_OFFSET, RUDY_OFFSET = 0, 4, 8
MIN_WAVE_SECONDS = 15
MIN_QUIET_SECONDS = 10

# The HTTP flood: wrk with one thread, connections per flooding bot, and a pause after every
# response (wrk's delay() hook) that bounds the rate whatever the server does.
FLOOD_THREADS = 1
FLOOD_CONNECTIONS = (6, 4)
FLOOD_SCRIPT = "flood_delay.lua"
DEFAULT_FLOOD_DELAY_MS = 5
DEFAULT_TCPDUMP_BUFFER_KIB = 262144


def parse_args(argv=None):
    p = argparse.ArgumentParser(
        description="Capture the XDP flow map once per second together with the packets of the "
                    "same ingress (equivalence check of the offline extractor).")
    p.add_argument("--out", required=True, metavar="DIR",
                   help="output directory (created; must be absent or empty)")
    p.add_argument("--seconds", type=float, default=600.0, help="length of the run (default 600)")
    p.add_argument("--quiet-seconds", type=float, default=20.0,
                   help="traffic stops this long before the end of the run while the polls go "
                        "on (default 20, at least %d)" % MIN_QUIET_SECONDS)
    p.add_argument("--poll-interval", type=float, default=1.0, help="seconds between reads")
    p.add_argument("--wave-seconds", type=float, default=100.0, help="length of one attack wave")
    p.add_argument("--wave-period", type=float, default=150.0, help="start-to-start time of waves")
    p.add_argument("--first-wave", type=float, default=10.0, help="start of the first wave")
    p.add_argument("--legit-per-profile", type=int, default=6,
                   help="legitimate clients per netem profile (4 profiles)")
    p.add_argument("--bots", type=int, default=6, help="botnet namespaces (6 needed for a full wave)")
    p.add_argument("--snaplen", type=int, default=160,
                   help="tcpdump snap length: the headers are enough, the sensor works on "
                        "the IP total length")
    p.add_argument("--flood-delay-ms", type=int, default=DEFAULT_FLOOD_DELAY_MS,
                   help="pause of every flood connection after a response, in ms: the flood cannot "
                        "exceed %d * 1000 / this requests per second (default %d)"
                        % (sum(FLOOD_CONNECTIONS), DEFAULT_FLOOD_DELAY_MS))
    p.add_argument("--tcpdump-buffer-kib", type=int, default=DEFAULT_TCPDUMP_BUFFER_KIB,
                   help="tcpdump capture buffer, tcpdump -B, in KiB (default %d)"
                        % DEFAULT_TCPDUMP_BUFFER_KIB)
    p.add_argument("--min-free-gib", type=float, default=2.0,
                   help="stop cleanly when the free space under --out falls below this")
    p.add_argument("--tcpdump", default="tcpdump", help="the tcpdump executable")
    p.add_argument("--plan", action="store_true",
                   help="print the plan (attack waves, tcpdump command, files) and exit; "
                        "needs no root and starts nothing")
    args = p.parse_args(argv)
    if args.seconds <= 0 or args.poll_interval <= 0:
        p.error("--seconds and --poll-interval must be positive")
    if args.quiet_seconds < MIN_QUIET_SECONDS:
        p.error("--quiet-seconds must be at least %d" % MIN_QUIET_SECONDS)
    if args.seconds <= args.quiet_seconds:
        p.error("--seconds must exceed --quiet-seconds")
    if args.wave_seconds < MIN_WAVE_SECONDS or args.wave_period < args.wave_seconds:
        p.error("--wave-seconds must be at least %d and not above --wave-period" % MIN_WAVE_SECONDS)
    if args.legit_per_profile < 1 or args.bots < 1:
        p.error("--legit-per-profile and --bots must be at least 1")
    if args.snaplen < 128:
        p.error("--snaplen must keep the longest Ethernet + IPv4 + TCP headers (at least 128)")
    if args.flood_delay_ms < 1:
        p.error("--flood-delay-ms must be at least 1")
    if args.tcpdump_buffer_kib < 1:
        p.error("--tcpdump-buffer-kib must be positive")
    if args.min_free_gib < 0:
        p.error("--min-free-gib cannot be negative")
    return args


# --------------------------------------------------------------------------------------------
# pure helpers (tested offline)
# --------------------------------------------------------------------------------------------

def ip_str(v):
    """The daemon's network_bytes_to_ip: the map holds the address as read on a
    little-endian host from network-order bytes."""
    return socket.inet_ntoa(struct.pack("=I", v))


def flow_row(k, v):
    """One flow of flow_map as a JSON-ready list in FLOW_COLUMNS order. The ports are stored
    in network order in the map (xdp_ddos_filter.c:95-96) and converted to host order here."""
    return [ip_str(k.src_ip), ip_str(k.dst_ip), socket.ntohs(k.src_port), socket.ntohs(k.dst_port),
            int(k.proto), int(v.first_seen_ns), int(v.last_seen_ns), int(v.iat_max_ns),
            int(v.fwd_packets), int(v.fwd_payload_bytes), int(v.fwd_hdr_bytes),
            int(v.fwd_pkt_len_max), int(v.init_win)]


def wave_schedule(seconds, first, wave_seconds, period):
    """[(start_s, duration_s)] of the attack waves inside a run of `seconds`: one every
    `period` from `first`, the last one cut at the end of the run, and none shorter than
    MIN_WAVE_SECONDS."""
    waves = []
    start = float(first)
    while start < seconds:
        dur = min(float(wave_seconds), seconds - start)
        if dur >= MIN_WAVE_SECONDS:
            waves.append((start, dur))
        start += period
    return waves


def wave_actions(dur):
    """The launches of one wave: (offset_s, kind, bot index, parameter, run length_s)."""
    def length(off):
        return max(1, int(dur - off))

    return [
        (FLOOD_OFFSET, "wrk", 1, FLOOD_CONNECTIONS[0], length(FLOOD_OFFSET)),   # HTTP flood
        (FLOOD_OFFSET, "wrk", 2, FLOOD_CONNECTIONS[1], length(FLOOD_OFFSET)),
        (SLOW_OFFSET, "slowloris", 3, 8, length(SLOW_OFFSET)),
        (SLOW_OFFSET, "slowloris", 4, 30, length(SLOW_OFFSET)),
        (RUDY_OFFSET, "rudy", 5, 10, length(RUDY_OFFSET)),
        (RUDY_OFFSET, "rudy", 6, 20, length(RUDY_OFFSET)),
    ]


def slow_script(target, n, dur, body=False):
    """Source of a reconnecting slow-connection attacker (slowloris, or R.U.D.Y. with a body):
    the same behaviour as the scripts of capture_testbed_dataset.py, written here so that
    that module need not be imported."""
    verb = "POST" if body else "GET"
    extra = ('s.send("Content-Length: 1000000\\r\\nConnection: keep-alive\\r\\n\\r\\n".encode())'
             if body else 'pass')
    keep = 's.send(b"a")' if body else 's.send(f"X-a: {random.randint(1,9999)}\\r\\n".encode())'
    sleep = 7 if body else 5
    return textwrap.dedent(f'''
        import socket, random, time
        TARGET="{target}"; PORT=80; N={n}; SLEEP={sleep}; DUR={dur}; socks=[]
        def mk():
            try:
                s=socket.socket(); s.settimeout(4); s.connect((TARGET,PORT))
                s.send(f"{verb} /?r={{random.randint(0,9999)}} HTTP/1.1\\r\\n".encode())
                s.send(f"Host: {{TARGET}}\\r\\n".encode())
                s.send("User-Agent: X\\r\\nAccept-language: en\\r\\n".encode())
                {extra}
                return s
            except: return None
        for _ in range(N):
            s=mk()
            if s: socks.append(s)
        end=time.time()+DUR
        while time.time()<end:
            for s in list(socks):
                try: {keep}
                except: socks.remove(s)
            for _ in range(N-len(socks)):
                s=mk()
                if s: socks.append(s)
            time.sleep(SLEEP)''')


def action_schedule(waves):
    """[(absolute start in s, wave index, action)] of all launches, in start order."""
    out = []
    for idx, (start, dur) in enumerate(waves):
        for action in wave_actions(dur):
            out.append((start + action[0], idx, action))
    out.sort(key=lambda x: (x[0], x[1]))
    return out


def flood_script(delay_ms):
    """The wrk script of the flood: a pause of `delay_ms` after every response."""
    return "function delay()\n  return %d\nend\n" % delay_ms


def wrk_argv(connections, length, url, script_path):
    """The flood command of one bot (run inside its namespace)."""
    return ["wrk", "-t%d" % FLOOD_THREADS, "-c%d" % connections, "-d%ds" % length,
            "-s", script_path, url]


def flood_limits(delay_ms):
    """Upper bounds of the flood: each connection sends one request per `delay_ms` at most."""
    per_conn = 1000.0 / delay_ms
    return {"threads": FLOOD_THREADS, "connections": list(FLOOD_CONNECTIONS),
            "delay_ms": delay_ms, "max_requests_per_s_per_connection": per_conn,
            "max_requests_per_s": per_conn * sum(FLOOD_CONNECTIONS)}


def tcpdump_argv(exe, pcap_path, snaplen, nano, buffer_kib=DEFAULT_TCPDUMP_BUFFER_KIB):
    """Ingress-only capture of TCP on the server interface, inside the server namespace.
    -Z root keeps the output file writable by the process that opened it; -B is the capture
    buffer in KiB."""
    return (["ip", "netns", "exec", SERVER_NS, exe, "-i", SRV_VETH, "-Q", "in", "-Z", "root",
             "-s", str(snaplen), "-B", str(buffer_kib)] + (["--nano"] if nano else []) +
            ["-w", pcap_path, "tcp"])


_SUMMARY = (("captured", r"(\d+) packets? captured"),
            ("received_by_filter", r"(\d+) packets? received by filter"),
            ("dropped_by_kernel", r"(\d+) packets? dropped by kernel"),
            ("dropped_by_interface", r"(\d+) packets? dropped by interface"))


def parse_tcpdump_summary(text):
    """The counts tcpdump prints on exit; None for a line that is absent."""
    out = {}
    for name, pat in _SUMMARY:
        m = re.search(pat, text)
        out[name] = int(m.group(1)) if m else None
    return out


def tcpdump_features(exe):
    """(version line, offers --nano) from `tcpdump --version` and `--help`; no capture is run."""
    try:
        ver = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=20)
        hlp = subprocess.run([exe, "--help"], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return None, False
    lines = (ver.stdout + ver.stderr).strip().splitlines()
    return (lines[0] if lines else None), "--nano" in (hlp.stdout + hlp.stderr)


def traffic_seconds(args):
    """The part of the run with traffic; the rest is the quiet tail."""
    return args.seconds - args.quiet_seconds


def build_plan(args, nano=None):
    """What a run would do, as plain data (printed by --plan, also stored in the metadata).
    `nano` is whether this tcpdump will stamp in nanoseconds (None: not known yet)."""
    waves = wave_schedule(traffic_seconds(args), args.first_wave, args.wave_seconds,
                          args.wave_period)
    return {
        "seconds": args.seconds, "traffic_seconds": traffic_seconds(args),
        "quiet_seconds": args.quiet_seconds, "poll_interval_s": args.poll_interval,
        "polls": int(round(args.seconds / args.poll_interval)),
        "legit_clients": len(PROFILES) * args.legit_per_profile, "bots": args.bots,
        "timestamp_precision": {None: "unknown until tcpdump is queried", True: "nano",
                                False: "micro"}[nano],
        "tcpdump": tcpdump_argv(args.tcpdump, os.path.join(args.out, PCAP_FILE), args.snaplen,
                                bool(nano), args.tcpdump_buffer_kib),
        "tcpdump_buffer_kib": args.tcpdump_buffer_kib,
        "flood": flood_limits(args.flood_delay_ms),
        "waves": [{"start_s": s, "duration_s": d,
                   "actions": [{"offset_s": o, "kind": k, "bot": b, "parameter": prm,
                                "length_s": ln} for o, k, b, prm, ln in wave_actions(d)]}
                  for s, d in waves],
        "files": [POLLS_FILE, PCAP_FILE, TCPDUMP_STDERR, META_FILE, SCRIPTS_DIR + "/"],
    }


def prepare_out(out):
    """Create --out; refuse a directory that already holds anything."""
    if os.path.exists(out):
        if not os.path.isdir(out) or os.listdir(out):
            raise FileExistsError("%s exists and is not an empty directory" % out)
    os.makedirs(os.path.join(out, SCRIPTS_DIR), exist_ok=True)


# --------------------------------------------------------------------------------------------
# the root-only part
# --------------------------------------------------------------------------------------------

class RealEnv:
    """The testbed, the sensor and the packet capture. Everything here needs root."""

    STOP_WAIT_S = 30                      # tcpdump after SIGINT, then after SIGTERM
    TERM_WAIT_S = 10
    READY_WAIT_S = 20

    def __init__(self, args, out):
        self.args = args
        self.out = out
        self.S = None
        self.legit = []
        self.bots = []
        self.procs = []                  # attack processes, stopped by handle
        self.tcpdump = None
        self.tcpdump_info = {}
        self.bpf = None
        self.flow = None
        self.root_fd = None
        self.nano = False
        self.libc = None
        self._xdp_flags = None

    # ---- set-up ------------------------------------------------------------------------

    def _enter(self, fd):
        import ctypes
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        if libc.setns(fd, 0x40000000) != 0:                    # CLONE_NEWNET
            e = ctypes.get_errno()
            raise OSError(e, os.strerror(e))

    def setup(self):
        if os.geteuid() != 0:
            raise PermissionError("needs root (network namespaces, XDP)")
        for tool in ("wrk", "curl", "nginx", self.args.tcpdump, "ip"):
            if shutil.which(tool) is None:
                raise FileNotFoundError("required tool not found: %s" % tool)
        for path in ("/etc/ssl/certs/nginx-selfsigned.crt", "/etc/ssl/private/nginx-selfsigned.key",
                     "/var/log/nginx"):
            if not os.path.exists(path):
                raise FileNotFoundError("precondition missing: %s" % path)
        if REPO not in sys.path:
            sys.path.insert(0, REPO)
        import test_distributed_suite as S                      # registers the suite's cleanup
        self.S = S
        version, self.nano = tcpdump_features(self.args.tcpdump)
        self.tcpdump_info.update({"version": version, "nano": self.nano})
        self.root_fd = os.open("/proc/self/ns/net", os.O_RDONLY)
        S.cleanup_all()
        S.create_host_bridge()
        S.create_server_ns()
        idx = 1
        for prof in PROFILES:
            for _ in range(self.args.legit_per_profile):
                ns, ip = "legit_%d" % idx, "10.0.1.%d" % idx
                idx += 1
                S.create_client_ns(ns, ip)
                S.apply_tc(ns, prof)
                self.legit.append((ns, ip, prof))
        for i in range(1, self.args.bots + 1):
            ns, ip = "bot_%d" % i, "10.0.2.%d" % i
            S.create_client_ns(ns, ip)
            self.bots.append((ns, ip))
        S._start_web_stack()                                    # gunicorn + the protected nginx
        from bcc import BPF
        self._enter(os.open("/var/run/netns/%s" % SERVER_NS, os.O_RDONLY))
        self.bpf = BPF(src_file=os.path.join(S.PROJECT_DIR, "xdp_ddos_filter.c"))
        self._xdp_flags = BPF.XDP_FLAGS_SKB_MODE
        self.bpf.attach_xdp(SRV_VETH, self.bpf.load_func("xdp_ddos_mitigation", BPF.XDP),
                            flags=self._xdp_flags)
        self.flow = self.bpf.get_table("flow_map")

    def start_capture(self):
        pcap = os.path.join(self.out, PCAP_FILE)
        argv = tcpdump_argv(self.args.tcpdump, pcap, self.args.snaplen, self.nano,
                            self.args.tcpdump_buffer_kib)
        err_path = os.path.join(self.out, TCPDUMP_STDERR)
        with open(err_path, "wb") as err:
            self.tcpdump = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=err)
        self.tcpdump_info.update({"argv": argv, "pid": self.tcpdump.pid})
        deadline = time.monotonic() + self.READY_WAIT_S
        while time.monotonic() < deadline:
            if self.tcpdump.poll() is not None:
                raise RuntimeError("tcpdump exited at start (code %s): %s"
                                   % (self.tcpdump.returncode, self._stderr_text()[-500:]))
            if "listening on" in self._stderr_text():
                return
            time.sleep(0.2)
        raise RuntimeError("tcpdump did not report that it is listening within %s s"
                           % self.READY_WAIT_S)

    def _stderr_text(self):
        try:
            with open(os.path.join(self.out, TCPDUMP_STDERR), encoding="utf-8",
                      errors="replace") as fh:
                return fh.read()
        except OSError:
            return ""

    def start_traffic(self):
        self.S.start_legit_traffic(self.legit)

    def stop_traffic(self):
        """Stop the clients and the attackers without waiting for them (the polls go on);
        teardown joins the client threads later. In-flight requests end within curl's own
        10 s limit, which the quiet tail covers."""
        self.S._legit_traffic_stop.set()
        for proc in self.procs:
            if proc.poll() is None:
                proc.terminate()

    def planned_nano(self):
        return tcpdump_features(self.args.tcpdump)[1]

    # ---- the run -----------------------------------------------------------------------

    def launch_action(self, index, action):
        """Start one attacker of wave `index`; it stops itself after its length."""
        S = self.S
        off, kind, bot, param, length = action
        if bot > len(self.bots):
            return None
        ns = "bot_%d" % bot
        if kind == "wrk":
            path = os.path.join(self.out, SCRIPTS_DIR, FLOOD_SCRIPT)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(flood_script(self.args.flood_delay_ms))
            proc = S.run(wrk_argv(param, length, S.HTTP_URL, path), ns=ns, bg=True)
        else:
            path = os.path.join(self.out, SCRIPTS_DIR, "w%d_%s_%d.py" % (index, kind, param))
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(slow_script(SERVER_IP, param, length, body=(kind == "rudy")))
            proc = S.run(["python3", path], ns=ns, bg=True)
        self.procs.append(proc)
        return {"kind": kind, "bot": bot, "parameter": param, "length_s": length,
                "real_ns": time.time_ns(), "pid": proc.pid}

    def read_flows(self):
        """One read of flow_map: (clock stamps, rows). The stamps are taken in pairs, the
        monotonic one first."""
        m0 = time.monotonic_ns()
        r0 = time.time_ns()
        items = list(self.flow.items())
        m1 = time.monotonic_ns()
        r1 = time.time_ns()
        return {"mono_before_ns": m0, "real_before_ns": r0, "mono_after_ns": m1,
                "real_after_ns": r1}, [flow_row(k, v) for k, v in items]

    # ---- tear-down ---------------------------------------------------------------------

    def teardown(self):
        """Each step runs even if an earlier one failed. Returns (tcpdump info, errors)."""
        errors = []

        def step(name, fn):
            try:
                fn()
            except Exception as e:                              # noqa: BLE001
                errors.append("%s: %s: %s" % (name, type(e).__name__, e))

        step("attack processes", self._stop_attacks)
        if self.S is not None:
            step("legitimate traffic", self.S.stop_legit_traffic)
        step("tcpdump", self._stop_tcpdump)
        step("xdp", self._detach)
        if self.S is not None:
            step("suite cleanup", self.S.cleanup_all)
        return self.tcpdump_info, errors

    def _stop_attacks(self):
        for proc in self.procs:
            if proc.poll() is None:
                proc.terminate()
        for proc in self.procs:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    def _stop_tcpdump(self):
        proc = self.tcpdump
        if proc is None:
            return
        if proc.poll() is None:
            proc.send_signal(signal.SIGINT)                     # by PID: the handle's own
        try:
            rc = proc.wait(timeout=self.STOP_WAIT_S)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                rc = proc.wait(timeout=self.TERM_WAIT_S)
            except subprocess.TimeoutExpired:
                proc.kill()
                rc = proc.wait()
            self.tcpdump_info["forced"] = True
        text = self._stderr_text()
        self.tcpdump_info["returncode"] = rc
        self.tcpdump_info["summary"] = parse_tcpdump_summary(text)
        self.tcpdump_info["stderr_tail"] = text[-2000:]

    def _detach(self):
        """Remove the XDP program; the root namespace is re-entered whatever happens, so that
        the suite's cleanup that follows runs in it."""
        try:
            if self.bpf is not None:
                self.bpf.remove_xdp(SRV_VETH, flags=self._xdp_flags)
        finally:
            if self.root_fd is not None:
                self._enter(self.root_fd)


# --------------------------------------------------------------------------------------------
# the run
# --------------------------------------------------------------------------------------------

def run_capture(args, env, clock=None, sleep=None):
    """Run the capture with `env` (RealEnv, or a fake in tests). Returns the exit status."""
    clock = clock or time.monotonic
    sleep = sleep or time.sleep
    out = os.path.abspath(args.out)
    plan = build_plan(args, nano=env.planned_nano() if hasattr(env, "planned_nano") else None)
    n_polls = plan["polls"]
    stop_at = traffic_seconds(args)
    pending = action_schedule(wave_schedule(stop_at, args.first_wave, args.wave_seconds,
                                            args.wave_period))
    traffic_on = True
    meta = {"format_version": FORMAT_VERSION, "args": vars(args), "status": "error",
            "planned_polls": n_polls, "polls_written": 0, "launches": [], "plan": plan,
            "flow_columns": list(FLOW_COLUMNS),
            "notes": ["flow ports are in host order",
                      "first_seen_ns and last_seen_ns are CLOCK_MONOTONIC (bpf_ktime_get_ns)",
                      "packet stamps in server.pcap are CLOCK_REALTIME"],
            "free_bytes_at_start": shutil.disk_usage(out).free}
    min_free = int(args.min_free_gib * (1 << 30))
    rc = 1
    polls_path = os.path.join(out, POLLS_FILE)
    try:
        with open(polls_path, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"kind": "header", "format_version": FORMAT_VERSION,
                                 "columns": list(FLOW_COLUMNS),
                                 "clocks": {"flow_times": "CLOCK_MONOTONIC",
                                            "packet_times": "CLOCK_REALTIME"},
                                 "ports": "host order", "poll_interval_s": args.poll_interval,
                                 "planned_polls": n_polls}) + "\n")
            fh.flush()
            env.setup()
            env.start_capture()
            env.start_traffic()
            meta["run_start_real_ns"] = time.time_ns()
            meta["run_start_mono_ns"] = time.monotonic_ns()
            t0 = clock()
            for i in range(n_polls):
                target = i * args.poll_interval
                if traffic_on and target >= stop_at:
                    env.stop_traffic()
                    traffic_on = False
                    meta["traffic_stopped_at_poll"] = i
                    meta["traffic_stopped_real_ns"] = time.time_ns()
                while pending and pending[0][0] <= target:
                    at_s, idx, action = pending.pop(0)
                    launched = env.launch_action(idx, action)
                    meta["launches"].append({"wave": idx, "planned_start_s": at_s,
                                             "launched_at_poll": i, "launch": launched})
                delay = t0 + (i + 1) * args.poll_interval - clock()
                if delay > 0:
                    sleep(delay)
                stamps, rows = env.read_flows()
                rec = {"kind": "poll", "poll": i}
                rec.update(stamps)
                rec["n_flows"] = len(rows)
                rec["flows"] = rows
                fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
                fh.flush()
                meta["polls_written"] = i + 1
                if shutil.disk_usage(out).free < min_free:
                    meta["status"] = "stopped_free_space"
                    meta["stop_reason"] = "free space under --out fell below %.2f GiB" % \
                        args.min_free_gib
                    rc = 3
                    break
            else:
                meta["status"] = "complete"
                rc = 0
            meta["run_end_real_ns"] = time.time_ns()
            meta["run_end_mono_ns"] = time.monotonic_ns()
    except BaseException as e:                                  # noqa: BLE001
        meta["status"] = "error" if isinstance(e, Exception) else "interrupted"
        meta["error"] = "%s: %s" % (type(e).__name__, e)
        rc = 1
        if not isinstance(e, Exception):
            _finish(env, meta, out)
            raise
    _finish(env, meta, out)
    if meta["status"] == "complete" and meta.get("teardown_errors"):
        rc = 1
        meta["status"] = "teardown_error"
        _write_meta(meta, out)
    return rc


def _finish(env, meta, out):
    try:
        info, errors = env.teardown()
    except Exception as e:                                      # noqa: BLE001
        info, errors = {}, ["teardown: %s: %s" % (type(e).__name__, e)]
    meta["tcpdump"] = info
    meta["teardown_errors"] = errors
    for name in (POLLS_FILE, PCAP_FILE):
        path = os.path.join(out, name)
        meta[name.replace(".", "_") + "_bytes"] = os.path.getsize(path) if os.path.exists(path) \
            else None
    meta["free_bytes_at_end"] = shutil.disk_usage(out).free
    _write_meta(meta, out)


def _write_meta(meta, out):
    with open(os.path.join(out, META_FILE), "w", encoding="utf-8") as fh:
        json.dump(meta, fh, indent=2, sort_keys=True)
        fh.write("\n")


def main(argv=None, env_factory=None):
    args = parse_args(argv)
    if args.plan:
        json.dump(build_plan(args, nano=tcpdump_features(args.tcpdump)[1]), sys.stdout, indent=2)
        sys.stdout.write("\n")
        return 0
    try:
        prepare_out(args.out)
    except OSError as e:
        sys.stderr.write("%s\n" % e)
        return 2
    out = os.path.abspath(args.out)
    env = (env_factory or RealEnv)(args, out)
    return run_capture(args, env)


if __name__ == "__main__":
    sys.exit(main())
