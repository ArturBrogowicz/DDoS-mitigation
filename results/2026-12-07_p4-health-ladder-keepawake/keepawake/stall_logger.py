#!/usr/bin/env python3
"""Diagnostic (no registered data, no root): when does the guest freeze?

A sleeper does 10-ms sleeps. Every sleep late by more than STALL_MS is logged with its UTC start, its lateness and how far
CLOCK_REALTIME and CLOCK_BOOTTIME moved against CLOCK_MONOTONIC across it (a clock step shows as a difference). Once a
minute a summary line: sleeps, p50/p99/max lateness, counts over 100 ms and 1 s, MemAvailable, load average and the
/proc/pressure avg10 figures. Reads files only; signals nothing; writes only OUT.
Usage: python3 -I stall_logger.py OUT (--minutes M | --until YYYY-MM-DDTHH:MMZ) [--stall-ms 500]
"""
import argparse, datetime, json, os, time

ap = argparse.ArgumentParser()
ap.add_argument("out")
g = ap.add_mutually_exclusive_group(required=True)
g.add_argument("--minutes", type=float)
g.add_argument("--until")
ap.add_argument("--stall-ms", type=float, default=500.0)
a = ap.parse_args()

now = lambda: datetime.datetime.now(datetime.timezone.utc)
utc = lambda t=None: (t or now()).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
end_wall = (now() + datetime.timedelta(minutes=a.minutes)) if a.minutes else \
    datetime.datetime.strptime(a.until, "%Y-%m-%dT%H:%MZ").replace(tzinfo=datetime.timezone.utc)

def memavail_kb():
    with open("/proc/meminfo") as f:
        for line in f:
            if line.startswith("MemAvailable:"):
                return int(line.split()[1])

def pressure():
    out = {}
    for k in ("cpu", "memory", "io"):
        try:
            with open(f"/proc/pressure/{k}") as f:
                for line in f:
                    kind, rest = line.split(" ", 1)
                    out[f"{k}_{kind}_avg10"] = float(dict(x.split("=") for x in rest.split())["avg10"])
        except OSError:
            pass
    return out

log = open(a.out, "a")
def emit(**k):
    log.write(json.dumps(k) + "\n"); log.flush()

emit(event="start", utc=utc(), end_utc=utc(end_wall), stall_ms=a.stall_ms, pid=os.getpid(), memavail_kb=memavail_kb())
lat, minute_end = [], time.monotonic() + 60.0
while now() < end_wall:
    t0m, t0r, t0b, t0w = time.monotonic(), time.clock_gettime(time.CLOCK_REALTIME), \
        time.clock_gettime(time.CLOCK_BOOTTIME), now()
    time.sleep(0.01)
    t1m, t1r, t1b = time.monotonic(), time.clock_gettime(time.CLOCK_REALTIME), time.clock_gettime(time.CLOCK_BOOTTIME)
    late = (t1m - t0m - 0.01) * 1000.0
    lat.append(late)
    if late > a.stall_ms:
        emit(event="stall", utc=utc(t0w), late_ms=round(late, 1),
             realtime_minus_mono_ms=round(((t1r - t0r) - (t1m - t0m)) * 1000.0, 1),
             boottime_minus_mono_ms=round(((t1b - t0b) - (t1m - t0m)) * 1000.0, 1))
    if t1m >= minute_end:
        xs = sorted(lat)
        q = lambda p: round(xs[min(len(xs) - 1, int(p * len(xs)))], 1)
        emit(event="minute", utc=utc(), sleeps=len(xs), p50_ms=q(0.5), p99_ms=q(0.99), max_ms=round(xs[-1], 1),
             over_100ms=sum(1 for x in xs if x > 100), over_1s=sum(1 for x in xs if x > 1000),
             memavail_kb=memavail_kb(), load=os.getloadavg(), **pressure())
        lat, minute_end = [], t1m + 60.0
emit(event="end", utc=utc())
