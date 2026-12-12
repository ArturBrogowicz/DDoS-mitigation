#!/usr/bin/env python3
"""Label side of the CIC-IDS2017 study (sections 7 and 10 of docs/CIC_FLOW_GRU_DESIGN.md).

The corrected flow records of Liu, Engelen et al. are used for their labels only: per record the
addresses, ports, protocol, start time, duration, label and attempted marking. From them this
module derives the victim, the tool list, the episodes and the source classes (G1, label part),
counts the benign hosts (G2, record part), estimates the clock offset between the records and a
capture, labels every extracted snapshot (the join of 7.3) and labels sequences (7.4).

Subcommands (exit status: 0 done / PASS, 1 error, 2 a stop rule fired):

    records    one day's CSV -> DIR/records.parquet and DIR/manifest.json (label fields only)
    g1-labels  the inventory of the three days: victim, tools, episodes, source classes
    g2-records benign hosts with a record towards the victim on the listed days, against max(10, 2k)
    offset     per capture, the clock offset from the extractor's snapshots
    join       a label for every snapshot, aligned with the rows of snapshots.parquet

The column names, the timestamp format, the duration unit and the attempted test are parameters:
they are fixed in G1 from the header and the values of the real files. Nothing is imported
or read at import time; pandas, numpy and pyarrow are loaded inside the functions.

Clocks. The records carry their own clock (naive wall time, whatever zone it was written in);
the captures carry Unix time. The offset of a capture is (record start - capture time of the
same flow), rounded to a whole second, so a record time on the capture clock is
(record time - offset). Episodes are built per (tool, day) in the record clock; shifting a day
by its offset leaves their structure unchanged.
"""
import argparse
import collections
import csv
import hashlib
import ipaddress
import json
import math
import os
import sys
import time

FORMAT_VERSION = 1

# Values of the design note (sections 7.1, 7.3, 10), not tuned here.
EPISODE_GAP_S = 120
MIN_TOOLS = 3
WIDEN_S = 1
MATCHED_SHARE_MIN = 0.95
G2_MIN_HOSTS = 10
G2_PER_TOOL = 2
SEQ_LENGTH = 15                   # cic_extract.SEQ_LENGTH (checked by a test)

EXIT_OK, EXIT_ERROR, EXIT_STOP = 0, 1, 2

DEFAULT_COLUMNS = {"src_ip": "Src IP", "src_port": "Src Port", "dst_ip": "Dst IP",
                   "dst_port": "Dst Port", "protocol": "Protocol", "start": "Timestamp",
                   "duration": "Flow Duration", "label": "Label",
                   "attempted": "Attempted Category"}
DEFAULT_BENIGN_LABEL = "BENIGN"            # a placeholder of the functions; the CLI has no default
DEFAULT_ENCODING = "utf-8-sig"             # also reads a file without a byte order mark
DEFAULT_ID_COLUMN = "id"
PARSE_FAIL_MAX_SHARE = 0.01                # `records` is an input error above this share
OFFSET_MIN_RECORDS = 100                   # 10, G1: records needed per capture for the offset
DEFAULT_ATTEMPTED_CLEAR = ("-1", "")
DEFAULT_DURATION_UNIT_US = 1.0
IPPROTO_TCP = 6
KEY = ("src_ip", "dst_ip", "src_port", "dst_port", "proto")

# Labels a snapshot or a sequence can carry besides the tool label strings.
LABEL_BENIGN = "benign"
LABEL_OTHER = "other_attack"
LABEL_UNMATCHED = "unmatched"
LABEL_CONFLICTING = "conflicting"
LABEL_OUT_OF_SCOPE = "out_of_scope"
RESERVED_LABELS = (LABEL_BENIGN, LABEL_OTHER, LABEL_UNMATCHED, LABEL_CONFLICTING,
                   LABEL_OUT_OF_SCOPE)
_UNMATCHED, _CONFLICTING, _OUT = -1, -2, -3      # codes of a join batch (labels are >= 0)

CLASS_ATTACKER = "attacker"
CLASS_BENIGN = "benign"
CLASS_EXCLUDED = "excluded"

# Sequence outcomes (7.4)
SEQ_ATTACK, SEQ_BENIGN, SEQ_DROPPED = "attack", "benign", "dropped"
DROP_SOURCE_EXCLUDED = "source_excluded"
DROP_SOURCE_UNCLASSIFIED = "source_unclassified"
DROP_OUT_OF_SCOPE = "out_of_scope_snapshot"
DROP_OTHER_ATTACK = "other_attack_snapshot"
DROP_UNMATCHED = "unmatched_snapshot"
DROP_CONFLICTING = "conflicting_snapshot"
DROP_OUTSIDE_EPISODE = "attacker_not_inside_one_episode"
DROP_EPISODE_LABEL = "attacker_label_not_episode_tool"
DROP_BENIGN_HOST_LABEL = "benign_host_non_benign_snapshot"

_DROP_REASONS = ("bad_address", "bad_port", "bad_protocol", "bad_start", "bad_duration")


class LabelError(Exception):
    """An input is missing, malformed or contradicts the inventory."""


# --------------------------------------------------------------------------------------------
# small helpers
# --------------------------------------------------------------------------------------------

def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 22), b""):
            h.update(chunk)
    return h.hexdigest()


def _json_default(o):
    import numpy as np
    if isinstance(o, np.integer):
        return int(o)
    if isinstance(o, np.floating):
        return float(o)
    if isinstance(o, np.bool_):
        return bool(o)
    if isinstance(o, (set, frozenset)):
        return sorted(o)
    raise TypeError("not JSON serialisable: %r" % (o,))


def _write_json(path, obj):
    tmp = path + ".partial"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, sort_keys=True, default=_json_default)
        fh.write("\n")
    os.replace(tmp, path)


def _read_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def ip_str(value):
    return str(ipaddress.IPv4Address(int(value)))


def _iso_us(us):
    """UTC-style ISO text of a microsecond count, for reading only."""
    import datetime
    return (datetime.datetime(1970, 1, 1) + datetime.timedelta(microseconds=int(us))).isoformat(
        sep=" ", timespec="microseconds")


def _extract():
    try:
        import cic_extract
    except ImportError:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import cic_extract
    return cic_extract


def parse_ipv4(values):
    """int64 array of the IPv4 addresses of a Series of strings, -1 where one does not parse."""
    table = {}
    for u in values.unique():
        try:
            table[u] = int(ipaddress.IPv4Address(str(u).strip()))
        except ValueError:
            table[u] = -1
    return values.map(table).to_numpy(dtype="int64")


# --------------------------------------------------------------------------------------------
# the attempted test (a parameter: fixed in G1 from the real values)
# --------------------------------------------------------------------------------------------

class AttemptedTest:
    """A record is attempted when its Attempted Category text is not one of `clear_values`, or
    when `label_regex` (optional) is found in its Label. The default is a placeholder for the
    synthetic tests; G1 writes the real test out before any join (10, G1; 7.3)."""

    def __init__(self, clear_values=DEFAULT_ATTEMPTED_CLEAR, label_regex=None):
        self.clear_values = tuple(clear_values)
        self.label_regex = label_regex

    def __call__(self, label, category):
        cat = category.astype(str).str.strip()
        att = ~cat.isin(self.clear_values)
        if self.label_regex:
            att = att | label.astype(str).str.contains(self.label_regex, regex=True)
        return att

    def describe(self):
        return {"clear_values": list(self.clear_values), "label_regex": self.label_regex,
                "text": "attempted if the Attempted Category text is not one of %s%s"
                        % (json.dumps(list(self.clear_values)),
                           "" if not self.label_regex else
                           " or the Label matches /%s/" % self.label_regex)}

    @classmethod
    def from_dict(cls, d):
        return cls(d["clear_values"], d.get("label_regex"))


def effective_labels(df, attempted, benign_label):
    """Label of every record with the attempted ones relabelled benign (7.3)."""
    att = attempted(df["label"], df["attempted"])
    return df["label"].where(~att, benign_label)


# --------------------------------------------------------------------------------------------
# records: one day's CSV -> compact Parquet
# --------------------------------------------------------------------------------------------

def _csv_header(path, encoding):
    with open(path, newline="", encoding=encoding) as fh:
        return next(csv.reader(fh))


def resolve_columns(header, columns):
    """The header index-free check: every wanted column once (names compared after strip)."""
    stripped = [h.strip() for h in header]
    for key, name in columns.items():
        n = stripped.count(name.strip())
        if n == 0:
            raise LabelError("column %r (%s) is not in the header" % (name, key))
        if n > 1:
            raise LabelError("column %r (%s) occurs %d times in the header" % (name, key, n))
    return {k: v.strip() for k, v in columns.items()}


def convert_chunk(chunk, cols, first_row, time_format, unit_us):
    """(arrays of the kept rows as a dict, {reason: dropped count}, negative duration count) of
    one chunk read as text. A row is dropped for the first reason in _DROP_REASONS that applies."""
    import numpy as np
    import pandas as pd
    n = len(chunk)
    src = parse_ipv4(chunk[cols["src_ip"]])
    dst = parse_ipv4(chunk[cols["dst_ip"]])
    ok_addr = (src >= 0) & (dst >= 0)

    def number(name, lo, hi):
        v = pd.to_numeric(chunk[cols[name]], errors="coerce").to_numpy(dtype="float64")
        good = np.isfinite(v) & (v == np.floor(np.where(np.isfinite(v), v, 0))) \
            & (v >= lo) & (v <= hi)
        return np.where(good, v, 0).astype("int64"), good

    sport, ok_sp = number("src_port", 0, 65535)
    dport, ok_dp = number("dst_port", 0, 65535)
    proto, ok_pr = number("protocol", 0, 255)
    dt = pd.to_datetime(chunk[cols["start"]].str.strip(), format=time_format or "ISO8601",
                        errors="coerce")
    if getattr(dt.dt, "tz", None) is not None:
        dt = dt.dt.tz_convert("UTC").dt.tz_localize(None)
    ok_t = dt.notna().to_numpy()
    start_us = dt.astype("datetime64[us]").to_numpy().view("int64")
    dur = pd.to_numeric(chunk[cols["duration"]], errors="coerce").to_numpy(dtype="float64")
    dur = dur * unit_us
    ok_d = np.isfinite(dur) & (np.abs(dur) < 9.0e15)
    dur_us = np.rint(np.where(ok_d, dur, 0)).astype("int64")

    fails = [~ok_addr, ~(ok_sp & ok_dp), ~ok_pr, ~ok_t, ~ok_d]
    reason = np.full(n, -1)
    for i in range(len(fails) - 1, -1, -1):
        reason[fails[i]] = i
    keep = reason < 0
    dropped = {r: int((reason == i).sum()) for i, r in enumerate(_DROP_REASONS)}
    out = {
        "row": (first_row + np.arange(n, dtype="int64"))[keep],
        "src_ip": src[keep].astype("uint32"), "dst_ip": dst[keep].astype("uint32"),
        "src_port": sport[keep].astype("uint16"), "dst_port": dport[keep].astype("uint16"),
        "proto": proto[keep].astype("uint8"),
        "start_us": start_us[keep], "duration_us": dur_us[keep],
        "label": chunk[cols["label"]].str.strip()[keep].to_numpy(dtype=object),
        "attempted": chunk[cols["attempted"]].str.strip()[keep].to_numpy(dtype=object),
    }
    return out, dropped, int((dur_us[keep] < 0).sum())


_RECORD_SCHEMA = (("row", "int64"), ("src_ip", "uint32"), ("dst_ip", "uint32"),
                  ("src_port", "uint16"), ("dst_port", "uint16"), ("proto", "uint8"),
                  ("start_us", "int64"), ("duration_us", "int64"), ("label", "string"),
                  ("attempted", "string"))


def write_records(csv_path, day, out_dir, columns=None, time_format=None,
                  duration_unit_us=DEFAULT_DURATION_UNIT_US, encoding=DEFAULT_ENCODING,
                  chunk_rows=100000, max_fail_share=PARSE_FAIL_MAX_SHARE,
                  id_column=DEFAULT_ID_COLUMN):
    """Stream the CSV in chunks, keep the label fields, write records.parquet and the manifest.
    Duplicated ids and duplicated rows are counted, never removed. The status is
    `parse_failures` (and the records cannot be loaded) when more than `max_fail_share` of the
    rows fail a parse. Returns the manifest."""
    import pandas as pd
    import pyarrow as pa
    import pyarrow.parquet as pq
    cols = dict(DEFAULT_COLUMNS)
    cols.update(columns or {})
    started = time.time()
    os.makedirs(out_dir, exist_ok=True)
    header = _csv_header(csv_path, encoding)
    cols = resolve_columns(header, cols)
    stripped = [h.strip() for h in header]
    id_name = id_column.strip() if id_column and id_column.strip() in stripped else None
    schema = pa.schema([(n, getattr(pa, t)()) for n, t in _RECORD_SCHEMA])
    final = os.path.join(out_dir, "records.parquet")
    writer = pq.ParquetWriter(final + ".partial", schema, compression="zstd")
    manifest = {"format_version": FORMAT_VERSION, "day": day, "status": "error",
                "input": {"path": os.path.abspath(csv_path),
                          "bytes": os.path.getsize(csv_path), "sha256": _sha256_file(csv_path)},
                "columns": cols, "header_columns": [h.strip() for h in header],
                "time_format": time_format or "ISO8601", "duration_unit_us": duration_unit_us,
                "encoding": encoding}
    rows_read = rows_kept = neg = 0
    dup_ids = dup_full = dup_content = 0
    seen_ids, seen_full, seen_content = set(), set(), set()
    dropped = collections.Counter()
    pairs = collections.Counter()
    t_min = t_max = None
    try:
        reader = pd.read_csv(csv_path, dtype=str, keep_default_na=False, encoding=encoding,
                             chunksize=chunk_rows)
        for chunk in reader:
            chunk.columns = [c.strip() for c in chunk.columns]
            if id_name is not None:
                for v in chunk[id_name].tolist():
                    if v in seen_ids:
                        dup_ids += 1
                    seen_ids.add(v)
            for hashes, seen, which in (
                    (pd.util.hash_pandas_object(chunk, index=False).tolist(), seen_full, 0),
                    (pd.util.hash_pandas_object(
                        chunk.drop(columns=[id_name]) if id_name else chunk,
                        index=False).tolist(), seen_content, 1)):
                n_dup = 0
                for v in hashes:
                    if v in seen:
                        n_dup += 1
                    seen.add(v)
                if which == 0:
                    dup_full += n_dup
                else:
                    dup_content += n_dup
            out, drop, nneg = convert_chunk(chunk, cols, rows_read, time_format,
                                            duration_unit_us)
            dropped.update(drop)
            neg += nneg
            for (lab, att), c in chunk.groupby([cols["label"], cols["attempted"]]).size().items():
                pairs[(lab.strip(), att.strip())] += int(c)
            if len(out["row"]):
                lo, hi = int(out["start_us"].min()), int(out["start_us"].max())
                t_min = lo if t_min is None else min(t_min, lo)
                t_max = hi if t_max is None else max(t_max, hi)
                writer.write_table(pa.table({n: out[n] for n, _t in _RECORD_SCHEMA},
                                            schema=schema))
            rows_read += len(chunk)
            rows_kept += len(out["row"])
        writer.close()
        os.replace(final + ".partial", final)
    except BaseException:
        try:
            writer.close()
        except Exception:
            pass
        raise
    total_dropped = int(sum(dropped.values()))
    share = total_dropped / rows_read if rows_read else 0.0
    manifest.update({
        "status": "parse_failures" if share > max_fail_share else "complete",
        "rows_read": rows_read, "rows_kept": rows_kept,
        "rows_dropped": dict(dropped), "rows_dropped_total": total_dropped,
        "parse_failure_share": share, "parse_failure_max_share": max_fail_share,
        "duplicates": {"id_column": id_name,
                       "duplicate_ids": dup_ids if id_name else None,
                       "duplicate_rows_all_columns": dup_full,
                       "duplicate_rows_except_id": dup_content,
                       "note": "counted over all rows read, none removed; row hashes (64 bit)"},
        "negative_duration_rows": neg,
        "start_us_min": t_min, "start_us_max": t_max,
        "label_attempted_counts": [[a, b, c] for (a, b), c in sorted(pairs.items())],
        "output": {"name": "records.parquet", "bytes": os.path.getsize(final),
                   "sha256": _sha256_file(final)},
        "seconds": round(time.time() - started, 3)})
    _write_json(os.path.join(out_dir, "manifest.json"), manifest)
    return manifest


def load_records(rec_dir):
    """(day, DataFrame, manifest) of a records directory."""
    import pandas as pd
    man = _read_json(os.path.join(rec_dir, "manifest.json"))
    if man.get("status") != "complete":
        raise LabelError("%s: the records manifest is not complete" % rec_dir)
    return man["day"], pd.read_parquet(os.path.join(rec_dir, "records.parquet")), man


# --------------------------------------------------------------------------------------------
# G1, label part: victim, tools, episodes, source classes
# --------------------------------------------------------------------------------------------

def build_episodes(starts_us, durations_us, gap_us):
    """Episodes of one label (7.1). Records are ordered by start; a record begins a new episode
    when its start is more than `gap_us` after the latest end (start plus duration) of all
    earlier records of the label. An episode runs from the start of its first record to the
    latest end of its records. Returns [(start, end, records)]."""
    n = len(starts_us)
    order = sorted(range(n), key=lambda i: (int(starts_us[i]), i))
    episodes = []
    cur = None
    latest_end = None
    for i in order:
        s = int(starts_us[i])
        e = s + int(durations_us[i])
        if cur is None or s - latest_end > gap_us:
            if cur is not None:
                episodes.append(tuple(cur))
            cur = [s, e, 1]
        else:
            cur[1] = max(cur[1], e)
            cur[2] += 1
        latest_end = e if latest_end is None else max(latest_end, e)
    if cur is not None:
        episodes.append(tuple(cur))
    return episodes


def episodes_overlap(a, b):
    """Closed intervals (start, end, ...) intersect."""
    return a[0] <= b[1] and b[0] <= a[1]


def choose_victim(votes):
    """votes: {address: (tools counted, attack records)}. The address with the most tools, then
    the most attack-labelled records, then the lower numeric address (7.1)."""
    if not votes:
        return None
    return sorted(votes, key=lambda a: (-votes[a][0], -votes[a][1], a))[0]


def build_inventory(frames, tools, attempted=None, benign_label=DEFAULT_BENIGN_LABEL,
                    victim_protocol=IPPROTO_TCP, gap_s=EPISODE_GAP_S, min_tools=MIN_TOOLS,
                    other_attack_labels=()):
    """The G1 inventory from the label fields (pure function). `frames` maps a day to its
    records DataFrame (columns of load_records); `tools` is the list of tool label strings."""
    import numpy as np
    import pandas as pd
    attempted = attempted or AttemptedTest()
    tools = sorted(set(tools))
    bad = [t for t in tools if t in RESERVED_LABELS or t == benign_label]
    if bad:
        raise LabelError("a tool label collides with a reserved label: %s" % bad)
    parts = []
    for day, df in frames.items():
        d = df.copy()
        d["eff"] = effective_labels(d, attempted, benign_label)
        d["day"] = day
        parts.append(d)
    allr = pd.concat(parts, ignore_index=True)
    allr["eff"] = allr["eff"].astype("category")
    stop = []
    warnings = []

    labels_per_day = {}
    for day, d in allr.groupby("day", observed=True):
        labels_per_day[day] = {
            "records": int(len(d)),
            "raw_labels": {k: int(v) for k, v in d["label"].value_counts().items()},
            "effective_labels": {k: int(v) for k, v in d["eff"].value_counts().items() if v},
            "attempted_test_matches": int(attempted(d["label"], d["attempted"]).sum()),
            "relabelled_records": int((d["eff"] != d["label"]).sum()),
            "negative_duration_records": int((d["duration_us"] < 0).sum())}

    # every distinct label string, with its role in this inventory (10, G1)
    declared_other = sorted(set(other_attack_labels or ()))
    raw_counts = allr["label"].value_counts()
    table = []
    for lab, n in sorted(raw_counts.items()):
        role = ("benign" if lab == benign_label else "tool" if lab in tools else
                "other_attack" if lab in declared_other else "unknown")
        table.append({"label": lab, "records": int(n), "role": role})
    unknown = [r["label"] for r in table if r["role"] == "unknown"]
    if unknown:
        warnings.append("label strings that are neither the benign string, a listed tool nor a "
                        "declared other attack: %s" % unknown)
    if benign_label not in set(raw_counts.index):
        warnings.append("the benign label string %r does not occur" % benign_label)

    # victim (7.1)
    sel = allr[allr["eff"].isin(tools)]
    if victim_protocol is not None:
        sel = sel[sel["proto"] == victim_protocol]
    votes = {}
    if len(sel):
        sel = sel.assign(eff=sel["eff"].astype(str))
        g = sel.groupby("dst_ip").agg(n_tools=("eff", "nunique"), n_records=("eff", "size"))
        votes = {int(a): (int(r.n_tools), int(r.n_records)) for a, r in g.iterrows()}
    victim = choose_victim(votes)
    candidates = [{"address": ip_str(a), "tools": votes[a][0], "records": votes[a][1]}
                  for a in sorted(votes, key=lambda a: (-votes[a][0], -votes[a][1], a))]
    inv = {"format_version": FORMAT_VERSION,
           "parameters": {"tools_listed": tools, "benign_label": benign_label,
                          "attempted_test": attempted.describe(),
                          "victim_protocol": victim_protocol, "episode_gap_s": gap_s,
                          "min_tools": min_tools, "clock": "record"},
           "days": sorted(frames), "labels": labels_per_day, "label_strings": table,
           "unknown_labels": unknown, "other_attack_labels": declared_other,
           "victim_candidates": candidates}
    if victim is None:
        stop.append("no attack-labelled record of a listed tool: no victim")
        inv.update({"status": "STOP", "stop_reasons": stop, "victim": None,
                    "warnings": warnings})
        return inv
    inv["victim"] = ip_str(victim)

    # tools: present, towards the victim, episodes, overlaps (10, G1)
    present = set(allr.loc[allr["eff"].isin(tools), "eff"].astype(str))
    tv = allr[(allr["dst_ip"] == victim)]
    dropped = {}
    episodes = {}                       # (tool, day) -> [(start, end, n)]
    for t in tools:
        if t not in present:
            dropped[t] = {"reason": "no_attack_record"}
            continue
        rows = tv[tv["eff"] == t]
        if not len(rows):
            dropped[t] = {"reason": "no_record_towards_victim"}
            continue
        for day, d in rows.groupby("day", observed=True):
            episodes[(t, day)] = build_episodes(d["start_us"].to_numpy(),
                                                d["duration_us"].to_numpy(),
                                                int(round(gap_s * 1e6)))
    overlapping = collections.defaultdict(set)
    keys = sorted(episodes)
    for i, (t1, d1) in enumerate(keys):
        for t2, d2 in keys[i + 1:]:
            if d1 != d2 or t1 == t2:
                continue
            if any(episodes_overlap(a, b) for a in episodes[(t1, d1)]
                   for b in episodes[(t2, d2)]):
                overlapping[t1].add(t2)
                overlapping[t2].add(t1)
    for t in sorted(overlapping):
        dropped[t] = {"reason": "episode_overlaps_another_tool",
                      "with": sorted(overlapping[t])}
    kept = sorted(t for t in tools if t not in dropped)
    k = len(kept)
    inv["tools"] = {"listed": tools, "kept": kept, "k": k, "dropped": dropped,
                    "order": "ascending by label string, code point"}
    ep_list = []
    for (t, day) in sorted(episodes):
        if t not in kept:
            continue
        for idx, (s, e, n) in enumerate(episodes[(t, day)]):
            if e < s:
                warnings.append("episode %s/%s/%d ends before it starts (negative duration)"
                                % (t, day, idx))
            ep_list.append({"tool": t, "day": day, "index": idx, "start_us": s, "end_us": e,
                            "start": _iso_us(s), "end": _iso_us(e), "records": n})
    inv["episodes"] = ep_list
    if k < min_tools:
        stop.append("fewer than %d tools remain (k = %d)" % (min_tools, k))

    # source classes (7.2): every record towards the victim, all days, as published
    kept_set = set(kept)
    tvv = tv.copy()
    is_kept = tvv["eff"].isin(kept_set).to_numpy()
    is_benign = (tvv["eff"] == benign_label).to_numpy()
    tvv["_kept"] = is_kept
    tvv["_other"] = ~is_kept & ~is_benign
    per_src = tvv.groupby("src_ip")[["_kept", "_other"]].any()
    cls = np.where(per_src["_kept"], CLASS_ATTACKER,
                   np.where(per_src["_other"], CLASS_EXCLUDED, CLASS_BENIGN))
    cls = pd.Series(cls, index=per_src.index)
    per_day = {}
    for day, d in tvv.groupby("day", observed=True):
        srcs = pd.unique(d["src_ip"])
        c = cls.reindex(srcs).value_counts()
        per_day[day] = {n: int(c.get(n, 0)) for n in (CLASS_ATTACKER, CLASS_BENIGN,
                                                       CLASS_EXCLUDED)}
    inv["sources"] = {c: sorted(ip_str(a) for a in cls.index[cls == c]) for c in
                      (CLASS_ATTACKER, CLASS_BENIGN, CLASS_EXCLUDED)}
    inv["source_counts"] = {"all_days": {c: len(inv["sources"][c]) for c in inv["sources"]},
                            "per_day": per_day,
                            "attackers_with_other_attack_records":
                                int(((cls == CLASS_ATTACKER) & per_src["_other"]).sum())}

    # tuple counts: published direction (initiator as source) and reversed (victim as source)
    counts = {}
    for day, d in allr.groupby("day", observed=True):
        fwd = d["dst_ip"] == victim
        rev = d["src_ip"] == victim
        counts[day] = {"forward_records": int(fwd.sum()), "reversed_records": int(rev.sum()),
                       "forward_tcp_records": int((fwd & (d["proto"] == IPPROTO_TCP)).sum()),
                       "reversed_tcp_records": int((rev & (d["proto"] == IPPROTO_TCP)).sum())}
    inv["tuple_counts"] = counts
    nontcp = allr[(allr["dst_ip"] == victim) & (allr["proto"] != IPPROTO_TCP)]
    inv["non_tcp_records_towards_victim"] = {
        k_: int(v) for k_, v in nontcp["eff"].value_counts().items() if v}
    inv["warnings"] = warnings
    inv["status"] = "STOP" if stop else "PASS"
    inv["stop_reasons"] = stop
    return inv


def load_inventory(path, require_pass=True):
    inv = _read_json(path)
    if inv.get("format_version") != FORMAT_VERSION:
        raise LabelError("%s: unknown inventory format" % path)
    if require_pass and inv.get("status") != "PASS":
        raise LabelError("%s: the G1 inventory status is %s" % (path, inv.get("status")))
    return inv


# --------------------------------------------------------------------------------------------
# G2, record part
# --------------------------------------------------------------------------------------------

def check_g2(inventory, frames, days=("wednesday", "friday")):
    """Benign hosts (7.2) with at least one TCP record towards the victim on one of `days`, against
    max(10, 2k) (10, G2). `frames` maps a day to its records DataFrame."""
    victim = int(ipaddress.IPv4Address(inventory["victim"]))
    benign = {int(ipaddress.IPv4Address(a)) for a in inventory["sources"]["benign"]}
    k = inventory["tools"]["k"]
    missing = [d for d in days if d not in frames]
    if missing:
        raise LabelError("no records for the day(s) %s" % missing)
    seen = set()
    per_day = {}
    for d in days:
        df = frames[d]
        tcp_to_victim = (df["dst_ip"] == victim) & (df["proto"] == IPPROTO_TCP)
        srcs = set(int(a) for a in df.loc[tcp_to_victim, "src_ip"].unique()) & benign
        per_day[d] = len(srcs)
        seen |= srcs
    need = max(G2_MIN_HOSTS, G2_PER_TOOL * k)
    return {"format_version": FORMAT_VERSION, "check": "G2 records", "days": list(days),
            "k": k, "required": need, "benign_hosts": len(seen), "per_day": per_day,
            "g1_status": inventory.get("status"),
            "status": "PASS" if len(seen) >= need else "STOP"}


# --------------------------------------------------------------------------------------------
# clock offset (10, G1)
# --------------------------------------------------------------------------------------------

def round_offset(median_s):
    """Rounded to a whole second, a half going up: floor(x + 0.5)."""
    return int(math.floor(median_s + 0.5))


def flow_first_seen(snapshots_path, batch_rows=1000000):
    """DataFrame (KEY columns, first_seen_ns): the first packet time of every flow of a
    snapshots.parquet file (the minimum over its snapshots)."""
    import pandas as pd
    import pyarrow.parquet as pq
    pf = pq.ParquetFile(snapshots_path)
    cols = list(KEY) + ["first_seen_ns"]
    parts = []
    for batch in pf.iter_batches(batch_size=batch_rows, columns=cols):
        df = batch.to_pandas().astype("int64")
        parts.append(df.groupby(list(KEY), as_index=False)["first_seen_ns"].min())
    if not parts:
        return pd.DataFrame({c: pd.Series(dtype="int64") for c in cols})
    return pd.concat(parts, ignore_index=True).groupby(list(KEY), as_index=False)[
        "first_seen_ns"].min()


def estimate_offset(records, flows, victim, benign_label=DEFAULT_BENIGN_LABEL,
                    attempted=None, min_records=OFFSET_MIN_RECORDS):
    """The clock offset of one capture: the median, over benign records whose forward 5-tuple
    occurs once among the day's records and also names a flow of the capture, of the record's
    start minus the flow's first packet time, rounded to a whole second. At least `min_records`
    such records are needed (10, G1), otherwise the status is STOP and offset_s is None. Returns
    a dict with the count (records_used) and the range of the differences (min_s, max_s)."""
    import numpy as np
    attempted = attempted or AttemptedTest()
    eff = effective_labels(records, attempted, benign_label)
    keys = list(KEY)
    r = records[keys + ["start_us"]].astype("int64")
    r["eff"] = eff.to_numpy()
    r["n"] = r.groupby(keys)["start_us"].transform("size")
    cand = r[(r["dst_ip"] == victim) & (r["proto"] == IPPROTO_TCP) & (r["eff"] == benign_label)]
    uniq = cand[cand["n"] == 1]
    m = uniq.merge(flows, on=keys, how="inner")
    out = {"candidate_records": int(len(cand)), "unique_tuple_records": int(len(uniq)),
           "matched_flows": int(len(m)), "records_used": int(len(m)),
           "required_records": min_records}
    if not len(m):
        out.update({"median_s": None, "offset_s": None, "status": "STOP"})
        return out
    diff_s = (m["start_us"].to_numpy() * 1000 - m["first_seen_ns"].to_numpy()) / 1e9
    med = float(np.median(diff_s))
    enough = len(m) >= min_records
    out.update({"median_s": med, "offset_s": round_offset(med) if enough else None,
                "min_s": float(diff_s.min()), "max_s": float(diff_s.max()),
                "status": "PASS" if enough else "STOP"})
    return out


# --------------------------------------------------------------------------------------------
# the label join (7.3)
# --------------------------------------------------------------------------------------------

def episodes_capture_clock(inventory, day, offset_s):
    """[(tool, index, start_ns, end_ns)] of one day on the capture clock."""
    out = []
    for e in inventory["episodes"]:
        if e["day"] == day:
            out.append((e["tool"], e["index"], (e["start_us"] - offset_s * 1000000) * 1000,
                        (e["end_us"] - offset_s * 1000000) * 1000))
    return out


def _record_index(recs, codes, offset_us, widen_ns, swap):
    """Records as a lookup frame on the capture clock; with `swap` the tuple is reversed, so
    that it can be joined to a snapshot's forward tuple."""
    import numpy as np
    import pandas as pd
    s = (recs["start_us"].to_numpy("int64") - offset_us) * 1000
    e = s + recs["duration_us"].to_numpy("int64") * 1000
    a, b, c, d = ("dst_ip", "src_ip", "dst_port", "src_port") if swap else \
        ("src_ip", "dst_ip", "src_port", "dst_port")
    return pd.DataFrame({"src_ip": recs[a].to_numpy("int64"), "dst_ip": recs[b].to_numpy("int64"),
                         "src_port": recs[c].to_numpy("int64"),
                         "dst_port": recs[d].to_numpy("int64"),
                         "proto": recs["proto"].to_numpy("int64"),
                         "s": s - widen_ns, "e": e + widen_ns,
                         "code": np.asarray(codes, dtype="int64")})


def _lookup(batch, index, rows):
    """Per snapshot row in `rows` (positions in batch) the min and max label code of the
    records with its tuple whose widened span contains its last-packet time."""
    import pandas as pd
    sub = batch.iloc[rows][list(KEY) + ["t"]].copy()
    sub["i"] = rows
    m = sub.merge(index, on=list(KEY), how="inner")
    m = m[(m["t"] >= m["s"]) & (m["t"] <= m["e"])]
    if not len(m):
        return pd.DataFrame({"min": [], "max": []}, index=pd.Index([], dtype="int64"))
    return m.groupby("i")["code"].agg(["min", "max"])


def join_batch(batch, fwd_index, rev_index, victim):
    """Codes and reversed flags of one batch of snapshots (DataFrame with KEY columns as int64
    and `t`, the last-packet time in ns). Codes: >= 0 the label code of the single label,
    _UNMATCHED, _CONFLICTING, _OUT (not a TCP snapshot towards the victim)."""
    import numpy as np
    n = len(batch)
    code = np.full(n, _UNMATCHED, dtype="int64")
    rev = np.zeros(n, dtype=bool)
    inscope = ((batch["dst_ip"] == victim) & (batch["proto"] == IPPROTO_TCP)).to_numpy()
    code[~inscope] = _OUT
    todo = np.flatnonzero(inscope)
    for index, is_rev in ((fwd_index, False), (rev_index, True)):
        if not len(todo):
            break
        g = _lookup(batch, index, todo)
        if len(g):
            pos = g.index.to_numpy()
            code[pos] = np.where(g["min"].to_numpy() == g["max"].to_numpy(),
                                 g["min"].to_numpy(), _CONFLICTING)
            rev[pos] = is_rev
        todo = todo[code[todo] == _UNMATCHED]
    return code, rev


def label_names(eff_names, kept, benign_label):
    """Output label of each effective label string: benign, a kept tool, or other attack."""
    out = []
    for name in eff_names:
        out.append(LABEL_BENIGN if name == benign_label else
                   (name if name in kept else LABEL_OTHER))
    return out


def join_day(snapshots_path, records, inventory, day, offset_s, out_path, widen_s=WIDEN_S,
             batch_rows=1000000):
    """Label every snapshot of one capture (7.3) and write `out_path` (columns `label`,
    `reversed`), row for row aligned with `snapshots_path`. Returns the day's counts."""
    import numpy as np
    import pyarrow as pa
    import pyarrow.parquet as pq
    victim = int(ipaddress.IPv4Address(inventory["victim"]))
    benign_label = inventory["parameters"]["benign_label"]
    attempted = AttemptedTest.from_dict(inventory["parameters"]["attempted_test"])
    kept = set(inventory["tools"]["kept"])
    attackers = np.array(sorted(int(ipaddress.IPv4Address(a))
                                for a in inventory["sources"][CLASS_ATTACKER]), dtype="int64")
    eff = effective_labels(records, attempted, benign_label).astype(str)
    names = sorted(eff.unique())
    code_of = {n: i for i, n in enumerate(names)}
    codes = eff.map(code_of).to_numpy("int64")
    out_names = label_names(names, kept, benign_label)
    lookup = np.array([LABEL_OUT_OF_SCOPE, LABEL_CONFLICTING, LABEL_UNMATCHED] + out_names,
                      dtype=object)
    widen_ns = int(round(widen_s * 1e9))
    off_us = int(offset_s) * 1000000
    fwd_sel = (records["dst_ip"] == victim).to_numpy()
    rev_sel = (records["src_ip"] == victim).to_numpy()
    fwd_index = _record_index(records[fwd_sel], codes[fwd_sel], off_us, widen_ns, False)
    rev_index = _record_index(records[rev_sel], codes[rev_sel], off_us, widen_ns, True)
    eps = [(t, s, e) for t, _i, s, e in episodes_capture_clock(inventory, day, offset_s)]
    tool_stats = {t: collections.Counter() for t in sorted(kept)}

    pf = pq.ParquetFile(snapshots_path)
    schema = pa.schema([("label", pa.string()), ("reversed", pa.bool_())])
    writer = pq.ParquetWriter(out_path + ".partial", schema, compression="zstd")
    counts = collections.Counter()
    try:
        for rb in pf.iter_batches(batch_size=batch_rows,
                                  columns=list(KEY) + ["last_seen_ns"]):
            b = rb.to_pandas()
            batch = b[list(KEY)].astype("int64")
            batch["t"] = b["last_seen_ns"].to_numpy("int64")
            code, rev = join_batch(batch, fwd_index, rev_index, victim)
            inscope = code != _OUT
            counts["rows"] += len(batch)
            counts["in_scope"] += int(inscope.sum())
            counts["unmatched"] += int((code == _UNMATCHED).sum())
            counts["conflicting"] += int((code == _CONFLICTING).sum())
            single = code >= 0
            counts["single_label"] += int(single.sum())
            counts["via_reversed_single"] += int((single & rev).sum())
            counts["via_reversed_conflicting"] += int(((code == _CONFLICTING) & rev).sum())
            out_label = lookup[code + 3]
            for lab in (LABEL_BENIGN, LABEL_OTHER):
                counts["label:" + lab] += int((single & (out_label == lab)).sum())
            from_att = np.isin(batch["src_ip"].to_numpy(), attackers) & inscope
            t = batch["t"].to_numpy()
            for tool, s, e in eps:
                m = from_att & (t >= s) & (t <= e)
                st = tool_stats[tool]
                st["snapshots"] += int(m.sum())
                st["single_label"] += int((m & single).sum())
                st["labelled_as_tool"] += int((m & (out_label == tool)).sum())
                st["labelled_benign"] += int((m & (out_label == LABEL_BENIGN)).sum())
                st["labelled_other_attack"] += int((m & (out_label == LABEL_OTHER)).sum())
                st["unmatched"] += int((m & (code == _UNMATCHED)).sum())
                st["conflicting"] += int((m & (code == _CONFLICTING)).sum())
            writer.write_table(pa.table({"label": pa.array(out_label.tolist(), pa.string()),
                                         "reversed": pa.array(rev)}, schema=schema))
        writer.close()
        os.replace(out_path + ".partial", out_path)
    except BaseException:
        try:
            writer.close()
        except Exception:
            pass
        raise
    res = dict(counts)
    res["per_tool"] = {t: dict(c) for t, c in tool_stats.items()}
    return res


def _share(a, b):
    return None if not b else a / b


def summarise_join(per_day):
    """Pooled and per-day matched shares (10, G1) from the per-day counts of join_day."""
    def one(c):
        n = c.get("in_scope", 0)
        return {"snapshots": n, "single_label": c.get("single_label", 0),
                "unmatched": c.get("unmatched", 0), "conflicting": c.get("conflicting", 0),
                "matched_share": _share(c.get("single_label", 0), n),
                "via_reversed": c.get("via_reversed_single", 0)
                + c.get("via_reversed_conflicting", 0),
                "reversed_share": _share(c.get("via_reversed_single", 0)
                                         + c.get("via_reversed_conflicting", 0), n),
                "reversed_share_of_single_label": _share(c.get("via_reversed_single", 0),
                                                         c.get("single_label", 0))}
    pooled = collections.Counter()
    tools = {}
    for day, c in per_day.items():
        for k, v in c.items():
            if k != "per_tool":
                pooled[k] += v
        for t, st in c.get("per_tool", {}).items():
            acc = tools.setdefault(t, collections.Counter())
            acc.update(st)
    out = {"pooled": one(pooled), "per_day": {d: one(c) for d, c in per_day.items()},
           "per_tool": {}}
    for t, st in sorted(tools.items()):
        n = st.get("snapshots", 0)
        out["per_tool"][t] = {"snapshots": n, "single_label": st.get("single_label", 0),
                              "labelled_as_tool": st.get("labelled_as_tool", 0),
                              "labelled_benign": st.get("labelled_benign", 0),
                              "labelled_other_attack": st.get("labelled_other_attack", 0),
                              "tool_share": _share(st.get("labelled_as_tool", 0), n),
                              "benign_share": _share(st.get("labelled_benign", 0), n),
                              "other_attack_share": _share(st.get("labelled_other_attack", 0), n),
                              "unmatched": st.get("unmatched", 0),
                              "conflicting": st.get("conflicting", 0),
                              "matched_share": _share(st.get("single_label", 0), n),
                              "dropped_share": _share(n - st.get("single_label", 0), n)}
    share = out["pooled"]["matched_share"]
    out["threshold"] = MATCHED_SHARE_MIN
    out["status"] = ("STOP" if share is None or share < MATCHED_SHARE_MIN else "PASS")
    return out


# --------------------------------------------------------------------------------------------
# sequence labels (7.4)
# --------------------------------------------------------------------------------------------

Episode = collections.namedtuple("Episode", "tool index start_ns end_ns")
SeqLabel = collections.namedtuple("SeqLabel", "kind reason tool episode")
WindowLabel = collections.namedtuple("WindowLabel", "poll_idx poll_ns src_ip slot epoch label")


def source_classes(inventory):
    """{address (int): class} from the inventory."""
    out = {}
    for cls, addrs in inventory["sources"].items():
        for a in addrs:
            out[int(ipaddress.IPv4Address(a))] = cls
    return out


def episodes_for(inventory, day, offset_s):
    return [Episode(t, i, s, e) for t, i, s, e in episodes_capture_clock(inventory, day, offset_s)]


def sequence_label(src_class, times_ns, labels, episodes):
    """The label of one sequence (7.4). `src_class` is the source's class (CLASS_*, or None
    when the source has no record towards the victim); `times_ns` the last-packet times of the
    sequence's snapshots on the capture clock and `labels` their join labels (LABEL_*, or a
    tool label string); `episodes` the day's episodes on the capture clock.

    Attack: an attacker source, every snapshot inside one episode (closed interval, no
    widening) and every snapshot labelled with that episode's tool. Benign: a benign host and
    every snapshot labelled benign. Anything else is dropped, with one reason (checked in the
    order below; the order only picks the recorded reason, never the outcome)."""
    if src_class == CLASS_EXCLUDED:
        return SeqLabel(SEQ_DROPPED, DROP_SOURCE_EXCLUDED, None, None)
    if src_class is None:
        return SeqLabel(SEQ_DROPPED, DROP_SOURCE_UNCLASSIFIED, None, None)
    for lab, reason in ((LABEL_OUT_OF_SCOPE, DROP_OUT_OF_SCOPE), (LABEL_OTHER, DROP_OTHER_ATTACK),
                        (LABEL_UNMATCHED, DROP_UNMATCHED), (LABEL_CONFLICTING, DROP_CONFLICTING)):
        if any(x == lab for x in labels):
            return SeqLabel(SEQ_DROPPED, reason, None, None)
    if src_class == CLASS_BENIGN:
        if all(x == LABEL_BENIGN for x in labels):
            return SeqLabel(SEQ_BENIGN, None, None, None)
        return SeqLabel(SEQ_DROPPED, DROP_BENIGN_HOST_LABEL, None, None)
    lo, hi = min(times_ns), max(times_ns)
    for ep in episodes:
        if ep.start_ns <= lo and hi <= ep.end_ns:
            if all(x == ep.tool for x in labels):
                return SeqLabel(SEQ_ATTACK, None, ep.tool, ep.index)
            return SeqLabel(SEQ_DROPPED, DROP_EPISODE_LABEL, None, None)
    return SeqLabel(SEQ_DROPPED, DROP_OUTSIDE_EPISODE, None, None)


def load_label_arrays(labels_path):
    """(codes, names) of a join output's label column: int array and the list of strings."""
    import pyarrow.parquet as pq
    col = pq.read_table(labels_path, columns=["label"], read_dictionary=["label"]).column("label")
    col = col.combine_chunks()
    return col.indices.to_numpy(zero_copy_only=False), col.dictionary.to_pylist()


def iter_labelled_windows(snapshots, last_ns, codes, names, evictions, src_classes, episodes,
                          seq_len=SEQ_LENGTH):
    """Label every window the extractor's builder (cic_extract.iter_windows) produces.
    `snapshots` is the iterable of Snapshot in poll order (cic_extract.iter_snapshots), and
    `last_ns`, `codes` and `names` the last-packet times and label codes of the same snapshots
    in the same order (load_label_arrays). Yields a WindowLabel for every window, dropped ones
    included, with the window's full stream position (poll_idx, src_ip, slot, epoch): the fit
    zips this stream with the builder's, and a dropped window still feeds the consecutive count.

    The builder is reused as it is: each snapshot enters it with its row number in place of the
    initial window (feature position 1), so that the first column of a window's matrix names
    its snapshots."""
    import numpy as np
    X = _extract()

    def tagged():
        for i, s in enumerate(snapshots):
            yield s._replace(raw=s.raw._replace(init_win=i))

    for w in X.iter_windows(tagged(), seq_len, evictions):
        idx = w.X[:, 0].astype(np.int64)
        labs = [names[c] for c in codes[idx]]
        lab = sequence_label(src_classes.get(int(w.src_ip)), last_ns[idx], labs, episodes)
        yield WindowLabel(w.poll_idx, w.poll_ns, w.src_ip, w.slot, w.epoch, lab)


def count_window_labels(window_labels):
    """{kind: n} and {reason: n} over an iterable of WindowLabel."""
    kinds, reasons = collections.Counter(), collections.Counter()
    for w in window_labels:
        kinds[w.label.kind] += 1
        if w.label.reason:
            reasons[w.label.reason] += 1
    return dict(kinds), dict(reasons)


# --------------------------------------------------------------------------------------------
# command line
# --------------------------------------------------------------------------------------------

def _day_paths(items, what):
    out = {}
    for it in items or []:
        if "=" not in it:
            raise LabelError("%s needs DAY=PATH, got %r" % (what, it))
        day, path = it.split("=", 1)
        if day in out:
            raise LabelError("%s names %r twice" % (what, day))
        out[day] = path
    return out


def _col_overrides(items):
    out = {}
    for it in items or []:
        key, _, name = it.partition("=")
        if key not in DEFAULT_COLUMNS or not name:
            raise LabelError("--col needs KEY=COLUMN with KEY one of %s"
                             % ", ".join(DEFAULT_COLUMNS))
        out[key] = name
    return out


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="Label side of the CIC-IDS2017 study.")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("records", help="one day's CSV -> label fields as Parquet")
    r.add_argument("--csv", required=True)
    r.add_argument("--day", required=True, help="a name for the day, e.g. wednesday")
    r.add_argument("--out", required=True, metavar="DIR")
    r.add_argument("--col", action="append", metavar="KEY=COLUMN",
                   help="a column name; keys: %s" % ", ".join(DEFAULT_COLUMNS))
    r.add_argument("--time-format", default=None, metavar="FMT",
                   help="strptime format of the start time (default: ISO 8601)")
    r.add_argument("--duration-unit-us", type=float, default=DEFAULT_DURATION_UNIT_US,
                   help="microseconds per unit of the duration column (default 1)")
    r.add_argument("--encoding", default=DEFAULT_ENCODING)
    r.add_argument("--id-col", default=DEFAULT_ID_COLUMN,
                   help="the id column, for the duplicate count (default %(default)s)")
    r.add_argument("--chunk-rows", type=int, default=100000)

    g = sub.add_parser("g1-labels", help="victim, tools, episodes and source classes")
    g.add_argument("--records", action="append", required=True, metavar="DAY=DIR")
    g.add_argument("--tool", action="append", required=True, metavar="LABEL",
                   help="a tool's label string (repeat)")
    g.add_argument("--benign-label", required=True, metavar="LABEL",
                   help="the label string of benign records (written out in the inventory)")
    g.add_argument("--other-attack", action="append", metavar="LABEL",
                   help="a label string of an attack that is not a listed tool (repeat); any "
                        "other label is reported as unknown")
    g.add_argument("--attempted-clear", action="append", metavar="VALUE",
                   help="an Attempted Category text meaning 'not attempted' (repeat; "
                        "default: -1 and the empty text)")
    g.add_argument("--attempted-label-regex", default=None)
    g.add_argument("--victim-protocol", default=str(IPPROTO_TCP),
                   help="registered: 6 (TCP); other values are refused")
    g.add_argument("--gap-s", type=float, default=EPISODE_GAP_S,
                   help="registered: %s; other values are refused" % EPISODE_GAP_S)
    g.add_argument("--min-tools", type=int, default=MIN_TOOLS,
                   help="registered: %s; other values are refused" % MIN_TOOLS)
    g.add_argument("--out", required=True, metavar="JSON")

    g2 = sub.add_parser("g2-records", help="benign hosts on the listed days against max(10, 2k)")
    g2.add_argument("--inventory", required=True)
    g2.add_argument("--records", action="append", required=True, metavar="DAY=DIR")
    g2.add_argument("--days", nargs="+", default=["wednesday", "friday"])
    g2.add_argument("--out", required=True, metavar="JSON")

    o = sub.add_parser("offset", help="clock offset per capture")
    o.add_argument("--inventory", required=True)
    o.add_argument("--records", action="append", required=True, metavar="DAY=DIR")
    o.add_argument("--snapshots", action="append", required=True, metavar="DAY=DIR",
                   help="the extractor's output directory of that day's capture")
    o.add_argument("--out", required=True, metavar="JSON")

    j = sub.add_parser("join", help="label every snapshot")
    j.add_argument("--inventory", required=True)
    j.add_argument("--offsets", required=True, metavar="JSON")
    j.add_argument("--records", action="append", required=True, metavar="DAY=DIR")
    j.add_argument("--snapshots", action="append", required=True, metavar="DAY=DIR")
    j.add_argument("--widen-s", type=float, default=WIDEN_S,
                   help="registered: %s; other values are refused" % WIDEN_S)
    j.add_argument("--out", required=True, metavar="DIR")
    j.add_argument("--batch-rows", type=int, default=1000000, help=argparse.SUPPRESS)
    return p.parse_args(argv)


def _snapshots_file(dirpath):
    man = os.path.join(dirpath, "manifest.json")
    if os.path.exists(man) and _read_json(man).get("status") != "complete":
        raise LabelError("%s: the extractor did not complete" % dirpath)
    return os.path.join(dirpath, "snapshots.parquet")


def _load_frames(day_dirs):
    frames, mans = {}, {}
    for day, d in day_dirs.items():
        name, df, man = load_records(d)
        if name != day:
            raise LabelError("%s holds day %r, not %r" % (d, name, day))
        frames[day] = df
        mans[day] = man
    return frames, mans


def cmd_records(a):
    man = write_records(a.csv, a.day, a.out, _col_overrides(a.col), a.time_format,
                        a.duration_unit_us, a.encoding, a.chunk_rows, id_column=a.id_col)
    print("records: %d rows read, %d kept, %d dropped" % (
        man["rows_read"], man["rows_kept"], man["rows_dropped_total"]))
    if man["status"] != "complete":
        print("error: %.2f%% of the rows fail a parse (limit %.0f%%); dropped by reason: %s"
              % (100 * man["parse_failure_share"], 100 * man["parse_failure_max_share"],
                 json.dumps(man["rows_dropped"], sort_keys=True)), file=sys.stderr)
        return EXIT_ERROR
    return EXIT_OK


def _registered(name, value, registered):
    if value != registered:
        raise LabelError("%s is a registered value (%s); it is not changed on the command line"
                         % (name, registered))


def cmd_g1(a):
    _registered("--gap-s", a.gap_s, EPISODE_GAP_S)
    _registered("--min-tools", a.min_tools, MIN_TOOLS)
    _registered("--victim-protocol", a.victim_protocol, str(IPPROTO_TCP))
    frames, mans = _load_frames(_day_paths(a.records, "--records"))
    clear = tuple(a.attempted_clear) if a.attempted_clear else DEFAULT_ATTEMPTED_CLEAR
    inv = build_inventory(frames, a.tool, AttemptedTest(clear, a.attempted_label_regex),
                          a.benign_label, IPPROTO_TCP, a.gap_s, a.min_tools,
                          other_attack_labels=a.other_attack)
    inv["inputs"] = {d: {"sha256": m["input"]["sha256"], "rows_kept": m["rows_kept"],
                         "rows_dropped": m["rows_dropped"]} for d, m in mans.items()}
    _write_json(a.out, inv)
    print("g1-labels: %s%s" % (inv["status"], "" if inv["status"] == "PASS"
                               else " (" + "; ".join(inv["stop_reasons"]) + ")"))
    return EXIT_OK if inv["status"] == "PASS" else EXIT_STOP


def cmd_g2(a):
    inv = load_inventory(a.inventory)
    frames, _m = _load_frames(_day_paths(a.records, "--records"))
    res = check_g2(inv, frames, a.days)
    _write_json(a.out, res)
    print("g2-records: %s (%d hosts, %d required)" % (res["status"], res["benign_hosts"],
                                                      res["required"]))
    return EXIT_OK if res["status"] == "PASS" else EXIT_STOP


def cmd_offset(a):
    inv = load_inventory(a.inventory)
    frames, _m = _load_frames(_day_paths(a.records, "--records"))
    snaps = _day_paths(a.snapshots, "--snapshots")
    victim = int(ipaddress.IPv4Address(inv["victim"]))
    attempted = AttemptedTest.from_dict(inv["parameters"]["attempted_test"])
    offsets, details = {}, {}
    for day, d in snaps.items():
        if day not in frames:
            raise LabelError("no records for day %r" % day)
        flows = flow_first_seen(_snapshots_file(d))
        res = estimate_offset(frames[day], flows, victim, inv["parameters"]["benign_label"],
                              attempted)
        details[day] = res
        offsets[day] = res["offset_s"]
    out = {"format_version": FORMAT_VERSION, "offsets_s": offsets, "details": details,
           "definition": "record start minus capture time, whole seconds; "
                         "capture time = record time - offset"}
    _write_json(a.out, out)
    print("offset: %s" % json.dumps(offsets))
    for day, res in details.items():
        if res["status"] != "PASS":
            print("offset: STOP for %s: %d records used, %d needed" % (
                day, res["records_used"], res["required_records"]))
    return EXIT_OK if all(v is not None for v in offsets.values()) else EXIT_STOP


def cmd_join(a):
    _registered("--widen-s", a.widen_s, WIDEN_S)
    inv = load_inventory(a.inventory)
    off = _read_json(a.offsets)["offsets_s"]
    frames, _m = _load_frames(_day_paths(a.records, "--records"))
    snaps = _day_paths(a.snapshots, "--snapshots")
    os.makedirs(a.out, exist_ok=True)
    per_day = {}
    for day, d in snaps.items():
        if off.get(day) is None:
            raise LabelError("no offset for day %r" % day)
        if day not in frames:
            raise LabelError("no records for day %r" % day)
        per_day[day] = join_day(_snapshots_file(d), frames[day], inv, day, off[day],
                                os.path.join(a.out, "labels_%s.parquet" % day), a.widen_s,
                                a.batch_rows)
    res = summarise_join(per_day)
    res.update({"format_version": FORMAT_VERSION, "offsets_s": {d: off[d] for d in snaps},
                "widen_s": a.widen_s})
    _write_json(os.path.join(a.out, "join.json"), res)
    print("join: matched share %s (%s)" % (res["pooled"]["matched_share"], res["status"]))
    return EXIT_OK if res["status"] == "PASS" else EXIT_STOP


def main(argv=None):
    a = parse_args(argv)
    try:
        return {"records": cmd_records, "g1-labels": cmd_g1, "g2-records": cmd_g2,
                "offset": cmd_offset, "join": cmd_join}[a.cmd](a)
    except (LabelError, OSError, ValueError, KeyError) as e:
        print("error: %s: %s" % (type(e).__name__, e), file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
