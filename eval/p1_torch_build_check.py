"""Do two Python interpreters, each with its own torch build, give the same scores, and what does each cost in memory?

The P1 GRU arm (view_gru, from a frozen selection) and the daemon's testbed GRU run in fresh child processes, two per interpreter
(A, B, A, B). Every child reports the sha256 of the float64 bytes of its scores, and its anonymous memory (Anonymous in
/proc/self/smaps_rollup, kB) after the interpreter start, `import bcc`, `import torch`, the daemon's other imports, the arm's load,
the testbed GRU's load and the scoring:

  * the arm on 512 synthetic windows (seed 20261209), scored in batches of 64 and in one batch of 512;
  * with --replay, every score the arm gives while an engine input recorded by the daemon (a l7_record.jsonl) is replayed through
    l7_engine, poll by poll;
  * the testbed GRU (training_results/feature_config_testbed.json) on 256 synthetic sequences from the same random stream.

Only hashes and memory figures are printed, never a score. The exit status is 0 when every hash is equal across all children, 1
when one differs, 2 when a child or an argument fails.

    python eval/p1_torch_build_check.py --python-a A/bin/python --python-b B/bin/python --selection SEL/selection.json \\
        --selection-sha256 HEX [--replay l7_record.jsonl] [--out check.json]

The children run with OMP_NUM_THREADS=2 unless the environment sets it.
"""
import argparse
import gc
import hashlib
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)

FORMAT = "p1-torch-build-check/1"
SEED = 20261209
WINDOWS = 512
BATCH = 64
TESTBED_SEQUENCES = 256
ARM = "view_gru"
FEATURE_CONFIG = os.path.join("training_results", "feature_config_testbed.json")
RUNS = (("a", 1), ("b", 1), ("a", 2), ("b", 2))
STAGES = ("interpreter start", "import bcc", "import torch", "daemon imports", "arm load", "testbed GRU load", "scoring", "end")
SCORE_KEYS = ("synthetic_batches_of_64", "synthetic_one_batch", "testbed_gru")
REPLAY_KEYS = ("replay_windows", "replay_scores")


def parse_anon_kb(text):
    """The Anonymous figure (kB) of the text of a smaps_rollup file."""
    for line in text.splitlines():
        if line.startswith("Anonymous:"):
            return int(line.split()[1])
    raise ValueError("no Anonymous line in smaps_rollup")


def anon_kb():
    with open("/proc/self/smaps_rollup", encoding="ascii") as fh:
        return parse_anon_kb(fh.read())


def digest(values):
    """The sha256 of the float64 bytes of an array of scores."""
    import numpy as np
    return hashlib.sha256(np.ascontiguousarray(values, dtype=np.float64).tobytes()).hexdigest()


def file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def synthetic_windows(rng, n, views, columns):
    """(n, views, columns) float32 token windows: column 0 is the valid flag of the last k views (k from 4 to views), the other columns
    are uniform values scaled by 1, 10 or 1000 per column and window."""
    import numpy as np
    x = (rng.random((n, views, columns)) * rng.choice([1.0, 10.0, 1000.0], size=(n, 1, columns))).astype(np.float32)
    k = rng.integers(min(4, views), views + 1, size=n)
    x[..., 0] = 0.0
    for i in range(n):
        x[i, views - k[i]:, 0] = 1.0
    return x


def replay_scores(det, path):
    """Every score `det` gives while the engine input recorded in `path` (one JSON object per line: a poll or a record) is replayed
    through the engine; the scores as one float64 array."""
    import numpy as np
    import l7_engine
    import l7_ingest
    seen = []
    original = det.score

    def recording(batch):
        p = original(batch)
        seen.append(np.asarray(p, dtype=np.float64).copy())
        return p

    det.score = recording
    try:
        engine = l7_engine.build_engine(scorer=det)
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                item = json.loads(line)
                if item.get("poll"):
                    engine.poll(item["rx"], bool(item.get("suppressing")), tuple(item.get("banned") or ()))
                else:
                    rec = l7_ingest.normalise(item["obj"])
                    if rec is not None:
                        engine.on_record(rec, now=item["rx"])
    finally:
        det.score = original
    return np.concatenate(seen) if seen else np.zeros(0)


def child(selection, selection_sha256, replay):
    """One measurement in this process, as the dict the parent reads (printed as the last line)."""
    mem = {}

    def mark(stage):
        gc.collect()
        mem[stage] = anon_kb()

    mark("interpreter start")
    os.chdir(REPO)
    sys.path.insert(0, REPO)
    from bcc import BPF  # noqa: F401  (control_plane.py imports it first)
    mark("import bcc")
    import torch
    mark("import torch")
    import joblib
    import numpy as np
    from GRU_ML_model import GRUDDoSClassifier
    import ban_events, l7_arms, l7_denymap, l7_enforce, l7_engine, l7_ingest, slow_pc  # noqa: F401,E401
    torch.set_num_threads(1)
    mark("daemon imports")
    det = l7_arms.load(selection, selection_sha256, ARM)
    mark("arm load")
    with open(FEATURE_CONFIG, encoding="utf-8") as fh:
        cfg = json.load(fh)
    joblib.load(cfg["scaler"])
    gru = GRUDDoSClassifier(input_size=int(cfg["input_size"]), hidden_size=int(cfg["hidden_size"]), num_layers=int(cfg["num_layers"]))
    gru.load_state_dict(torch.load(cfg["model"], map_location="cpu"))
    gru.eval()
    mark("testbed GRU load")

    out = {"torch": torch.__version__, "python": sys.version.split()[0], "scores": {}}
    rng = np.random.default_rng(SEED)
    x = synthetic_windows(rng, WINDOWS, det.max_views, len(det.cols))
    out["scores"]["synthetic_batches_of_64"] = digest(np.concatenate([det.score(x[i:i + BATCH]) for i in range(0, WINDOWS, BATCH)]))
    out["scores"]["synthetic_one_batch"] = digest(det.score(x))
    mark("scoring")
    if replay:
        scores = replay_scores(det, replay)
        out["scores"]["replay_windows"] = int(scores.size)
        out["scores"]["replay_scores"] = digest(scores)
    seqs = rng.standard_normal((TESTBED_SEQUENCES, int(cfg["seq_length"]), int(cfg["input_size"]))).astype(np.float32)
    with torch.no_grad():
        out["scores"]["testbed_gru"] = digest(gru(torch.from_numpy(seqs)).numpy())
    mark("end")
    out["anon_kB"] = mem
    return out


def run_child(python, selection, selection_sha256, replay):
    """One fresh process under `python`: its result dict, or RuntimeError with the tail of its stderr."""
    cmd = [python, "-I", os.path.abspath(__file__), "--child", "--selection", selection, "--selection-sha256", selection_sha256]
    if replay:
        cmd += ["--replay", replay]
    env = {**os.environ}
    env.setdefault("OMP_NUM_THREADS", "2")
    r = subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=REPO)
    lines = r.stdout.strip().splitlines()
    if r.returncode or not lines:
        raise RuntimeError(f"child under {python} exited {r.returncode}: {r.stderr.strip()[-1500:]}")
    return json.loads(lines[-1])


def differing(results, keys):
    """The keys whose value is missing in some result or not the same in all of them."""
    out = []
    for key in keys:
        values = [r["scores"].get(key) for r in results]
        if None in values or len(set(values)) != 1:
            out.append(key)
    return out


def memory_table(runs):
    """Rows of the memory figures (kB) per stage: `runs` is a list of (label, result); one column per run in order, and the
    difference of the means of label b and label a."""
    labels = []
    for label, _ in runs:
        if label not in labels:
            labels.append(label)
    heads = []
    seen = {}
    for label, _ in runs:
        seen[label] = seen.get(label, 0) + 1
        heads.append(f"{label.upper()} {seen[label]}")
    rows = [["stage"] + heads + ["B - A"]]
    for stage in STAGES:
        vals = [r["anon_kB"][stage] for _, r in runs]
        mean = {lab: sum(v for (l, _), v in zip(runs, vals) if l == lab) / sum(1 for l, _ in runs if l == lab) for lab in labels}
        diff = round(mean["b"] - mean["a"]) if "a" in mean and "b" in mean else ""
        rows.append([stage] + [f"{v:,}" for v in vals] + [f"{diff:,}" if diff != "" else ""])
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    return "\n".join("  ".join(c.ljust(widths[i]) if i == 0 else c.rjust(widths[i]) for i, c in enumerate(row)) for row in rows)


def compare(args):
    keys = SCORE_KEYS + (REPLAY_KEYS if args.replay else ())
    interpreters = {"a": args.python_a, "b": args.python_b}
    runs = []
    for label, _ in RUNS:
        runs.append((label, run_child(interpreters[label], args.selection, args.selection_sha256, args.replay)))
    results = [r for _, r in runs]
    bad = differing(results, keys)
    report = {
        "format": FORMAT, "seed": SEED, "windows": WINDOWS, "batch": BATCH, "testbed_sequences": TESTBED_SEQUENCES, "arm": ARM,
        "selection": args.selection, "selection_sha256": args.selection_sha256,
        "replay": {"path": args.replay, "sha256": file_sha256(args.replay)} if args.replay else None,
        "omp_num_threads": os.environ.get("OMP_NUM_THREADS", "2"),
        "interpreters": {lab: {"python": interpreters[lab], "torch": sorted({r["torch"] for l, r in runs if l == lab}),
                               "interpreter": sorted({r["python"] for l, r in runs if l == lab})} for lab in ("a", "b")},
        "runs": [{"interpreter": lab, **r} for lab, r in runs],
        "equal": not bad, "differing": bad,
    }
    print(f"A: {args.python_a}  torch {', '.join(report['interpreters']['a']['torch'])}")
    print(f"B: {args.python_b}  torch {', '.join(report['interpreters']['b']['torch'])}")
    for key in keys:
        values = sorted({str(r["scores"].get(key)) for r in results})
        print(f"{key}: {'DIFFERENT' if key in bad else 'equal'}  {values[0] if len(values) == 1 else ' vs '.join(values)}")
    print()
    print("Anonymous memory (kB):")
    print(memory_table(runs))
    print()
    print("all score hashes equal across the four children:", "yes" if not bad else "NO: " + ", ".join(bad))
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=1)
            fh.write("\n")
    return 0 if not bad else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--python-a", help="the first interpreter")
    ap.add_argument("--python-b", help="the second interpreter")
    ap.add_argument("--selection", required=True, help="the frozen selection.json that holds the view_gru arm")
    ap.add_argument("--selection-sha256", required=True, help="the selection's recorded sha256")
    ap.add_argument("--replay", help="a recorded engine input (l7_record.jsonl) to replay through l7_engine")
    ap.add_argument("--out", help="write the full report as JSON")
    ap.add_argument("--child", action="store_true", help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    args.selection = os.path.abspath(args.selection)
    if args.replay:
        args.replay = os.path.abspath(args.replay)
    if args.child:
        print(json.dumps(child(args.selection, args.selection_sha256, args.replay)))
        return 0
    for name in ("python_a", "python_b"):
        if not getattr(args, name):
            ap.error(f"--{name.replace('_', '-')} is required")
    for path in (args.python_a, args.python_b, args.selection) + ((args.replay,) if args.replay else ()):
        if not os.path.isfile(path):
            print(f"no such file: {path}", file=sys.stderr)
            return 2
    try:
        return compare(args)
    except RuntimeError as e:
        print(e, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
