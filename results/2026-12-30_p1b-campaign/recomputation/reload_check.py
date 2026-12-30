"""Descriptive: do new connections (creq 1) of legitimate clients in a protected run follow the web server's reloads?
usage: reload_check.py --code CHECKOUT --root RUNS_ROOT SEED [SEED ...]"""
import json,gzip,sys,glob,bisect,argparse
AP=argparse.ArgumentParser()
AP.add_argument("--code",required=True); AP.add_argument("--root",required=True); AP.add_argument("seeds",nargs="+")
ARGS=AP.parse_args()
CK=ARGS.code
for p in (CK+"/bench",CK+"/eval",CK+"/ml",CK): sys.path.insert(0,p)
import p1_records as REC, l7_dataset as D
def rows(d):
    man=REC.read_json(d+"/manifest.json"); lab=D.labeler(man); t0=D.time_origin(man)
    out=[]
    for it in REC.recording(d):
        if it[0]!="record": continue
        r=it[1]; ts=r.get("ts") or r.get("t") or r.get("t_end") or r.get("time")
        out.append(r)
    return man,lab,t0,out
for seed in ARGS.seeds:
    b=f"{ARGS.root}/campaign/b{seed}_a1/"
    for run in ("C","M_rstar_C2","M_gru_C2"):
        man,lab,t0,rs=rows(b+run)
        if seed==ARGS.seeds[0] and run=="C": print("fields",sorted(rs[0].keys()), {k:rs[0][k] for k in list(rs[0])[:12]})
        ev=[json.loads(l) for l in open(b+run+"/ban_events.jsonl")] if run!="C" else []
        rel=sorted(e["t_wall"]-t0 for e in ev if e.get("kind")=="l7_reload")
        json.dump(rel,open("/dev/null","w"))
        ben=[]
        for r in rs:
            t=float(r["msec"])-t0
            if lab(r["ip"],t)[0]==D.BENIGN: ben.append((t,int(r.get("creq") or 0)))
        def share(x): return round(sum(c==1 for _,c in x)/max(len(x),1),3),len(x)
        near=[(t,c) for t,c in ben if rel and (i:=bisect.bisect_right(rel,t)) and t-rel[i-1]<=3]
        far=[(t,c) for t,c in ben if not(rel and (i:=bisect.bisect_right(rel,t)) and t-rel[i-1]<=3)]
        first=rel[0] if rel else 1e9
        print(seed,run,"reloads",len(rel),"first",round(first,1) if rel else None,"| share creq=1 all",share(ben),"| <=3 s after a reload",share(near),"| else",share(far),"| before first reload",share([x for x in ben if x[0]<first]))
