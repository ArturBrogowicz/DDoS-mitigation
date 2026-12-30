"""Client-side and server-side quality of the campaign's control runs C and C', read with the registered functions of the reader.
usage: control_health.py --code CHECKOUT --root RUNS_ROOT SEED [SEED ...]"""
import sys,json,argparse
AP=argparse.ArgumentParser()
AP.add_argument("--code",required=True); AP.add_argument("--root",required=True); AP.add_argument("seeds",nargs="+")
ARGS=AP.parse_args()
CK=ARGS.code
sys.path[:0]=[CK+"/eval",CK,CK+"/ml",CK+"/bench"]
import p1b_verdict as V, l7_backend
cal=l7_backend.load_record(CK+"/bench/calibration/ddos-mitigation-2026-11-16.json")[0]
LH=V.build().LH
for s in ARGS.seeds:
    b=f"{ARGS.root}/campaign/b{s}_a1/"; tl=json.load(open(b+"block.json"))["timeline"]
    for r in ("C","Cp"):
        x=LH.assess_run(b+r,cal,tl); m=x["metrics"] if "metrics" in x else x
        srv=x["server"]; c0=m["by_class"]["C0"]
        print(s,r,"client Q",round(m["Q"],2),"C0",round(c0["Q"],2),"n",c0["n"],"| server Q",round(srv["Q"],3),{k:round(v["Q"],2) for k,v in srv["by_class"].items()})
