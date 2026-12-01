"""Deterministic synthetic scenario evaluation; not a measure of real-world efficacy."""
from dataclasses import replace
from datetime import datetime,timedelta,timezone
from time import perf_counter
from lightshield.core import Event,analyze

RULES={"AUTH_ANOMALY","CROSS_INSTITUTION","LEDGER_INTEGRITY"}
def corpus():
    base=datetime(2026,12,1,12,tzinfo=timezone.utc)
    def make(label, rows):
        return [Event(f"DEMO-{label}-{i}",inst,(base+timedelta(minutes=minute)).isoformat(),kind,subject,amount) for i,(minute,inst,kind,subject,amount) in enumerate(rows)]
    a,b,m="DEMO-BANK-A","DEMO-BANK-B","DEMO-MOMO"
    return [
        ("normal",make("NORMAL",[(0,a,"normal","SYN-A",0),(1,b,"transfer","SYN-B",500)]),set()),
        ("failed-login",make("AUTH",[(0,a,"login_failed","SYN-A",0),(1,a,"login_failed","SYN-A",0),(2,a,"login_failed","SYN-A",0),(3,a,"login_success","SYN-A",0)]),{"AUTH_ANOMALY"}),
        ("old-failures",make("OLD",[(0,a,"login_failed","SYN-A",0),(1,a,"login_failed","SYN-A",0),(2,a,"login_failed","SYN-A",0),(20,a,"login_success","SYN-A",0)]),set()),
        ("linked",make("LINK",[(0,a,"transfer","SYN-B",100),(2,m,"transfer","SYN-B",200)]),{"CROSS_INSTITUTION"}),
        ("same-institution",make("SAME",[(0,a,"transfer","SYN-B",100),(2,a,"transfer","SYN-B",200)]),set()),
        ("distinct-beneficiaries",make("DIFF",[(0,a,"transfer","SYN-A",100),(2,m,"transfer","SYN-B",200)]),set()),
        ("ledger",make("LEDGER",[(0,b,"ledger_mismatch","SYN-L",0)]),{"LEDGER_INTEGRITY"}),
        ("mixed",make("MIX",[(0,a,"login_failed","SYN-A",0),(1,a,"login_failed","SYN-A",0),(2,a,"login_failed","SYN-A",0),(3,a,"login_success","SYN-A",0),(4,a,"transfer","SYN-B",100),(5,m,"transfer","SYN-B",200),(6,b,"ledger_mismatch","SYN-L",0)]),RULES),
        ("legitimate-linked",make("LEGIT",[(0,a,"transfer","SYN-B",100),(2,m,"transfer","SYN-B",200)]),set()),
    ]

def evaluate():
    start=perf_counter()
    outcomes=[]
    tp=fp=fn=tn=0
    for name,events,expected in corpus():
        observed={a["rule"] for a in analyze(events)["alerts"]}
        tp+=len(expected & observed);fp+=len(observed-expected)
        fn+=len(expected-observed);tn+=len(RULES-(expected|observed))
        outcomes.append({"scenario":name,"expected":sorted(expected),"observed":sorted(observed)})
    def ratio(n,d): return n/d if d else None
    return {"mode":"SYNTHETIC_ONLY","scenario_count":len(outcomes),"tp":tp,"fp":fp,"fn":fn,"tn":tn,
            "precision":ratio(tp,tp+fp),"recall":ratio(tp,tp+fn),"false_positive_rate":ratio(fp,fp+tn),
            "elapsed_ms":round((perf_counter()-start)*1000,3),"outcomes":outcomes,
            "limitations":"Small hand-authored corpus; legitimate linked transfers deliberately demonstrate false positives. No real-world validation."}

if __name__=="__main__":
    import json
    print(json.dumps(evaluate(),indent=2))
