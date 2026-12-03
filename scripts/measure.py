"""RQ1: how much does each TLS configuration change handshake and flow features?

Writes results/rq1_handshake.csv (per config x network: handshake size, packets, time) and
results/rq1_drift.csv (per config x network x feature family: share of features whose
benign distribution differs from the classical baseline, two-sample KS with Holm correction,
and the median Wasserstein distance on log-scaled values).
"""
import glob, os
import numpy as np, pandas as pd
from scipy.stats import ks_2samp, wasserstein_distance

BENIGN = ["benign_web", "benign_telemetry", "benign_health"]
CFGS = ["C0_classical_ecdsa", "C1_classical_rsa", "C2_cliHybrid_srvClassical",
        "C3_hybrid_ecdsa", "C4_hybrid_rsa", "C5_hybrid_mldsa44", "C6_hybrid_mldsa65",
        "C7_mlkem768_mldsa65", "C8_mlkem1024_mldsa87", "C9_hybrid_mldsa44_slhCA"]


def holm(p):
    p = np.asarray(p); o = np.argsort(p); m = len(p); adj = np.empty(m); run = 0
    for i, j in enumerate(o):
        run = max(run, (m - i) * p[j]); adj[j] = min(1, run)
    return adj


def main():
    os.makedirs("results", exist_ok=True)
    hs, dr = [], []
    for net in ("N1", "N2"):
        base_f = f"data/flows/C0_classical_ecdsa__{net}__r1.csv.gz"
        if not os.path.exists(base_f):
            continue
        base = pd.read_csv(base_f); base = base[base.meta_label.isin(BENIGN)]
        for c in CFGS:
            f = f"data/flows/{c}__{net}__r0.csv.gz"
            if not os.path.exists(f):
                continue
            d = pd.read_csv(f)
            h = d[d.meta_label == "benign_health"]          # one small GET per connection
            comp = d[d.APP_hs_completed == 1]
            hs.append({"net": net, "config": c, "group": h.meta_group.mode()[0],
                       "clienthello_B": int(h.meta_clienthello_len.median()),
                       "hs_up_B": int(comp.meta_hs_bytes_up.median()),
                       "hs_down_B": int(comp.meta_hs_bytes_down.median()),
                       "hs_pkts": int(comp.meta_hs_pkts.median()),
                       "hs_ms_median": round(comp.meta_hs_ms.median(), 1),
                       "health_flow_B": int((h.NF_IN_BYTES + h.NF_OUT_BYTES).median()),
                       "health_flow_pkts": int((h.NF_IN_PKTS + h.NF_OUT_PKTS).median()),
                       "health_flow_ms": round(h.NF_FLOW_DURATION_MILLISECONDS.median(), 1),
                       "n_flows": len(d)})
            b = d[d.meta_label.isin(BENIGN)]
            for fam, pre in (("NF", "NF_"), ("CIC", "CIC_"), ("SPL", "SPL_"), ("APP", "APP_")):
                cols = [x for x in d.columns if x.startswith(pre)]
                ps, ws = [], []
                for col in cols:
                    x, y = base[col].values.astype(float), b[col].values.astype(float)
                    if np.all(x == x[0]) and np.all(y == x[0]):
                        ps.append(1.0); ws.append(0.0); continue
                    ps.append(ks_2samp(x, y).pvalue)
                    sl = lambda v: np.sign(v) * np.log1p(np.abs(v))
                    ws.append(wasserstein_distance(sl(x), sl(y)))
                adj = holm(ps)
                dr.append({"net": net, "config": c, "family": fam, "n_features": len(cols),
                           "share_shifted": round(float((adj < 0.01).mean()), 3),
                           "median_W1_log": round(float(np.median(ws)), 3)})
    pd.DataFrame(hs).to_csv("results/rq1_handshake.csv", index=False)
    pd.DataFrame(dr).to_csv("results/rq1_drift.csv", index=False)
    print(pd.DataFrame(hs).to_string()); print(pd.DataFrame(dr).pivot_table(
        index=["net", "config"], columns="family", values="share_shifted").to_string())


if __name__ == "__main__":
    main()
