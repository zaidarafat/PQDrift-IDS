"""Supplementary experiments (revision): harder attack mix (N1H) and session resumption
at 50% and 90% ticket use (N1R50, N1R90). Configurations C0 (twice), C3, C6 and C8 on the
N1 network.

usage: python3 scripts/experiments_extra.py N1H N1R50 N1R90
Writes results/extra_runs.csv (detection), results/extra_drift.csv (feature drift) and
results/extra_handshake.csv (resumption rate and handshake size).
"""
import os, sys
import numpy as np, pandas as pd
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import experiments as E
from measure import holm
from scipy.stats import ks_2samp

CFGS = ["C0_classical_ecdsa", "C3_hybrid_ecdsa", "C6_hybrid_mldsa65", "C8_mlkem1024_mldsa87"]


def main(nets, seeds=5):
    runs, drift, hs = [], [], []
    for net in nets:
        D = {}
        for c in CFGS:
            for r in (0, 1):
                f = f"data/flows/{c}__{net}__r{r}.csv.gz"
                if os.path.exists(f):
                    D[(c, r)] = pd.read_csv(f)
        labels = sorted(set(D[(CFGS[0], 0)].meta_label))
        E.BENIGN = [l for l in labels if l.startswith("benign_")]
        E.CLASSES = E.BENIGN + E.ATTACKS
        FS = E.featsets(D[(CFGS[0], 0)].columns)
        tr0, id_ = D[(CFGS[0], 0)], D[(CFGS[0], 1)]
        att_cl = id_[id_.meta_label.isin(E.ATTACKS)]
        # handshake and drift
        base = id_[id_.meta_label.isin(E.BENIGN)]
        for c in CFGS:
            T = id_ if c == CFGS[0] else D[(c, 0)]
            comp = T[T.APP_hs_completed == 1]
            hs.append({"net": net, "config": c,
                       "resumed_share_benign": T[T.meta_label.isin(E.BENIGN) & (T.APP_hs_completed == 1)].meta_resumed.mean(),
                       "resumed_share_all": comp.meta_resumed.mean(),
                       "hs_down_median": comp.meta_hs_bytes_down.median(),
                       "hs_down_mean": comp.meta_hs_bytes_down.mean()})
            if c == CFGS[0]:
                T = tr0          # drift control: the two C0 captures
            b = T[T.meta_label.isin(E.BENIGN)]
            for fam in ("NF", "CIC", "SPL", "APP"):
                cols = FS[fam]; ps = []
                for col in cols:
                    x, y = base[col].values.astype(float), b[col].values.astype(float)
                    ps.append(1.0 if (np.all(x == x[0]) and np.all(y == x[0])) else ks_2samp(x, y).pvalue)
                drift.append({"net": net, "config": c, "family": fam,
                              "share_shifted": float((holm(ps) < 0.01).mean())})
        # detection
        for seed in range(seeds):
            sub = tr0.sample(frac=0.8, random_state=seed)
            for fs in ("ALL", "APP"):
                cols = FS[fs]
                for model in ("RF", "XGB", "MLP", "IF"):
                    tests = []
                    for c in CFGS:
                        T = id_ if c == CFGS[0] else D[(c, 0)]
                        tests.append(({"scenario": "S2_full", "test_cfg": c}, T[cols].values,
                                      T.meta_label.values))
                        M = pd.concat([T[T.meta_label.isin(E.BENIGN)], att_cl])
                        tests.append(({"scenario": "S1_benign_migrated", "test_cfg": c},
                                      M[cols].values, M.meta_label.values))
                    for r in E.fit_predict(model, seed, sub[cols].values, sub.meta_label.values, tests):
                        runs.append({"net": net, "seed": seed, "fset": fs, "model": model, **r})
            print(net, "seed", seed, "done", flush=True)
    pd.DataFrame(runs).to_csv("results/extra_runs.csv", index=False)
    pd.DataFrame(drift).to_csv("results/extra_drift.csv", index=False)
    pd.DataFrame(hs).round(3).to_csv("results/extra_handshake.csv", index=False)


if __name__ == "__main__":
    main(sys.argv[1:])
