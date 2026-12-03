"""Detection experiments: do flow-based detectors trained on classical TLS survive the
migration to post-quantum TLS?

usage: python3 scripts/experiments.py N1 [--seeds 5]
Writes results/<NET>_runs.csv (one row per seed x scenario x model x feature set x test
config) with benign FPR, per-class detection rates and macro-F1.
"""
import argparse, glob, os, sys, time
import numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import FunctionTransformer
from sklearn.metrics import f1_score
from xgboost import XGBClassifier

BENIGN = ["benign_web", "benign_telemetry", "benign_health"]
ATTACKS = ["bruteforce", "tls_flood", "tls_recon", "slow_post", "exfiltration", "portscan"]
CLASSES = BENIGN + ATTACKS
CFGS = ["C0_classical_ecdsa", "C1_classical_rsa", "C2_cliHybrid_srvClassical",
        "C3_hybrid_ecdsa", "C4_hybrid_rsa", "C5_hybrid_mldsa44", "C6_hybrid_mldsa65",
        "C7_mlkem768_mldsa65", "C8_mlkem1024_mldsa87", "C9_hybrid_mldsa44_slhCA"]


def add_hsn(df):
    """Handshake shape normalised by the server's own typical handshake: each handshake
    statistic divided by its median over the completed handshakes seen for that server
    (here one server per capture; online, a running median per server address)."""
    comp = df[df.APP_hs_completed == 1]
    for c in ("meta_hs_bytes_up", "meta_hs_bytes_down", "meta_hs_pkts", "meta_hs_ms"):
        med = comp[c].median()
        df["HSN_" + c[5:]] = (df[c] / med).fillna(0) if med and med > 0 else 0.0
    df["HSN_clienthello"] = df.meta_clienthello_len / max(comp.meta_clienthello_len.median(), 1)
    return df


def load(net):
    D = {}
    for f in glob.glob(f"data/flows/*__{net}__r*.csv.gz"):
        c, _, r = os.path.basename(f).replace(".csv.gz", "").split("__")
        D[(c, int(r[1:]))] = add_hsn(pd.read_csv(f))
    return D


def featsets(cols):
    nf = [c for c in cols if c.startswith("NF_")]
    cic = [c for c in cols if c.startswith("CIC_")]
    spl = [c for c in cols if c.startswith("SPL_")]
    app = [c for c in cols if c.startswith("APP_")]
    hsn = [c for c in cols if c.startswith("HSN_")]
    return {"NF": nf, "CIC": cic, "SPL": spl, "ALL": nf + cic + spl, "APP": app,
            "APPHSN": app + hsn}


slog = FunctionTransformer(lambda X: np.sign(X) * np.log1p(np.abs(X)))


def make(model, seed):
    if model == "RF":
        return RandomForestClassifier(300, n_jobs=2, random_state=seed)
    if model == "XGB":
        return XGBClassifier(n_estimators=300, max_depth=8, learning_rate=0.1, n_jobs=2,
                             random_state=seed, tree_method="hist", verbosity=0)
    if model == "MLP":
        return make_pipeline(slog, StandardScaler(),
                             MLPClassifier((128, 64), max_iter=400, early_stopping=True,
                                           random_state=seed))
    raise ValueError(model)


class IFDet:
    """Benign-only anomaly detector; threshold = 99th percentile of held-out benign scores."""
    def __init__(self, seed):
        self.p = make_pipeline(slog, StandardScaler()); self.seed = seed

    def fit(self, X, y):
        rng = np.random.default_rng(self.seed)
        Xb = X[np.isin(y, BENIGN)]
        idx = rng.permutation(len(Xb)); cut = int(0.8 * len(Xb))
        Z = self.p.fit_transform(Xb[idx[:cut]])
        self.m = IsolationForest(n_estimators=300, random_state=self.seed).fit(Z)
        s = -self.m.score_samples(self.p.transform(Xb[idx[cut:]]))
        self.thr = np.quantile(s, 0.99); return self

    def predict_attack(self, X):
        return -self.m.score_samples(self.p.transform(X)) > self.thr


def evaluate(y, attack_pred, mc_pred=None):
    r = {}
    b = np.isin(y, BENIGN)
    r["FPR"] = attack_pred[b].mean() if b.any() else np.nan
    for c in ATTACKS:
        m = y == c
        r[f"DR_{c}"] = attack_pred[m].mean() if m.any() else np.nan
    a = ~b
    r["DR_all"] = attack_pred[a].mean() if a.any() else np.nan
    if mc_pred is not None:
        r["macroF1"] = f1_score(y, mc_pred, labels=CLASSES, average="macro", zero_division=0)
    yb = (~b).astype(int)
    r["binF1"] = f1_score(yb, attack_pred.astype(int), zero_division=0)
    return r


def fit_predict(model, seed, Xtr, ytr, tests):
    """tests: list of (meta dict, X, y). Returns rows."""
    rows = []
    if model == "IF":
        det = IFDet(seed).fit(Xtr, ytr)
        for meta, X, y in tests:
            rows.append({**meta, **evaluate(y, det.predict_attack(X))})
        return rows
    enc = {c: i for i, c in enumerate(CLASSES)}
    clf = make(model, seed).fit(Xtr, np.array([enc[c] for c in ytr]))
    for meta, X, y in tests:
        p = np.array(CLASSES)[clf.predict(X).astype(int)]
        rows.append({**meta, **evaluate(y, ~np.isin(p, BENIGN), p)})
    return rows


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("net")
    ap.add_argument("--seeds", type=int, default=5)
    ap.add_argument("--models", default="RF,XGB,MLP,IF")
    ap.add_argument("--fsets", default="NF,CIC,SPL,ALL,APP")
    ap.add_argument("--tag", default="")
    a = ap.parse_args()
    D = load(a.net)
    FS = featsets(D[("C0_classical_ecdsa", 0)].columns)
    rows = []; t0 = time.time()
    tr0 = D[("C0_classical_ecdsa", 0)]; id_ = D[("C0_classical_ecdsa", 1)]
    att_cl = id_[id_.meta_label.isin(ATTACKS)]
    for seed in range(a.seeds):
        rng = np.random.default_rng(seed)
        sub = tr0.sample(frac=0.8, random_state=seed)            # training subsample per seed
        for fs in a.fsets.split(","):
            cols = FS[fs]
            for model in a.models.split(","):
                tests = []
                for c in CFGS:
                    T = id_ if c == "C0_classical_ecdsa" else D[(c, 0)]
                    # S2: full migration (benign and attacks use config c)
                    tests.append(({"scenario": "S2_full", "test_cfg": c}, T[cols].values,
                                  T.meta_label.values))
                    # S1: benign migrated, attackers still classical
                    B = T[T.meta_label.isin(BENIGN)]
                    M = pd.concat([B, att_cl])
                    tests.append(({"scenario": "S1_benign_migrated", "test_cfg": c},
                                  M[cols].values, M.meta_label.values))
                for r in fit_predict(model, seed, sub[cols].values, sub.meta_label.values, tests):
                    rows.append({"net": a.net, "seed": seed, "fset": fs, "model": model, **r})
                # S3: training set collected mid-transition: benign from C0 and C6, attacks C0
                if fs not in ("APP", "APPHSN"):
                    b6 = D[("C6_hybrid_mldsa65", 0)]
                    b6 = b6[b6.meta_label.isin(BENIGN)].sample(frac=0.8, random_state=seed)
                    tr3 = pd.concat([sub, b6])
                    tests3 = []
                    for c in CFGS:
                        if c == "C6_hybrid_mldsa65":
                            continue
                        T = id_ if c == "C0_classical_ecdsa" else D[(c, 0)]
                        A = T[T.meta_label.isin(ATTACKS)]
                        M = pd.concat([id_[id_.meta_label.isin(BENIGN)], A])
                        tests3.append(({"scenario": "S3_shortcut", "test_cfg": c}, M[cols].values,
                                       M.meta_label.values))
                    for r in fit_predict(model, seed, tr3[cols].values, tr3.meta_label.values,
                                         tests3):
                        rows.append({"net": a.net, "seed": seed, "fset": fs, "model": model, **r})
                # M1: few-shot benign recalibration on the target config (ALL features only)
                if fs == "ALL":
                    for c in CFGS[1:]:
                        T = D[(c, 0)]
                        Bc = T[T.meta_label.isin(BENIGN)]
                        for m in (10, 30, 100, 300):
                            add = Bc.sample(n=m, random_state=seed)
                            Tt = T.drop(add.index)
                            tr = pd.concat([sub, add])
                            for r in fit_predict(model, seed, tr[cols].values, tr.meta_label.values,
                                                 [({"scenario": f"M1_fewshot_{m}", "test_cfg": c},
                                                   Tt[cols].values, Tt.meta_label.values)]):
                                rows.append({"net": a.net, "seed": seed, "fset": fs,
                                             "model": model, **r})
                print(f"seed {seed} {fs} {model} done {time.time()-t0:.0f}s", flush=True)
        os.makedirs("results", exist_ok=True)
        pd.DataFrame(rows).to_csv(f"results/{a.net}_runs{a.tag}.csv", index=False)


if __name__ == "__main__":
    main()
