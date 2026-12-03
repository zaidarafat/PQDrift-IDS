"""Aggregate results/<NET>_runs.csv into the manuscript tables (results/tab_*.csv) and
paired statistics (results/stats_*.csv)."""
import numpy as np, pandas as pd
from scipy.stats import wilcoxon

ATT = ["bruteforce", "tls_flood", "tls_recon", "slow_post", "exfiltration", "portscan"]
TLS_ATT = ["bruteforce", "tls_flood", "slow_post", "exfiltration"]   # complete a handshake
SHORT = {"C0_classical_ecdsa": "C0", "C1_classical_rsa": "C1", "C2_cliHybrid_srvClassical": "C2",
         "C3_hybrid_ecdsa": "C3", "C4_hybrid_rsa": "C4", "C5_hybrid_mldsa44": "C5",
         "C6_hybrid_mldsa65": "C6", "C7_mlkem768_mldsa65": "C7", "C8_mlkem1024_mldsa87": "C8",
         "C9_hybrid_mldsa44_slhCA": "C9"}


def ms(x):
    return f"{100*x.mean():.1f} ± {100*x.std(ddof=1):.1f}" if len(x) > 1 else f"{100*x.mean():.1f}"


def main():
    d = pd.concat([pd.read_csv(f"results/{n}_runs.csv") for n in ("N1", "N2")])
    d["cfg"] = d.test_cfg.map(SHORT)
    d["DR_tls"] = d[[f"DR_{a}" for a in TLS_ATT]].mean(axis=1)
    out = []
    # Table: S1 (benign FPR) and S2 (TLS-attack DR, macro-F1), ALL features, 4 models
    for net in ("N1", "N2"):
        for sc, met in (("S1_benign_migrated", "FPR"), ("S2_full", "DR_tls"), ("S2_full", "macroF1")):
            x = d[(d.net == net) & (d.scenario == sc) & (d.fset == "ALL")]
            if met == "macroF1":
                x = x[x.model != "IF"]
            t = x.groupby(["cfg", "model"])[met].apply(ms).unstack()
            t.insert(0, "metric", f"{net} {sc} {met}")
            out.append(t)
    pd.concat(out).to_csv("results/tab_main.csv")
    # Table: feature families, RF and MLP, S1 FPR / S2 DR_tls averaged over C3..C9
    pq = ["C3", "C4", "C5", "C6", "C7", "C8", "C9"]
    rows = []
    for net in ("N1", "N2"):
        for fs in ("NF", "CIC", "SPL", "ALL", "APP", "APPHSN"):
            for m in ("RF", "XGB", "MLP", "IF"):
                b = d[(d.net == net) & (d.fset == fs) & (d.model == m)]
                id_ = b[(b.scenario == "S2_full") & (b.cfg == "C0")]
                s1 = b[(b.scenario == "S1_benign_migrated") & b.cfg.isin(pq)]
                s2 = b[(b.scenario == "S2_full") & b.cfg.isin(pq)]
                rows.append({"net": net, "fset": fs, "model": m,
                             "ID_FPR": 100 * id_.FPR.mean(), "ID_DR_tls": 100 * id_.DR_tls.mean(),
                             "PQ_FPR_S1": 100 * s1.FPR.mean(), "PQ_FPR_S1_max": 100 * s1.groupby("cfg").FPR.mean().max(),
                             "PQ_DR_tls_S2": 100 * s2.DR_tls.mean(),
                             "PQ_DR_tls_S2_min": 100 * s2.groupby("cfg").DR_tls.mean().min()})
    pd.DataFrame(rows).round(1).to_csv("results/tab_fsets.csv", index=False)
    # Per-class detection under full migration (ALL features), averaged over PQ-signature cfgs
    sig = ["C5", "C6", "C7", "C8", "C9"]
    rows = []
    for net in ("N1", "N2"):
        for m in ("RF", "XGB", "MLP"):
            for fs in ("ALL", "APP", "APPHSN"):
                b = d[(d.net == net) & (d.model == m) & (d.fset == fs) & (d.scenario == "S2_full")]
                r = {"net": net, "model": m, "fset": fs}
                for a in ATT:
                    r[a + "_C0"] = 100 * b[b.cfg == "C0"][f"DR_{a}"].mean()
                    r[a + "_PQsig"] = 100 * b[b.cfg.isin(sig)][f"DR_{a}"].mean()
                rows.append(r)
    pd.DataFrame(rows).round(1).to_csv("results/tab_perclass.csv", index=False)
    # S3 shortcut
    rows = []
    for net in ("N1", "N2"):
        for fs in ("NF", "CIC", "ALL"):
            for m in ("RF", "XGB", "MLP"):
                b = d[(d.net == net) & (d.model == m) & (d.fset == fs) & (d.scenario == "S3_shortcut")]
                base = d[(d.net == net) & (d.model == m) & (d.fset == fs) & (d.scenario == "S2_full")]
                r = {"net": net, "fset": fs, "model": m,
                     "S3_C0_DR_tls": 100 * b[b.cfg == "C0"].DR_tls.mean(),
                     "S3_PQ_DR_tls": 100 * b[b.cfg.isin(pq)].DR_tls.mean(),
                     "S2_PQ_DR_tls": 100 * base[base.cfg.isin(pq)].DR_tls.mean(),
                     "S3_C0_FPR": 100 * b[b.cfg == "C0"].FPR.mean()}
                rows.append(r)
    pd.DataFrame(rows).round(1).to_csv("results/tab_shortcut.csv", index=False)
    # Few-shot recalibration
    rows = []
    for net in ("N1", "N2"):
        for m in ("RF", "XGB", "MLP"):
            b = d[(d.net == net) & (d.model == m) & (d.fset == "ALL")]
            for k in (0, 10, 30, 100, 300):
                sc = "S2_full" if k == 0 else f"M1_fewshot_{k}"
                x = b[(b.scenario == sc) & b.cfg.isin(pq)]
                rows.append({"net": net, "model": m, "k": k, "FPR": 100 * x.FPR.mean(),
                             "DR_tls": 100 * x.DR_tls.mean(), "macroF1": 100 * x.macroF1.mean()})
    pd.DataFrame(rows).round(1).to_csv("results/tab_fewshot.csv", index=False)
    # Paired Wilcoxon: APP vs ALL on S2 DR_tls and S1 FPR, pairs = (net, seed, model, cfg)
    st = []
    for met, sc in (("DR_tls", "S2_full"), ("FPR", "S1_benign_migrated")):
        x = d[(d.scenario == sc) & d.cfg.isin(pq) & (d.model != "IF")]
        p = x.pivot_table(index=["net", "seed", "model", "cfg"], columns="fset", values=met)
        for new, other in (("APP", "ALL"), ("APP", "NF"), ("APP", "CIC"), ("APPHSN", "ALL"),
                           ("APPHSN", "APP")):
            diff = p[new] - p[other]
            w = wilcoxon(p[new], p[other], zero_method="zsplit")
            st.append({"metric": met, "scenario": sc, "comparison": f"{new}-{other}",
                       "n_pairs": len(diff), "median_diff_pp": round(100 * diff.median(), 1),
                       "mean_diff_pp": round(100 * diff.mean(), 1), "p": w.pvalue})
    pd.DataFrame(st).to_csv("results/stats_app.csv", index=False)
    print(pd.DataFrame(st).to_string())




def extra():
    """Table 8: harder attack mix and session resumption (results/extra_runs.csv)."""
    import os
    if not os.path.exists("results/extra_runs.csv"):
        return
    d = pd.read_csv("results/extra_runs.csv")
    d["DR_tls"] = d[[f"DR_{a}" for a in TLS_ATT]].mean(axis=1)
    d["cfg"] = d.test_cfg.map(SHORT)
    rows = []
    for net in ("N1H", "N1R50", "N1R90"):
        for fs in ("ALL", "APP"):
            for m in ("RF", "XGB", "MLP", "IF"):
                b = d[(d.net == net) & (d.fset == fs) & (d.model == m)]
                r = {"net": net, "fset": fs, "model": m}
                for lab, cs in (("C0", ["C0"]), ("C3", ["C3"]), ("PQchain", ["C6", "C8"])):
                    r[f"{lab}_FPR"] = 100 * b[(b.scenario == "S1_benign_migrated") & b.cfg.isin(cs)].FPR.mean()
                    r[f"{lab}_DR"] = 100 * b[(b.scenario == "S2_full") & b.cfg.isin(cs)].DR_tls.mean()
                rows.append(r)
    pd.DataFrame(rows).round(1).to_csv("results/tab_extra.csv", index=False)


if __name__ == "__main__":
    main()
    extra()
