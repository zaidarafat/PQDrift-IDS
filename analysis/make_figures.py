"""Figures 1-4 of the manuscript, from results/*.csv. Output: analysis/fig/*.png (400 dpi)."""
import os
import numpy as np, pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

OUT = "analysis/fig"; os.makedirs(OUT, exist_ok=True)
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 8, "axes.labelsize": 8,
                     "axes.titlesize": 8, "xtick.labelsize": 7, "ytick.labelsize": 7,
                     "legend.fontsize": 7, "legend.frameon": False, "axes.spines.top": False,
                     "axes.spines.right": False, "savefig.dpi": 400, "savefig.bbox": "tight",
                     "axes.titlelocation": "left"})
SHORT = {"C0_classical_ecdsa": "C0", "C1_classical_rsa": "C1", "C2_cliHybrid_srvClassical": "C2",
         "C3_hybrid_ecdsa": "C3", "C4_hybrid_rsa": "C4", "C5_hybrid_mldsa44": "C5",
         "C6_hybrid_mldsa65": "C6", "C7_mlkem768_mldsa65": "C7", "C8_mlkem1024_mldsa87": "C8",
         "C9_hybrid_mldsa44_slhCA": "C9"}
LABEL = {"C0": "C0 X25519 / ECDSA", "C1": "C1 X25519 / RSA-2048",
         "C2": "C2 client hybrid / server X25519", "C3": "C3 X25519MLKEM768 / ECDSA",
         "C4": "C4 X25519MLKEM768 / RSA-2048", "C5": "C5 X25519MLKEM768 / ML-DSA-44",
         "C6": "C6 X25519MLKEM768 / ML-DSA-65", "C7": "C7 ML-KEM-768 / ML-DSA-65",
         "C8": "C8 ML-KEM-1024 / ML-DSA-87", "C9": "C9 X25519MLKEM768 / ML-DSA-44, SLH-DSA CA"}
OKABE = ["#0072B2", "#E69F00", "#009E73", "#CC79A7", "#56B4E9", "#D55E00"]


def fig1():
    """Testbed and pipeline schematic."""
    fig, ax = plt.subplots(figsize=(7.2, 2.3)); ax.axis("off")
    ax.set_xlim(0, 100); ax.set_ylim(0, 30)
    def box(x, y, w, h, t, c="#EEF3F8", fs=6.5):
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.4", fc=c, ec="#333",
                                    lw=0.7))
        ax.text(x + w / 2, y + h / 2, t, ha="center", va="center", fontsize=fs)
    box(1, 15, 19, 13, "Client namespace\n9 source IPs = 9 classes\ncurl 8.17 / s_client\n(OpenSSL 3.5.4)")
    box(27, 15, 17, 13, "Delay bridge\none-way delay, jitter\nMTU, rate limit\n(N1, N2)", "#FFF4E0")
    box(51, 15, 18, 13, "Server namespace\nnginx 1.29.3\n(OpenSSL 3.5.4)\nconfig C0 to C9")
    box(76, 15, 22, 13, "tcpdump at server\none capture per\nconfig x network")
    for x0, x1 in ((20.4, 26.6), (44.4, 50.6)):
        ax.annotate("", (x1, 21.5), (x0, 21.5), arrowprops=dict(arrowstyle="<->", lw=0.8))
    ax.annotate("", (75.6, 21.5), (69.4, 21.5), arrowprops=dict(arrowstyle="->", lw=0.8))
    box(52, 1, 46, 10, "Flow meters: NetFlow v2 (NF), CICFlowMeter-style (CIC),\n"
        "first-10-packet sequence (SPL); handshake-aware meter\n"
        "(TLS record parsing, post-handshake features, APP)", "#E3F2E8")
    box(1, 1, 46, 10, "Detectors RF, XGB, MLP, IF trained on C0 (classical);\n"
        "tested on C0 to C9: S1 benign migrated, S2 full migration,\n"
        "S3 transitional training, M1 few-shot recalibration", "#F2F2F2", 6)
    ax.annotate("", (87, 11.6), (87, 14.4), arrowprops=dict(arrowstyle="->", lw=0.8))
    ax.annotate("", (47.8, 6), (51.4, 6), arrowprops=dict(arrowstyle="->", lw=0.8))
    fig.savefig(f"{OUT}/fig1_testbed.png"); plt.close(fig)


def fig2():
    h = pd.read_csv("results/rq1_handshake.csv"); h["c"] = h.config.map(SHORT)
    dr = pd.read_csv("results/rq1_drift.csv"); dr["c"] = dr.config.map(SHORT)
    fig, axs = plt.subplots(1, 3, figsize=(7.2, 3.0), gridspec_kw={"width_ratios": [1.5, 1, 1]})
    cs = [f"C{i}" for i in range(10)]; y = np.arange(10)
    n1 = h[h.net == "N1"].set_index("c").loc[cs]
    ax = axs[0]
    ax.barh(y, n1.hs_up_B / 1000, color=OKABE[0], label="client to server")
    ax.barh(y, n1.hs_down_B / 1000, left=n1.hs_up_B / 1000, color=OKABE[1], label="server to client")
    ax.axvline(14.6, color="#555", ls="--", lw=0.7)
    ax.text(15.2, 2.0, "initial\nwindow\n(10 x MSS)", fontsize=6, color="#555", va="center")
    ax.set_yticks(y, [LABEL[c] for c in cs]); ax.invert_yaxis()
    ax.set_xlabel("Handshake bytes (kB, N1)")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.2), ncol=2)
    ax.set_title("a  Handshake size")
    ax = axs[1]
    for net, mk, col in (("N1", "o", OKABE[2]), ("N2", "s", OKABE[3])):
        v = h[h.net == net].set_index("c").loc[cs].hs_ms_median
        rtt = 20 if net == "N1" else 100
        ax.plot(v / rtt, y, mk, color=col, ms=4, label=f"{net} (RTT {rtt} ms)")
    ax.set_yticks(y, cs); ax.invert_yaxis(); ax.set_xlabel("Handshake time (RTTs)")
    ax.set_xlim(1.8, 3.8); ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.2), ncol=1)
    ax.set_title("b  Handshake latency")
    ax = axs[2]
    for i, fam in enumerate(["NF", "CIC", "SPL", "APP"]):
        v = dr[(dr.net == "N1") & (dr.family == fam)].set_index("c").loc[cs].share_shifted * 100
        ax.plot(v, y, marker="os^D"[i], ms=3.5, lw=0.8, color=OKABE[i], label=fam)
    ax.set_yticks(y, cs); ax.invert_yaxis(); ax.set_xlabel("Benign features shifted (%)")
    ax.set_xlim(-3, 100); ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.2), ncol=4,
                                    handlelength=1, columnspacing=0.8)
    ax.set_title("c  Feature drift (N1)")
    fig.tight_layout(w_pad=1.5); fig.savefig(f"{OUT}/fig2_handshake_drift.png"); plt.close(fig)


def fig3():
    d = pd.read_csv("results/N1_runs.csv"); d["c"] = d.test_cfg.map(SHORT)
    tls = ["bruteforce", "tls_flood", "slow_post", "exfiltration"]
    d["DR_tls"] = d[[f"DR_{a}" for a in tls]].mean(axis=1)
    cs = [f"C{i}" for i in range(10)]; models = ["RF", "XGB", "MLP", "IF"]
    fig, axs = plt.subplots(1, 4, figsize=(7.2, 2.9), sharey=True)
    panels = [("ALL", "S1_benign_migrated", "FPR", "a  Benign false alarms\n    flow features (ALL)"),
              ("ALL", "S2_full", "DR_tls", "b  TLS-attack detection\n    flow features (ALL)"),
              ("APP", "S1_benign_migrated", "FPR", "c  Benign false alarms\n    handshake-aware (APP)"),
              ("APP", "S2_full", "DR_tls", "d  TLS-attack detection\n    handshake-aware (APP)")]
    for ax, (fs, sc, met, title) in zip(axs, panels):
        m = d[(d.fset == fs) & (d.scenario == sc)].groupby(["c", "model"])[met].mean().unstack()
        m = m.loc[cs, models] * 100
        cmap = "Reds" if met == "FPR" else "Blues"
        ax.imshow(m.values, cmap=cmap, vmin=0, vmax=100, aspect="auto")
        for i in range(len(cs)):
            for j in range(len(models)):
                v = m.values[i, j]
                ax.text(j, i, f"{v:.0f}", ha="center", va="center", fontsize=6,
                        color="white" if v > 60 else "black")
        ax.set_xticks(range(4), models); ax.set_yticks(range(10), cs)
        ax.set_title(title, fontsize=7); ax.tick_params(length=0)
        for s in ax.spines.values():
            s.set_visible(False)
    fig.tight_layout(); fig.savefig(f"{OUT}/fig3_detection_heatmap.png"); plt.close(fig)


def fig4():
    t = pd.read_csv("results/tab_fewshot.csv")
    fig, axs = plt.subplots(1, 2, figsize=(7.2, 2.4))
    xs = [0, 10, 30, 100, 300]; xp = np.arange(5)
    for ax, net in zip(axs, ("N1", "N2")):
        for i, m in enumerate(("RF", "XGB", "MLP")):
            x = t[(t.net == net) & (t.model == m)].set_index("k").loc[xs]
            ax.plot(xp, x.DR_tls, "-o", color=OKABE[i], ms=3.5, lw=1, label=f"{m} TLS-attack detection")
            ax.plot(xp, x.FPR, "--s", color=OKABE[i], ms=3, lw=0.8, label=f"{m} benign false alarms")
        ax.set_xticks(xp, xs); ax.set_xlabel("Benign post-migration flows added to training")
        ax.set_ylabel("%"); ax.set_ylim(-3, 103); ax.set_title(f"{'ab'[net == 'N2']}  {net}")
    axs[1].legend(loc="center left", bbox_to_anchor=(1.02, 0.5))
    fig.tight_layout(); fig.savefig(f"{OUT}/fig4_fewshot.png"); plt.close(fig)


if __name__ == "__main__":
    fig1(); fig2(); fig3(); fig4(); print(sorted(os.listdir(OUT)))
