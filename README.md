# PQDrift-IDS

Code and flow data for the manuscript *"Post-Quantum TLS Migration Silently Breaks Flow-Based Intrusion Detection: Measurement, Shortcut Learning, and Handshake-Aware Flow Metering"*.

## Testbed (`testbed/`)
- `net.sh`: three Linux network namespaces (client, middle, server). `delaybridge.py` runs in the middle one and adds one-way delay and jitter. It exists because the build kernel had no `sch_netem`. `tbf` sets the rate limit and the veth MTU sets the MTU.
- `gen.py CONFIG NET REP OUTDIR`: generates one labelled capture. It runs nginx 1.29.3 against curl 8.17.0 and `openssl s_client`, all built on OpenSSL 3.5.4. Each traffic class uses its own client IP, which serves as the label and is never a feature.
- `run_all.sh NET CONFIG...`: runs `gen.py` for each listed configuration and then extracts the flows.
- Certificates in `certs/` are generated with OpenSSL 3.5.4 (ECDSA P-256, RSA-2048, ML-DSA-44/65/87, SLH-DSA-SHA2-128s CA). Private keys are not in the repository; regenerate them with OpenSSL 3.5 (`genpkey`).

| Config | Client groups | Server groups | Certificate chain |
|---|---|---|---|
| C0 | X25519 | X25519 | ECDSA P-256 |
| C1 | X25519 | X25519 | RSA-2048 |
| C2 | X25519MLKEM768 + X25519 key shares | X25519 | ECDSA P-256 |
| C3 | X25519MLKEM768 | X25519MLKEM768 | ECDSA P-256 |
| C4 | X25519MLKEM768 | X25519MLKEM768 | RSA-2048 |
| C5 | X25519MLKEM768 | X25519MLKEM768 | ML-DSA-44 |
| C6 | X25519MLKEM768 | X25519MLKEM768 | ML-DSA-65 |
| C7 | MLKEM768 | MLKEM768 | ML-DSA-65 |
| C8 | MLKEM1024 | MLKEM1024 | ML-DSA-87 |
| C9 | X25519MLKEM768 | X25519MLKEM768 | ML-DSA-44 leaf, SLH-DSA-SHA2-128s CA |

Network profiles: **N1** has 10 ms one-way delay (RTT 20 ms), 1 ms jitter, MTU 1500 and no rate limit. **N2** has 50 ms one-way delay (RTT 100 ms), 5 ms jitter, MTU 1280 and a 10 Mbit/s limit.

Robustness checks (revision): **N1H** = N1 network with a harder traffic mix (low-rate brute force, flood connections that mimic health checks, faster slow POST, chunked exfiltration, and a benign upload class from 10.9.0.20); **N1R50/N1R90** = N1 with TLS 1.3 session tickets, each curl client offering a stored ticket with probability 0.5/0.9. Captured for C0 (twice), C3, C6, C8. curl is built with `--enable-ssls-export` for `--ssl-sessions`.

## Flows (`pqdrift/flows.py`, `data/flows/`)
Each main capture yields 2,300 bidirectional TCP flows (2,450 in N1H); 37 captures, 85,850 flows in total. Feature families:
- **NF**: NetFlow v2 fields.
- **CIC**: CICFlowMeter-style statistics.
- **SPL**: sizes and gaps of the first 10 packets.
- **APP**: the handshake-aware meter. It parses TLS records and recomputes NF and CIC features over the packets after the client's TLS 1.3 Finished message.
- **HSN**: handshake statistics normalised per server.

`data/flows/*.csv.gz` holds all 37 flow tables. The raw pcaps (about 3 GB) are not stored; `gen.py` regenerates them.

## Reproducing everything from scratch
```
sudo testbed/build_tools.sh                            # OpenSSL 3.5.4, nginx 1.29.3, curl 8.17.0, Python deps
scripts/make_certs.sh                                  # test PKI of Table 1
python3 scripts/make_www.py                            # static objects served by nginx
sudo testbed/run_all.sh N1 C0_classical_ecdsa C1_classical_rsa C2_cliHybrid_srvClassical C3_hybrid_ecdsa \
     C4_hybrid_rsa C5_hybrid_mldsa44 C6_hybrid_mldsa65 C7_mlkem768_mldsa65 C8_mlkem1024_mldsa87 C9_hybrid_mldsa44_slhCA
sudo testbed/run_all.sh N2 ...same configs...
for n in N1H N1R50 N1R90; do sudo testbed/run_all.sh $n C0_classical_ecdsa C3_hybrid_ecdsa C6_hybrid_mldsa65 C8_mlkem1024_mldsa87; done
```
`run_all.sh` captures each configuration (C0 twice) and writes `data/flows/*.csv.gz`. Fresh captures reproduce the reported effects; exact values vary slightly with timing and new keys. The flow tables used in the paper are included in `data/flows/`, so the steps below reproduce every reported number exactly without re-capturing.

## Reproducing the tables and figures
```
python3 scripts/extract_all.py                         # pcaps -> data/flows (only if pcaps regenerated)
python3 scripts/measure.py                             # Table 3, Fig. 2  -> results/rq1_*.csv
python3 scripts/experiments.py N1 --seeds 5            # detection runs   -> results/N1_runs.csv
python3 scripts/experiments.py N2 --seeds 5
python3 scripts/experiments.py N1 --seeds 5 --fsets APPHSN --tag _apphsn   # then append to N*_runs.csv
python3 scripts/experiments.py N2 --seeds 5 --fsets APPHSN --tag _apphsn
python3 scripts/analyze.py                             # Tables 4-8, stats -> results/tab_*.csv, stats_app.csv
python3 scripts/experiments_extra.py N1H N1R50 N1R90   # Table 8 -> results/extra_*.csv
python3 analysis/make_figures.py                       # Figs 1-4
```
