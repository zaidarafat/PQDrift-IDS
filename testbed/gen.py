"""Generate one labelled capture for a (TLS configuration, network profile, repetition).

Benign and attack classes are produced in turn by real TLS clients (curl 8.17 and
openssl s_client, both on OpenSSL 3.5.4) against nginx 1.29.3 on OpenSSL 3.5.4.
Each class uses its own client IP, which is the ground-truth label and is never a feature.

usage: python3 gen.py CONFIG NETPROFILE REP OUTDIR [--scale 1.0]
"""
import argparse, json, os, random, shlex, signal, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OSSL = "/opt/ossl35/bin/openssl"
CURL = "/opt/curl35/bin/curl"
NGINX = "/opt/nginx/sbin/nginx"
ENV = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
ENV["LD_LIBRARY_PATH"] = "/opt/ossl35/lib"

# (client groups, server groups, signature/cert family)
CONFIGS = {
    "C0_classical_ecdsa":   ("X25519", "X25519", "ec"),
    "C1_classical_rsa":     ("X25519", "X25519", "rsa2048"),
    "C2_cliHybrid_srvClassical": ("*X25519MLKEM768:*X25519", "X25519", "ec"),
    "C3_hybrid_ecdsa":      ("X25519MLKEM768", "X25519MLKEM768", "ec"),
    "C4_hybrid_rsa":        ("X25519MLKEM768", "X25519MLKEM768", "rsa2048"),
    "C5_hybrid_mldsa44":    ("X25519MLKEM768", "X25519MLKEM768", "mldsa44"),
    "C6_hybrid_mldsa65":    ("X25519MLKEM768", "X25519MLKEM768", "mldsa65"),
    "C7_mlkem768_mldsa65":  ("MLKEM768", "MLKEM768", "mldsa65"),
    "C8_mlkem1024_mldsa87": ("MLKEM1024", "MLKEM1024", "mldsa87"),
    "C9_hybrid_mldsa44_slhCA": ("X25519MLKEM768", "X25519MLKEM768", "mldsa44slh"),
}
# one-way delay ms, jitter ms, MTU, rate
NETS = {"N1": (10, 1, 1500, "none"), "N2": (50, 5, 1280, "10mbit"),
        # supplementary runs on the N1 network: harder attack mix, and session resumption
        "N1H": (10, 1, 1500, "none"), "N1R50": (10, 1, 1500, "none"),
        "N1R90": (10, 1, 1500, "none")}
RESUME = {"N1R50": 0.5, "N1R90": 0.9}   # probability that a curl client offers a stored ticket

CLASSES = {  # label -> client IP
    "benign_web": "10.9.0.11", "benign_telemetry": "10.9.0.12", "benign_health": "10.9.0.13",
    "bruteforce": "10.9.0.14", "tls_flood": "10.9.0.15", "tls_recon": "10.9.0.16",
    "slow_post": "10.9.0.17", "exfiltration": "10.9.0.18", "portscan": "10.9.0.19",
    "benign_upload": "10.9.0.20",   # harder mix only
}


def sh(cmd, timeout=60):
    try:
        subprocess.run(cmd, shell=True, env=ENV, timeout=timeout,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        pass


def cli(cmd):
    return "ip netns exec cli " + cmd


def run_pool(cmds, par, timeout=60):
    with ThreadPoolExecutor(par) as ex:
        list(ex.map(lambda c: sh(c, timeout), cmds))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("config"); ap.add_argument("net"); ap.add_argument("rep", type=int)
    ap.add_argument("outdir"); ap.add_argument("--scale", type=float, default=1.0)
    a = ap.parse_args()
    cg, sg, sig = CONFIGS[a.config]
    d, j, mtu, rate = NETS[a.net]
    hard = a.net.endswith("H"); resume = RESUME.get(a.net, 0.0)
    seed = abs(hash((a.config, a.net, a.rep))) % (2**31) if False else \
        (sum(map(ord, a.config + a.net)) * 1000 + a.rep)
    rnd = random.Random(seed)
    S = lambda n: max(5, int(round(n * a.scale)))
    os.makedirs(a.outdir, exist_ok=True)
    tag = f"{a.config}__{a.net}__r{a.rep}"
    pcap = os.path.join(a.outdir, tag + ".pcap")

    # network
    subprocess.run([f"{HERE}/net.sh", str(mtu), str(d), str(j), rate], check=True,
                   stdout=subprocess.DEVNULL)
    # server
    os.makedirs("/tmp/ng/body", exist_ok=True)
    cert = f"{ROOT}/certs/srv_{sig}.crt"; key = f"{ROOT}/certs/srv_{sig}.key"
    chain = f"/tmp/ng/chain_{sig}.pem"
    open(chain, "w").write(open(cert).read() + open(f"{ROOT}/certs/ca_{sig}.crt").read())
    conf = open(f"{HERE}/nginx.conf.tpl").read().replace("@CERT@", chain).replace(
        "@KEY@", key).replace("@GROUPS@", sg).replace("@WWW@", f"{ROOT}/www")
    if resume:
        conf = conf.replace("ssl_session_tickets off;", "ssl_session_tickets on;")
    open("/tmp/ng/nginx.conf", "w").write(conf)
    sh("pkill -f 'nginx: master' ; sleep 0.3")
    subprocess.run(f"ip netns exec srv {NGINX} -c /tmp/ng/nginx.conf", shell=True,
                   env=ENV, check=True)
    time.sleep(0.5)
    cap = subprocess.Popen(["ip", "netns", "exec", "srv", "tcpdump", "-i", "vs", "-s", "1600",
                            "-U", "-w", pcap, "tcp"], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
    time.sleep(1.0)
    ca = f"{ROOT}/certs/ca_{sig}.crt"
    base = (f"{CURL} -s --noproxy '*' -o /dev/null --http1.1 --cacert {ca} --resolve srv.test:443:10.9.0.2 "
            f"--curves {shlex.quote(cg)} --tlsv1.3 --connect-timeout 10 ")
    U = "https://srv.test"
    os.makedirs("/tmp/ng/sess", exist_ok=True)
    for f_ in os.listdir("/tmp/ng/sess"):
        os.remove(os.path.join("/tmp/ng/sess", f_))
    def rs(ip):
        """With probability `resume`, use one of 16 ticket stores of this client."""
        if resume and rnd.random() < resume:
            return f"--ssl-sessions /tmp/ng/sess/{ip}_{rnd.randrange(16)}.txt "
        return ""
    statics = sorted(os.listdir(f"{ROOT}/www/static"))
    log = {"config": a.config, "net": a.net, "rep": a.rep, "seed": seed, "hard": hard,
           "resume": resume, "classes": {}}
    t0 = time.time()

    def phase(name, cmds, par, timeout=60):
        t = time.time(); run_pool(cmds, par, timeout)
        log["classes"][name] = {"n_cmds": len(cmds), "secs": round(time.time() - t, 1)}
        time.sleep(1.0)

    # ---------------- benign ----------------
    ip = CLASSES["benign_web"]; cmds = []
    for _ in range(S(400)):
        k = rnd.randint(1, 8)
        urls = " ".join(f"{U}/static/{rnd.choice(statics)}" for _ in range(k))
        cmds.append(cli(base + rs(ip) + f"--interface {ip} {urls}"))
    phase("benign_web", cmds, 8)

    ip = CLASSES["benign_telemetry"]; cmds = []
    for _ in range(S(300)):
        k = rnd.randint(3, 12)
        body = json.dumps({"dev": rnd.randint(1, 999), "t": [round(rnd.random(), 3)
                           for _ in range(rnd.randint(4, 60))]})
        r = rnd.choice(["2/s", "4/s", "6/s"])
        cmds.append(cli(base + rs(ip) + f"--interface {ip} --rate {r} -H 'Content-Type: application/json' "
                        f"-d {shlex.quote(body)} " + " ".join([f"{U}/api/telemetry"] * k)))
    phase("benign_telemetry", cmds, 24)

    ip = CLASSES["benign_health"]
    cmds = [cli(base + rs(ip) + f"--interface {ip} {U}/status") for _ in range(S(300))]
    phase("benign_health", cmds, 6)

    if hard:   # benign uploads (backups, photos): the benign counterpart of exfiltration
        ip = CLASSES["benign_upload"]; cmds = []
        os.makedirs("/tmp/ng/up", exist_ok=True)
        for i in range(S(150)):
            f = f"/tmp/ng/up/bu{i}.bin"
            open(f, "wb").write(os.urandom(int(min(2e6, max(5e4, rnd.lognormvariate(12.0, 1.0))))))
            cmds.append(cli(base + rs(ip) + f"--interface {ip} --data-binary @{f} {U}/upload"))
        phase("benign_upload", cmds, 6, timeout=120)

    # ---------------- attacks ----------------
    ip = CLASSES["bruteforce"]; cmds = []
    for i in range(S(300)):
        k = rnd.randint(1, 2) if hard else rnd.randint(1, 10)
        body = f"user=admin&pass={rnd.getrandbits(40):x}"
        cmds.append(cli(base + rs(ip) + f"--interface {ip} -d {shlex.quote(body)} " + " ".join([f"{U}/login"] * k)))
    phase("bruteforce", cmds, 12)

    # TLS handshake flood: half complete the handshake and close, half abort after the
    # server's first flight (wrong trust anchor -> client alert), as flood tools do.
    ip = CLASSES["tls_flood"]; cmds = []
    wrong_ca = f"{ROOT}/certs/ca_ec.crt" if sig != "ec" else f"{ROOT}/certs/ca_rsa2048.crt"
    for i in range(S(300)):
        anchor = ca if i % 2 == 0 else wrong_ca
        if hard and i % 2 == 0:
            cmds.append(cli(base + f"--interface {ip} {U}/status")); continue
        cmds.append(cli(f"{OSSL} s_client -connect 10.9.0.2:443 -bind {ip}:0 -servername srv.test "
                        f"-groups {shlex.quote(cg)} -CAfile {anchor} -verify_return_error "
                        f"</dev/null"))
    phase("tls_flood", cmds, 16, timeout=20)

    # TLS reconnaissance (sslscan/testssl-like probing of versions, groups and suites)
    ip = CLASSES["tls_recon"]; cmds = []
    grp_pool = ["X25519", "secp256r1", "secp384r1", "X448", "ffdhe2048", "X25519MLKEM768",
                "MLKEM768", "MLKEM1024", "SecP256r1MLKEM768"]
    suites13 = ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"]
    ciph12 = ["ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES256-GCM-SHA384", "AES128-SHA",
              "DHE-RSA-AES128-SHA", "ECDHE-RSA-CHACHA20-POLY1305"]
    for i in range(S(200)):
        g = ":".join(rnd.sample(grp_pool, rnd.randint(1, 3)))
        if rnd.random() < 0.5:
            v = f"-tls1_3 -ciphersuites {rnd.choice(suites13)}"
        else:
            v = f"-tls1_2 -cipher {rnd.choice(ciph12)}"
        cmds.append(cli(f"{OSSL} s_client -connect 10.9.0.2:443 -bind {ip}:0 -servername srv.test "
                        f"{v} -groups {g} </dev/null"))
    phase("tls_recon", cmds, 8, timeout=20)

    # slow POST (R-U-D-Y style): body dribbled at a low rate
    ip = CLASSES["slow_post"]; cmds = []
    os.makedirs("/tmp/ng/up", exist_ok=True)
    for i in range(S(100)):
        f = f"/tmp/ng/up/slow{i}.bin"
        if hard:
            open(f, "wb").write(os.urandom(rnd.randint(4000, 16000)))
            lr = rnd.choice([2000, 3000, 5000])
        else:
            open(f, "wb").write(os.urandom(rnd.randint(1500, 4000)))
            lr = rnd.choice([300, 500, 800])
        cmds.append(cli(base + rs(ip) + f"--interface {ip} --limit-rate {lr} --data-binary @{f} {U}/upload"))
    phase("slow_post", cmds, 50, timeout=40)

    ip = CLASSES["exfiltration"]; cmds = []
    for i in range(S(100)):
        f = f"/tmp/ng/up/ex{i}.bin"
        if hard:   # chunked, telemetry-like exfiltration: 3-12 POSTs of 2-20 kB at 2-4 req/s
            open(f, "wb").write(os.urandom(rnd.randint(2000, 20000)))
            k = rnd.randint(3, 12); r = rnd.choice(["2/s", "4/s"])
            cmds.append(cli(base + rs(ip) + f"--interface {ip} --rate {r} --data-binary @{f} "
                            + " ".join([f"{U}/upload"] * k)))
            continue
        open(f, "wb").write(os.urandom(int(min(4e6, rnd.lognormvariate(12.5, 0.8)))))
        cmds.append(cli(base + rs(ip) + f"--interface {ip} --data-binary @{f} {U}/upload"))
    phase("exfiltration", cmds, 6, timeout=120)

    ip = CLASSES["portscan"]
    ports = rnd.sample(range(1, 10000), S(300) - 2) + [443, 443]
    scan = (f"import socket\nfor p in {ports}:\n s=socket.socket();s.settimeout(1);s.bind(('{ip}',0))\n"
            f" try: s.connect(('10.9.0.2',p))\n except Exception: pass\n s.close()\n")
    open("/tmp/ng/scan.py", "w").write(scan)
    phase("portscan", [cli("python3 /tmp/ng/scan.py")], 1, timeout=600)

    time.sleep(2)
    cap.send_signal(signal.SIGINT); cap.wait(timeout=10)
    sh("pkill -f 'nginx: master'")
    log["secs_total"] = round(time.time() - t0, 1)
    json.dump(log, open(os.path.join(a.outdir, tag + ".json"), "w"), indent=1)
    print(tag, "done", log["secs_total"], "s", os.path.getsize(pcap) // 1024, "KB")


if __name__ == "__main__":
    main()
