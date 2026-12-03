"""Bidirectional TCP flow features from a pcap, in three families:

NF  - NetFlow v2 fields of the NF-* datasets (Sarhan et al.), computed exactly from packets
CIC - CICFlowMeter-style statistical features (packet-length and inter-arrival statistics)
SPL - early sequence features: signed sizes and gaps of the first 10 packets

Plus metadata that is never used as a detector feature: label (from client IP), the TLS
group the server selected (parsed from ServerHello), ClientHello length and handshake bytes.
"""
import struct
import numpy as np
import dpkt

LABELS = {"10.9.0.11": "benign_web", "10.9.0.12": "benign_telemetry",
          "10.9.0.13": "benign_health", "10.9.0.14": "bruteforce", "10.9.0.15": "tls_flood",
          "10.9.0.16": "tls_recon", "10.9.0.17": "slow_post", "10.9.0.18": "exfiltration",
          "10.9.0.19": "portscan", "10.9.0.20": "benign_upload"}
GROUPS = {0x001d: "X25519", 0x0017: "secp256r1", 0x0018: "secp384r1", 0x001e: "X448",
          0x0100: "ffdhe2048", 0x11ec: "X25519MLKEM768", 0x0201: "MLKEM768",
          0x0202: "MLKEM1024", 0x0200: "MLKEM512", 0x11eb: "SecP256r1MLKEM768",
          0x11ed: "SecP384r1MLKEM1024"}
N_SPL = 10
PREFIX = 1 << 16  # bytes of each direction kept for TLS record parsing
BINS = [(0, 128), (129, 256), (257, 512), (513, 1024), (1025, 1514)]
FLAG = {"F": 0x01, "S": 0x02, "R": 0x04, "P": 0x08, "A": 0x10}


def _server_psk(payload):
    """True if the ServerHello accepts a pre-shared key (session resumption)."""
    try:
        if len(payload) < 9 or payload[0] != 22 or payload[5] != 2:
            return False
        p = 9 + 2 + 32
        sid = payload[p]; p += 1 + sid + 2 + 1
        ext_len = struct.unpack(">H", payload[p:p + 2])[0]; p += 2
        end = min(len(payload), p + ext_len)
        while p + 4 <= end:
            et, el = struct.unpack(">HH", payload[p:p + 4])
            if et == 41:
                return True
            p += 4 + el
    except Exception:
        pass
    return False


def _server_group(payload):
    """Selected group from a TLS 1.3 ServerHello key_share (or HRR); None if absent."""
    try:
        if len(payload) < 9 or payload[0] != 22 or payload[5] != 2:
            return None
        p = 9 + 2 + 32
        sid = payload[p]; p += 1 + sid + 2 + 1
        ext_len = struct.unpack(">H", payload[p:p + 2])[0]; p += 2
        end = min(len(payload), p + ext_len)
        while p + 4 <= end:
            et, el = struct.unpack(">HH", payload[p:p + 4])
            if et == 51 and el >= 2:
                g = struct.unpack(">H", payload[p + 4:p + 6])[0]
                return GROUPS.get(g, hex(g))
            p += 4 + el
        return "tls1.2"
    except Exception:
        return None


class Flow:
    __slots__ = ("cli", "srv", "t", "size", "dirn", "flags", "win", "seqs", "retx",
                 "ch_len", "group", "fin", "isn", "segs", "psk")

    def __init__(self, cli, srv):
        self.cli, self.srv = cli, srv
        self.t, self.size, self.dirn, self.flags, self.win = [], [], [], [], []
        self.seqs = (set(), set()); self.retx = [0, 0]
        self.ch_len = 0; self.group = None; self.fin = False
        self.isn = [None, None]; self.segs = ([], []); self.psk = False


def read_flows(path):
    flows, done = {}, []
    with open(path, "rb") as f:
        for ts, buf in dpkt.pcap.Reader(f):
            eth = dpkt.ethernet.Ethernet(buf)
            ip = eth.data
            if not isinstance(ip, dpkt.ip.IP) or not isinstance(ip.data, dpkt.tcp.TCP):
                continue
            tcp = ip.data
            src = ".".join(map(str, ip.src)); dst = ".".join(map(str, ip.dst))
            if src in LABELS:
                key = (src, tcp.sport, dst, tcp.dport); d = 0
            elif dst in LABELS:
                key = (dst, tcp.dport, src, tcp.sport); d = 1
            else:
                continue
            fl = flows.get(key)
            syn_only = (tcp.flags & 0x02) and not (tcp.flags & 0x10)
            if fl is not None and syn_only and d == 0 and fl.fin:
                done.append(flows.pop(key)); fl = None
            if fl is None:
                fl = Flow(key[:2], key[2:]); flows[key] = fl
            plen = len(tcp.data)
            if tcp.flags & 0x02:
                fl.isn[d] = tcp.seq
            if plen and fl.isn[d] is not None:
                off = (tcp.seq - fl.isn[d] - 1) % (1 << 32)
                if off < PREFIX:
                    fl.segs[d].append((off, len(fl.t), bytes(tcp.data)))
            if plen:
                sq = tcp.seq
                if sq in fl.seqs[d]:
                    fl.retx[d] += 1
                fl.seqs[d].add(sq)
                if d == 0 and fl.ch_len == 0 and tcp.data[:1] == b"\x16":
                    fl.ch_len = struct.unpack(">H", tcp.data[3:5])[0] if plen >= 5 else 0
                if d == 1 and fl.group is None and tcp.data[:1] == b"\x16":
                    fl.group = _server_group(bytes(tcp.data))
            if tcp.flags & 0x05:
                fl.fin = True
            fl.t.append(ts); fl.size.append(ip.len); fl.dirn.append(d)
            fl.flags.append(tcp.flags); fl.win.append(tcp.win)
    return done + list(flows.values())


def _records(segs):
    """Reassemble a direction's stream prefix; yield (record_type, end_offset)."""
    buf = bytearray(); owner = []  # packet index owning each byte
    for off, pi, data in sorted(segs):
        if off > len(buf):
            break
        add = data[len(buf) - off:]
        buf += add; owner += [pi] * len(add)
    p = 0; out = []
    while p + 5 <= len(buf):
        rt = buf[p]; ln = int.from_bytes(buf[p + 3:p + 5], "big")
        if rt not in (20, 21, 22, 23) or p + 5 + ln > len(buf):
            break
        out.append((rt, owner[p + 5 + ln - 1])); p += 5 + ln
    return out


def _prefix(segs):
    """Contiguous reassembled prefix of one direction (bytes)."""
    buf = bytearray()
    for off, _, data in sorted(segs):
        if off > len(buf):
            break
        buf += data[len(buf) - off:]
    return bytes(buf)


def handshake_end(fl):
    """Index of the packet that completes the client's TLS 1.3 Finished, i.e. the
    client's first application_data (23) record; None if the handshake never completed
    (or the flow is not TLS 1.3)."""
    if fl.group in (None, "tls1.2", "none"):
        return None
    for rt, pi in _records(fl.segs[0]):
        if rt == 23:
            return pi
    return None


def _stats(x):
    if len(x) == 0:
        return 0.0, 0.0, 0.0, 0.0
    x = np.asarray(x, float)
    return x.mean(), x.std(), x.min(), x.max()


def features(fl):
    r = _feat(np.asarray(fl.t), np.asarray(fl.size), np.asarray(fl.dirn),
              np.asarray(fl.flags), np.asarray(fl.win), fl.retx)
    # application phase only: packets after the client's Finished
    k = handshake_end(fl)
    n = len(fl.t)
    if k is not None and k + 1 < n:
        sl = slice(k + 1, n)
        a = _feat(np.asarray(fl.t)[sl], np.asarray(fl.size)[sl], np.asarray(fl.dirn)[sl],
                  np.asarray(fl.flags)[sl], np.asarray(fl.win)[sl], (0, 0))
    else:
        a = {kk: 0 for kk in r}
    for kk, v in a.items():
        if not kk.startswith("SPL_"):
            r["APP_" + kk] = v
    r["APP_hs_completed"] = int(k is not None)
    r["meta_hs_pkts"] = (k + 1) if k is not None else n
    hk = (k + 1) if k is not None else n
    sz = np.asarray(fl.size)[:hk]; dd = np.asarray(fl.dirn)[:hk]
    r["meta_hs_bytes"] = int(sz.sum())
    r["meta_hs_bytes_up"] = int(sz[dd == 0].sum()); r["meta_hs_bytes_down"] = int(sz[dd == 1].sum())
    r["meta_hs_ms"] = (fl.t[k] - fl.t[0]) * 1000 if k is not None else np.nan
    r["meta_label"] = LABELS[fl.cli[0]]
    r["meta_group"] = fl.group or "none"
    r["meta_clienthello_len"] = fl.ch_len
    r["meta_resumed"] = int(_server_psk(_prefix(fl.segs[1])))
    r["meta_t0"] = fl.t[0]
    return r


def _feat(t, s, d, fl_, w, retx):
    if len(t) == 0:
        return {}
    fw, bw = d == 0, d == 1
    dur = (t[-1] - t[0]) if len(t) > 1 else 0.0
    r = {}
    # ---- NF (NetFlow v2) ----
    r["NF_IN_BYTES"] = s[fw].sum(); r["NF_OUT_BYTES"] = s[bw].sum()
    r["NF_IN_PKTS"] = fw.sum(); r["NF_OUT_PKTS"] = bw.sum()
    r["NF_FLOW_DURATION_MILLISECONDS"] = dur * 1000
    r["NF_DURATION_IN"] = (np.ptp(t[fw]) * 1000) if fw.sum() > 1 else 0
    r["NF_DURATION_OUT"] = (np.ptp(t[bw]) * 1000) if bw.sum() > 1 else 0
    r["NF_TCP_FLAGS"] = int(np.bitwise_or.reduce(fl_)) if len(fl_) else 0
    r["NF_CLIENT_TCP_FLAGS"] = int(np.bitwise_or.reduce(fl_[fw])) if fw.any() else 0
    r["NF_SERVER_TCP_FLAGS"] = int(np.bitwise_or.reduce(fl_[bw])) if bw.any() else 0
    r["NF_LONGEST_FLOW_PKT"] = s.max(); r["NF_SHORTEST_FLOW_PKT"] = s.min()
    r["NF_MIN_IP_PKT_LEN"] = s.min(); r["NF_MAX_IP_PKT_LEN"] = s.max()
    sec = max(dur, 1e-3)
    r["NF_SRC_TO_DST_SECOND_BYTES"] = s[fw].sum() / sec
    r["NF_DST_TO_SRC_SECOND_BYTES"] = s[bw].sum() / sec
    r["NF_RETRANSMITTED_IN_PKTS"] = retx[0]; r["NF_RETRANSMITTED_OUT_PKTS"] = retx[1]
    r["NF_SRC_TO_DST_AVG_THROUGHPUT"] = s[fw].sum() * 8 / sec
    r["NF_DST_TO_SRC_AVG_THROUGHPUT"] = s[bw].sum() * 8 / sec
    for lo, hi in BINS:
        r[f"NF_NUM_PKTS_{lo}_TO_{hi}_BYTES"] = int(((s >= lo) & (s <= hi)).sum())
    r["NF_TCP_WIN_MAX_IN"] = w[fw].max() if fw.any() else 0
    r["NF_TCP_WIN_MAX_OUT"] = w[bw].max() if bw.any() else 0
    # ---- CIC-style statistics ----
    for nm, m in (("fwd", fw), ("bwd", bw), ("all", np.ones_like(fw))):
        mu, sd, mn, mx = _stats(s[m])
        r[f"CIC_{nm}_len_mean"], r[f"CIC_{nm}_len_std"] = mu, sd
        r[f"CIC_{nm}_len_min"], r[f"CIC_{nm}_len_max"] = mn, mx
        tt = t[m]
        iat = np.diff(tt) * 1000 if len(tt) > 1 else np.array([])
        mu, sd, mn, mx = _stats(iat)
        r[f"CIC_{nm}_iat_mean"], r[f"CIC_{nm}_iat_std"] = mu, sd
        r[f"CIC_{nm}_iat_min"], r[f"CIC_{nm}_iat_max"] = mn, mx
    r["CIC_down_up_ratio"] = bw.sum() / max(fw.sum(), 1)
    r["CIC_pkts_per_s"] = len(s) / sec
    for k, b in FLAG.items():
        r[f"CIC_{k}_count"] = int(((fl_ & b) > 0).sum())
    # ---- early sequence ----
    for i in range(N_SPL):
        if i < len(s):
            r[f"SPL_size_{i}"] = s[i] * (1 if d[i] == 0 else -1)
            r[f"SPL_gap_{i}"] = (t[i] - t[i - 1]) * 1000 if i else 0.0
        else:
            r[f"SPL_size_{i}"] = 0; r[f"SPL_gap_{i}"] = 0.0
    return r


def pcap_to_frame(path):
    import pandas as pd
    return pd.DataFrame([features(f) for f in read_flows(path) if len(f.t) >= 1])
