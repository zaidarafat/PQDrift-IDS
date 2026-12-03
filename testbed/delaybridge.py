"""Userspace L2 bridge that adds one-way delay (and optional jitter) between two interfaces.
Used because the sandbox kernel lacks sch_netem. Runs inside the 'mid' namespace."""
import socket, select, heapq, time, sys, random
a, b, d_ms = sys.argv[1], sys.argv[2], float(sys.argv[3])
jit = float(sys.argv[4]) if len(sys.argv) > 4 else 0.0
random.seed(1)
ETH_P_ALL = 3
def sock(ifn):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    s.bind((ifn, 0)); s.setblocking(False)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 24)
    return s
sa, sb = sock(a), sock(b)
peer = {sa: sb, sb: sa}
q = []; seq = 0; last = {sa: 0.0, sb: 0.0}
while True:
    now = time.monotonic()
    while q and q[0][0] <= now:
        _, _, out, fr = heapq.heappop(q); out.send(fr)
    timeout = max(0.0, q[0][0] - now) if q else 0.05
    r, _, _ = select.select([sa, sb], [], [], min(timeout, 0.05))
    for s in r:
        while True:
            try:
                fr, addr = s.recvfrom(65535)
            except BlockingIOError:
                break
            if addr[2] == socket.PACKET_OUTGOING:
                continue
            t = time.monotonic() + d_ms / 1000 + (random.uniform(-jit, jit) / 1000 if jit else 0)
            t = max(t, last[s]); last[s] = t          # keep FIFO order per direction
            seq += 1; heapq.heappush(q, (t, seq, peer[s], fr))
