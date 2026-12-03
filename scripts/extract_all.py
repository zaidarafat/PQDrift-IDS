"""Re-extract flow tables for every capture in data/pcap (idempotent)."""
import glob, os, sys
from concurrent.futures import ProcessPoolExecutor
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pqdrift.flows import pcap_to_frame

def one(p):
    out = p.replace("data/pcap", "data/flows").replace(".pcap", ".csv.gz")
    df = pcap_to_frame(p); df.to_csv(out, index=False)
    return os.path.basename(out), len(df), df.shape[1]

if __name__ == "__main__":
    ps = sorted(glob.glob("data/pcap/*.pcap"))
    if len(sys.argv) > 1:
        ps = [p for p in ps if any(k in p for k in sys.argv[1:])]
    with ProcessPoolExecutor(2) as ex:
        for r in ex.map(one, ps):
            print(*r)
