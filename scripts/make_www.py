"""Recreate the static web objects served in the testbed (60 files, log-normal sizes, seed 7)."""
import os
import numpy as np
os.makedirs("www/static", exist_ok=True)
rng = np.random.default_rng(7)
sizes = np.clip(rng.lognormal(8.5, 1.3, 60).astype(int), 200, 400000)
for i, s in enumerate(sizes):
    with open(f"www/static/r{i}.bin", "wb") as f:
        f.write(os.urandom(int(s)))
with open("www/status", "w") as f:
    f.write('{"ok":true}\n')
