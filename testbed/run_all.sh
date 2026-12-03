#!/bin/bash
# usage: run_all.sh NET CONFIG... ; captures rep 0 for each config (C0 also rep 1), extracts flows
cd $(dirname $0)/..
NET=$1; shift
for c in "$@"; do
  for r in 0 $( [ ${c:0:2} = C0 ] && echo 1 ); do
    t=data/pcap/${c}__${NET}__r$r
    [ -f data/flows/${c}__${NET}__r$r.csv.gz ] && continue
    python3 testbed/gen.py $c $NET $r data/pcap || exit 1
    python3 -c "
from pqdrift.flows import pcap_to_frame
df=pcap_to_frame('$t.pcap'); df.to_csv('data/flows/${c}__${NET}__r$r.csv.gz',index=False); print(len(df),'flows')"
  done
done
