#!/bin/bash
# cli <-> mid <-> srv. mid runs delaybridge.py (one-way delay D ms each direction => RTT 2D).
# Usage: net.sh MTU D_ms JITTER_ms RATE(e.g. 100mbit or none)
set -e
MTU=${1:-1500}; D=${2:-10}; J=${3:-0}; RATE=${4:-none}
pkill -f delaybridge.py 2>/dev/null || true
for n in cli mid srv; do ip netns del $n 2>/dev/null || true; done
for n in cli mid srv; do ip netns add $n; ip -n $n link set lo up; done
ip link add vc type veth peer name m1; ip link add vs type veth peer name m2
ip link set vc netns cli; ip link set m1 netns mid; ip link set vs netns srv; ip link set m2 netns mid
ip -n cli addr add 10.9.0.1/24 dev vc
for i in $(seq 11 19); do ip -n cli addr add 10.9.0.$i/24 dev vc; done
ip -n srv addr add 10.9.0.2/24 dev vs
for pair in "cli vc" "mid m1" "mid m2" "srv vs"; do set -- $pair; ip -n $1 link set $2 mtu $MTU up; ip netns exec $1 ethtool -K $2 tso off gso off gro off tx off rx off >/dev/null 2>&1 || true; done
if [ "$RATE" != none ]; then ip netns exec srv tc qdisc replace dev vs root tbf rate $RATE burst 32kbit latency 400ms; ip netns exec cli tc qdisc replace dev vc root tbf rate $RATE burst 32kbit latency 400ms; fi
ip netns exec mid nohup python3 $(dirname $0)/delaybridge.py m1 m2 $D $J >/tmp/bridge.log 2>&1 &
sleep 1; echo "net up MTU=$MTU D=$D J=$J RATE=$RATE"
