# fakertr — a fake RFC 5837 router for end-to-end smoke tests

Runs the real `ttl` binary against a router that appends RFC 5837 Interface
Information Objects to its ICMP Time Exceeded messages, so the whole receive
path (raw socket → receiver → extension parser → hop state → TUI / `--json`)
is exercised with real packets. No RFC 5837-capable hardware needed.

Topology, all inside one privileged container:

```
main netns                      rtr netns
ttl ── veth0 10.200.0.1 ───── veth1 10.200.0.2 (fakertr.py)
       route 10.250.0.0/24 via 10.200.0.2
```

- TTL=1 probes to `10.250.0.9` → Time Exceeded from `10.200.0.2` with two
  Interface Information Objects (incoming `Ethernet1@fake-rt1`, outgoing
  `Ethernet2@fake-rt1`).
- TTL≥2 probes → Echo Reply (Port Unreachable for UDP probes) spoofed from
  `10.250.0.9`, so ttl sees a 2-hop path.

## Usage

```sh
cargo build --release
docker build -t ttl-fakertr scripts/fakertr

# JSON export: hop 1 should carry interface_info with both objects
docker run --rm --privileged -v "$PWD:/w" -w /w ttl-fakertr \
  ./target/release/ttl --no-dns --no-asn --no-geo --no-ix --no-update-check \
  -p icmp -c 3 --max-ttl 4 --json 10.250.0.9

# TUI: press Down, then Enter on hop 1 for the "Interface (RFC 5837)" lines
docker run --rm -it --privileged -v "$PWD:/w" -w /w ttl-fakertr \
  ./target/release/ttl --no-dns --no-asn --no-geo --no-ix --no-update-check -p icmp 10.250.0.9
```

Add `-e FAKERTR_BAD_FIRST=1` to put a malformed incoming-role object ahead of
the valid one; hop 1 should still show `Ethernet1@fake-rt1` (ifIndex 1, not 99).

Set `FAKERTR_BAD_FLOW` to make one UDP source port misbehave at both hops:
`<port>:slow` delays its replies by 20 ms, `<port>:lossy` drops every other one.
The report should mark only that flow, and list no flows without the variable:

```sh
docker run --rm --privileged -e FAKERTR_BAD_FLOW=50002:slow -v "$PWD:/w" -w /w ttl-fakertr \
  ./target/release/ttl --no-dns --no-asn --no-geo --no-ix --no-update-check \
  -p udp --flows 4 -c 40 --max-ttl 4 --report 10.250.0.9
```

`--privileged` is needed for `ip netns` inside the container. `setup.sh`
turns off `ip_forward` in the `rtr` namespace on purpose: a privileged
container inherits `1`, and the kernel would then answer probes with its own
Destination Unreachables before the responder does.

`sniff.py <seconds>` logs every inbound ICMP on ttl's side (type, source,
quoted probe seq) — run it in the background inside the container when a
result looks off.

Nothing here is part of the crate or the binary; it is excluded from
`cargo publish`.
