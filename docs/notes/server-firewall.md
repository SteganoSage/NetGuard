# Server firewall (Phase 2, Day 20)

The ruleset is `src/netguard/vpn/templates/server.nft.j2`, applied by `netguard server up`
(print it with `netguard server firewall --wan eth0`). [deploy/README.md](../../deploy/README.md#the-firewall)
lists what each rule is for. These are the decisions behind it.

## IPv6: dropped, not routed

Client configs send `::/0` into the tunnel, and the server drops IPv6 from peers in the
forward chain (`counter drop`). So there is no IPv6 through the VPN, and no IPv6 leak either:
the client's IPv6 traffic cannot bypass the tunnel, because it is routed into it, and it goes
no further than the server.

If the client sent only `0.0.0.0/0`, its IPv6 would leave through the local network in the
clear. That is the classic leak, and the reason for `::/0` plus a drop.

Routing IPv6 properly (a ULA prefix with NAT66, or a routed /64 from EC2) is *stretch*.

## Departures from the plan's template

- **Packaged, not in `deploy/nftables/`.** The template ships in the Python package so
  `server up` can render it inside the Docker image.
- **The forward chain only judges tunnel traffic.** Its policy is accept, with
  "neither in nor out of wg0: accept" first and "anything else to or from wg0: drop" last.
  The plan's `policy drop` would also stop Docker or LXD forwarding on a host install.
- **Anti-spoofing is an nft rule, not `rp_filter`.** A `10.8.0.0/24` source arriving on any
  interface but `wg0` (or `lo`) is dropped in a `prerouting` chain at priority raw. The
  sysctl is read-only inside a container; the rule behaves the same in both setups.
  WireGuard already guarantees the sources that arrive on `wg0`: each must match the
  sending peer's AllowedIPs.
- **Peers are fenced in on the server too.** From `wg0`, only DNS (53) and ping to `10.8.0.1`
  are accepted (and the agent port, from Phase 3), and then `counter drop`, which comes
  before the SSH rule. With `--no-filter-input` the server is open from outside again,
  but peers stay fenced in.
- **Isolation is checked before `ct state established`**, so turning isolation back on
  also cuts peer-to-peer connections that are already open.
- **One table per interface** (`inet netguard_wg0`), replaced atomically on every `up`. It
  also removes Phase 1's `ip netguard_nat_wg0` table, so an upgraded host install is left
  with no leftovers.

## How it is tested

- Unit: two golden files (`server.nft` with a WAN, `server-no-wan.nft`) and rule placement
  checks, for example that the peer drop comes before SSH.
- Integration (`tests/integration/test_firewall_netns.py`, real kernel WireGuard and
  nftables): `nft -c` accepts every variant; a second peer cannot reach the phone, and can
  once `--allow-peer-to-peer` is on (the positive control); through the tunnel only DNS
  reaches the server, SSH is reachable from the LAN side but not from the tunnel, and with
  the table deleted the same probes get through (the control).
- `nft -c` also passes with nftables 1.0.9 (Ubuntu 24.04) and 1.1.3 (the server image).
