# Phase 2: DNS in the tunnel and the kill switch (Weeks 5–6, Days 17–24)

**Phase goal.** Every peer's DNS goes through DNSentinel inside the tunnel, and nothing leaks when the tunnel drops.
**Phase done when.** The leak test passes with the tunnel up, and a packet capture on the physical link shows zero cleartext traffic after the tunnel is cut.

---

## Week 5: Leaks by hand, then the server side

### Day 17: Study, and a kill switch written by hand

**Goal.** Write a kill switch by hand that survives a pulled link, on IPv4.

**Study (about 1 hour).** Read the Learning Path, Phase 2, "Where leaks come from" and "Kill-switch design". Read `wg-quick(8)` on `Table` and `FwMark`, and `resolved.conf(5)` on `~.` routing domains.

**Exercise.** In the `ng-cli` namespace from Day 2, with the tunnel up:

```bash
ip netns exec ng-cli nft -f - <<'EOF'
table inet ks {
  chain output {
    type filter hook output priority filter; policy drop;
    oifname "lo" accept
    oifname "wg0" accept
    ip daddr 192.168.50.1 udp dport 51820 accept   # the endpoint, by address and port
  }
}
EOF
ip netns exec ng-srv tcpdump -ni veth-s 'not udp port 51820' &   # watch the "physical" link
ip netns exec ng-cli ip link del wg0
ip netns exec ng-cli ping -c2 192.168.50.1   # must fail: "Operation not permitted"
```

**Check.** tcpdump shows nothing after the link is deleted. In a note, explain why the endpoint exception has to match address and port and not the interface (the encrypted packets leave through `veth-c`, not `wg0`).

### Day 18: The IPv6 leak, and the DNSentinel event socket

**Goal.** Find the IPv6 leak and close it, and see a canary query arrive at DNSentinel.

**Steps**
1. Give both veths IPv6 addresses (`fd00:50::1/64`, `fd00:50::2/64`). The Day 17 ruleset lives in `table inet`, so it already covers IPv6. Now delete the IPv6 rules and ping6 to show the leak. Write down why an `ip`-only table would have leaked.
2. Run DNSentinel locally (from `build/dns` or the compose service). Find the event socket path in its config or README, and write `scripts/dev/watch_dns_events.py` (about 20 lines) that connects and prints each JSON line.
3. `dig @127.0.0.1 leak-$(openssl rand -hex 4).example.com` and find that name in the output. Note the exact JSON field names for the query name and the client address. You will build on them, so copy a real line into `tests/fixtures/dnsentinel/query_event.json`.
4. The socket is mode 0600, so note which user you had to run as. That decides the Day 19 deployment.

**Check.** The fixture file exists, and the note on IPv6 is written.

### Day 19: Resolver wiring and peer attribution

**Goal.** DNSentinel serves only VPN peers on `10.8.0.1:53`, and NetGuard knows which peer sent each query.

**Steps**
1. `deploy/dns/dnsentinel.netguard.yaml.j2`: `listen.udp` and `listen.tcp` on `10.8.0.1:53`, the allow list set to `10.8.0.0/24` only, and Prometheus on `127.0.0.1:9153`. Render it from the peer manager's settings, so the network is defined in one place.
2. Add a `dns` service to the server compose file, using `network_mode: host`, because it has to bind to the `wg0` address. It starts after `wg0` is up (`depends_on` with a health check that waits for the `wg0` address).
3. Client configs now render `DNS = 10.8.0.1`. Update the golden files on purpose with `--update-golden`.
4. `PeerDirectory.name_for_ip(ip) -> str | None`, backed by the store and cached, with the cache cleared on add or revoke. Revoked peers still resolve to their name (with a `revoked` flag), which is why addresses are never reused.
5. `netguard/dns/events.py`: an async reader for the event socket that yields typed `DnsQuery` objects (parsed with pydantic from the fixture's shape) and tags each with its peer name.

**Check.** A unit test parses the Day 18 fixture and tags it with a peer name. On EC2, the phone's queries appear with its peer name when you run `watch_dns_events.py`.

### Day 20: Server hardening with nftables

**Goal.** Replace the temporary masquerade rule with a real server ruleset.

**Template** (`deploy/nftables/server.nft.j2`):

```nft
table inet netguard {
  chain input {
    type filter hook input priority filter; policy drop;
    ct state established,related accept
    iifname "lo" accept
    udp dport {{ listen_port }} accept
    iifname "wg0" ip daddr 10.8.0.1 meta l4proto { udp, tcp } th dport 53 accept
    iifname "wg0" ip daddr 10.8.0.1 tcp dport {{ agent_port }} accept   # server agent, Phase 3
    tcp dport 22 accept                       # SSH; limit it with the security group
  }
  chain forward {
    type filter hook forward priority filter; policy drop;
    ct state established,related accept
    iifname "wg0" oifname "wg0" {{ "accept" if allow_peer_to_peer else "drop" }}
    iifname "wg0" oifname "{{ wan }}" meta nfproto ipv4 accept
    # IPv6 from peers is not forwarded: it enters the tunnel (::/0) and stops here.
  }
  chain clamp {
    type filter hook forward priority mangle;
    tcp flags syn tcp option maxseg size set rt mtu
  }
  chain postrouting {
    type nat hook postrouting priority srcnat;
    ip saddr {{ network }} oifname "{{ wan }}" masquerade
  }
}
```

Set the sysctls as well: `net.ipv4.ip_forward=1`, `net.ipv4.conf.all.rp_filter=1`, and `wg0` MTU 1420.

**IPv6 decision (write it down).** The client sends `::/0` into the tunnel, and the server drops it. That gives no IPv6 connectivity through the VPN but also no leak. Routing IPv6 properly (ULA plus NAT66, or a routed /64 from EC2) is marked stretch.

**Tests.** Golden-file the rendered ruleset, and run `nft -c -f rendered.nft` (check mode, nothing applied) in a test that skips when `nft` or root is missing.

**Check.** After deploying to EC2, the phone still browses, and a second peer cannot ping the phone's tunnel IP.

---

## Week 6: The client kill switch and automated leak tests

### Day 21: `netguard-client` kill switch

**Goal.** The client generates, applies and removes its own kill switch.

**Steps**
1. `src/netguard/client/killswitch.py` renders the Day 17 ruleset from the client config, adding DHCP (`udp sport 68 dport 67` out, and the reverse in), DHCPv6 if wanted, and an `input` chain with `ct state established,related accept`.
2. `netguard-client up CONFIG` runs `wg-quick up` with `PostUp = netguard-client killswitch apply` and `PreDown = netguard-client killswitch remove` added to the rendered config. A **deliberate** down removes the kill switch. An **accidental** drop (link deleted, process killed) leaves it in place, which is the whole point.
3. The endpoint in the config may be a hostname. Resolve it **before** the rules load and pin the address in the ruleset, otherwise the kill switch blocks the DNS lookup it needs.
4. Write down the boot-time race (traffic can flow before the rules load) and your answer: a systemd unit ordered `Before=network-pre.target` that loads the ruleset at boot. That unit is stretch, but document it.

**Check.** Golden-file and `nft -c` tests pass, and on a Linux client a full up, pull-the-link, down cycle behaves as described.

### Day 22: Leak test, part 1, the canary at the resolver

**Goal.** `netguard test leaks` proves that DNS reaches DNSentinel through the tunnel.

**Code sketch**

```python
async def canary_reaches_resolver(events_sock: Path, peer_ip: str, timeout: float = 3) -> bool:
    name = f"ng-leak-{secrets.token_hex(6)}.example.com"
    reader = DnsEventReader(events_sock)  # from Day 19
    async with asyncio.timeout(timeout):
        task = asyncio.create_task(reader.wait_for(qname=name, client=peer_ip))
        with contextlib.suppress(socket.gaierror):
            await asyncio.get_running_loop().getaddrinfo(name, None)  # system resolver
        return await task
```

On a real deployment the test runs on the client, but the event socket is on the server. For now, run the check on the server (or on one host). In Phase 3 the server agent provides a `GET /dns/seen?name=` endpoint, and the client test calls that instead. Leave a `TODO(phase3)` in the code.

**Check.** The canary check returns `True` with the tunnel up.

### Day 23: Leak test, part 2, sniffing the physical interface

**Goal.** Prove that no DNS leaves the physical interface, for IPv4 or IPv6.

**Steps.** While the canary lookup runs, sniff the physical interface with Scapy:

```python
from scapy.all import AsyncSniffer

DNS_BPF = "(udp or tcp) and (port 53 or port 853 or port 5353 or port 5355)"
sniffer = AsyncSniffer(iface=phys_iface, filter=DNS_BPF, store=True)
sniffer.start()
await run_canary()
leaked = sniffer.stop()
assert not leaked, f"{len(leaked)} DNS packets left {phys_iface}"
```

- Port 853 covers DoT, and 5353 and 5355 cover mDNS and LLMNR, which also leak names.
- DoH looks like ordinary HTTPS and cannot be caught this way. Write that limitation into the test's docstring and the README.
- Run the same check for IPv6 by resolving an `AAAA` canary.

**Check.** Run it on a laptop or in the namespaces: the test passes with the tunnel up and the kill switch on. With the kill switch off and the tunnel down, it **fails**, and you have to see it fail at least once.

### Day 24: Namespace leak test in CI, and the phase check (buffer day)

**Goal.** Make the phase's done condition automatic.

**Steps**
1. Add an integration test that uses the Day 15 fixture. Run the kill switch in `cli`, and in `srv` run a small stub resolver instead of a full DNSentinel build: `dnsmasq --no-daemon --listen-address=10.8.0.1 --log-queries` works, and you parse its log in place of the event socket. Run the leak test twice, first with the tunnel up, then after `ip link del wg0` in `cli`. Both must show zero packets on `veth-c` apart from UDP 51820.
2. Do one manual run with real DNSentinel, and keep the pcap from `veth-c` after the cut in `docs/evidence/phase2-cut.pcap`, with a screenshot of the empty Wireshark view.
3. Fill in the resume line in `docs/notes/resume.md`.

**Check.** The integration job is green, and the evidence pcap shows zero cleartext packets. **Phase 2 is done.**
