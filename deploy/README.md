# Deploying the NetGuard VPN server

An EC2 instance (or a Pi) running the VPN server with DNSentinel as its resolver, and a phone that joins it by QR code.

The server needs a Linux kernel with WireGuard (any current Ubuntu, Raspberry Pi OS, EC2) and root, because it creates network interfaces. Run every `netguard` command on the server as root, since they share one state directory.

## Option A: Docker Compose (EC2), VPN and DNSentinel

[`server/compose.yaml`](server/compose.yaml) runs two containers. `vpn` is the WireGuard server. `dns` is DNSentinel, sharing `vpn`'s network namespace so it can listen on the tunnel address `10.8.0.1:53`. No port 53 is published: only peers inside the tunnel reach the resolver, and it refuses every other source. DNSentinel's config is rendered from `server.json` at start-up into its own volume, so the `dns` container never sees `server.key`.

1. **Launch** an Ubuntu 24.04 instance. In its security group, allow **UDP 51820** from anywhere, and SSH only from your own IP. DNSentinel is C++: on a 1 GB `t3.micro`, add 2 GB of swap before the first build, or it may run out of memory.
2. **Install Docker and build** both images:
   ```bash
   sudo apt update && sudo apt install -y docker.io docker-compose-v2 git
   git clone <your NetGuard repo> && cd NetGuard/deploy/server
   sudo docker compose build
   ```
3. **Initialise** with the instance's **public** IP (or a DNS name pointing at it). Client configs get `DNS = 10.8.0.1`:
   ```bash
   sudo docker compose run --rm vpn server init --endpoint <PUBLIC_IP>:51820
   ```
4. **Start** both. `server up` applies NetGuard's [firewall](#the-firewall) with NAT out of the container's `eth0` (`--wan eth0`); set `NETGUARD_UP_ARGS` to change the options.
   ```bash
   sudo docker compose up -d
   sudo docker compose ps                   # vpn healthy, dns up
   sudo docker compose logs dns             # "listening on udp 10.8.0.1:53, tcp 10.8.0.1:53 ..."
   sudo docker compose exec vpn netguard dns ping
   ```
5. **Add the phone** and scan the QR code in the WireGuard app (*+ → Scan from QR code*):
   ```bash
   sudo docker compose exec vpn netguard peer add phone
   ```
6. **Watch its DNS queries**, each named by the peer that sent it:
   ```bash
   sudo docker compose exec vpn netguard dns watch
   # 20:43:18  phone  A  example.com  NOERROR  238ms  dga=0.00
   ```

### Moving a Phase 1 server to Compose

The compose file uses the same `netguard-state` volume as the Phase 1 `docker run`, so the server key and peers carry over.

```bash
sudo docker rm -f netguard                         # the Phase 1 container
cd NetGuard && git pull && cd deploy/server && sudo docker compose build
# Phase 1 wrote "client_dns": ["1.1.1.1"] into server.json. Clear it, so new peers get 10.8.0.1:
sudo docker compose run --rm -T --entrypoint python vpn -c 'import json, pathlib; p = pathlib.Path("/var/lib/netguard/server.json"); d = json.loads(p.read_text()); d["client_dns"] = []; p.write_text(json.dumps(d, indent=2) + "\n")'
sudo docker compose up -d
```

Configs already on devices keep `DNS = 1.1.1.1`. On the phone, edit the tunnel in the WireGuard app and set DNS to `10.8.0.1` (the keys do not change).

## Option A without DNSentinel: plain `docker run`

The Phase 1 way, with no resolver. Pass `--dns 1.1.1.1` to `server init`, because the default `10.8.0.1` has nothing answering on it here.

1. **Launch** an Ubuntu 24.04 `t3.micro`. In its security group, allow **UDP 51820** from anywhere, and SSH only from your own IP.
2. **Install Docker and build the image** on the instance:
   ```bash
   sudo apt update && sudo apt install -y docker.io git
   git clone <your NetGuard repo> && cd NetGuard
   sudo docker build -f deploy/docker/Dockerfile.server -t netguard-server .
   ```
3. **Initialise** with the instance's **public** IP (or a DNS name pointing at it):
   ```bash
   sudo docker run --rm -v netguard-state:/var/lib/netguard netguard-server \
       server init --endpoint <PUBLIC_IP>:51820 --dns 1.1.1.1
   ```
4. **Start** the server. Use `--sysctl` for forwarding, because `--forward` cannot write `/proc/sys` inside a container. NAT goes out of the container's `eth0`:
   ```bash
   sudo docker run -d --name netguard --restart unless-stopped \
       --cap-add NET_ADMIN --sysctl net.ipv4.ip_forward=1 \
       -p 51820:51820/udp -v netguard-state:/var/lib/netguard \
       -e NETGUARD_UP_ARGS="--wan eth0" netguard-server
   sudo docker logs netguard        # "wg0 is up: 10.8.0.1/24, UDP 51820, ..."
   ```
5. **Add the phone** and scan the QR code in the WireGuard app (*+ → Scan from QR code*):
   ```bash
   sudo docker exec -it netguard netguard peer add phone
   ```

## Option B: systemd (Raspberry Pi or a plain VM)

```bash
sudo python3 -m venv /opt/netguard/.venv
sudo /opt/netguard/.venv/bin/pip install /path/to/NetGuard
sudo /opt/netguard/.venv/bin/netguard server init --endpoint <PUBLIC_IP_OR_DNS>:51820 --dns 1.1.1.1
sudo mkdir -p /etc/netguard
echo 'NETGUARD_UP_ARGS=--forward --wan eth0' | sudo tee /etc/netguard/server.env
sudo cp deploy/systemd/netguard-server.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now netguard-server
sudo /opt/netguard/.venv/bin/netguard peer add phone
```

Option B does not run DNSentinel yet, hence `--dns 1.1.1.1`. To add it, build `dns/` (see its README), write its config with `netguard dns config --out /etc/netguard/dnsentinel.yaml`, and run it from `dns/` after `wg0` is up.

Replace `eth0` with the real WAN interface (`ip route get 1.1.1.1` shows it; on EC2 it is often `ens5`). On a Pi at home, also forward UDP 51820 on your router.

## The firewall

`server up` applies one nftables table, `inet netguard_wg0`, and `server down` removes it. To see exactly what it applies, without applying anything: `netguard server firewall --wan eth0`.

| Rule | Why |
| --- | --- |
| Peers reach only DNS (UDP/TCP 53) and ping on `10.8.0.1` | Peers cannot reach SSH, metrics or anything else on the server through the tunnel |
| Peers cannot reach each other (`--allow-peer-to-peer` to change) | A stolen phone config does not expose your laptop |
| Peers' IPv4 goes out of `--wan`, masqueraded; their IPv6 is dropped | Clients send `::/0` into the tunnel, so there is no IPv6 through the VPN, and no IPv6 leak either |
| A `10.8.0.0/24` source on any interface but `wg0` is dropped | Spoofed tunnel addresses (what `rp_filter` would do, but it works inside a container too) |
| TCP MSS clamped to the route MTU, both ways | Large downloads do not stall on the 1420-byte tunnel MTU |
| From outside, the server accepts only WireGuard, SSH (`--ssh-port`, default 22, `0` for none), ICMP and DHCP | Everything else to the server is dropped |
| Forwarding that does not touch `wg0` is left alone | Docker, LXD or anything else forwarding on the same host keeps working |

**On a host install (Option B), check the SSH port before the first `server up`.** The input policy is drop: if SSH listens on another port, pass `--ssh-port PORT`, or you lock yourself out. On a host that serves other things, use `--no-filter-input`: the server is then left open as before, and peers are still fenced in. In Docker (Option A), all of this applies inside the `vpn` container's network namespace only, never to the instance itself.

## Phase 2 check (Day 20)

| Step | Expected |
| --- | --- |
| Browse on the phone | Still works (NAT and MSS clamping) |
| Add a second peer (`peer add laptop`), connect it, and `ping 10.8.0.2` (the phone) | No reply: peers are isolated |
| From the laptop peer, `ssh 10.8.0.1` | Times out: SSH is not reachable through the tunnel |
| `sudo docker compose exec vpn nft list table inet netguard_wg0` | The ruleset, with `counter drop` counting what it stopped |

## Phase 2 check (Day 19)

| Step | Expected |
| --- | --- |
| `sudo docker compose exec vpn netguard dns watch`, then browse on the phone | Each query shows up with `phone` in the second column |
| `dig @10.8.0.1 example.com` from a laptop peer | An answer; from the instance itself or the internet, no answer |

## Phase 1 check (Day 16)

| Step | Expected |
| --- | --- |
| Phone connects (switch it to mobile data, so it really comes in from outside) | `netguard peer list` shows `phone` with a recent handshake |
| Open whatismyip.com on the phone | It shows the **server's** public IP |
| `netguard peer revoke phone --yes` | Browsing on the phone stops within seconds |
| `docker logs netguard` or `journalctl -u netguard-server` | `handshake` up and down lines for the phone |

Write the results in `docs/notes/resume.md` and tick Day 16 in `docs/planning/daily-plan/PROGRESS.md`.

## Notes

- **Hosts that run Docker** set the iptables `FORWARD` policy to `DROP`, which also blocks tunnel traffic on a systemd install. Use a host without Docker for Option B, or allow `wg0` forwarding in `DOCKER-USER`.
- **Client DNS** defaults to DNSentinel at the server's tunnel address (`10.8.0.1`). Use `server init --dns IP` (repeatable) to point clients somewhere else.
- **If the `vpn` container restarts**, Compose restarts `dns` with it (`depends_on: restart: true`), because a new `vpn` container has a new network namespace. If DNS stops answering after a crash, run `sudo docker compose up -d` again.
- **Back up `/var/lib/netguard`** (or the `netguard-state` volume). It holds the server key: if you lose it, every client config stops working.
