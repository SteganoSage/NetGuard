# Deploying the NetGuard VPN server

Phase 1 runbook: an EC2 instance (or a Pi) running the VPN server, and a phone that joins it by QR code.

The server needs a Linux kernel with WireGuard (any current Ubuntu, Raspberry Pi OS, EC2) and root, because it creates network interfaces. Run every `netguard` command on the server as root, since they share one state directory.

## Option A: Docker (EC2)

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
       server init --endpoint <PUBLIC_IP>:51820
   ```
4. **Start** the server. Use `--sysctl` for forwarding, because `--forward` cannot write `/proc/sys` inside a container. Masquerade out of the container's `eth0`:
   ```bash
   sudo docker run -d --name netguard --restart unless-stopped \
       --cap-add NET_ADMIN --sysctl net.ipv4.ip_forward=1 \
       -p 51820:51820/udp -v netguard-state:/var/lib/netguard \
       -e NETGUARD_UP_ARGS="--masquerade eth0" netguard-server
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
sudo /opt/netguard/.venv/bin/netguard server init --endpoint <PUBLIC_IP_OR_DNS>:51820
sudo mkdir -p /etc/netguard
echo 'NETGUARD_UP_ARGS=--forward --masquerade eth0' | sudo tee /etc/netguard/server.env
sudo cp deploy/systemd/netguard-server.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now netguard-server
sudo /opt/netguard/.venv/bin/netguard peer add phone
```

Replace `eth0` with the real WAN interface (`ip route get 1.1.1.1` shows it; on EC2 it is often `ens5`). On a Pi at home, also forward UDP 51820 on your router.

## Phase 1 check (Day 16)

| Step | Expected |
| --- | --- |
| Phone connects (switch it to mobile data, so it really comes in from outside) | `netguard peer list` shows `phone` with a recent handshake |
| Open whatismyip.com on the phone | It shows the **server's** public IP |
| `netguard peer revoke phone --yes` | Browsing on the phone stops within seconds |
| `docker logs netguard` or `journalctl -u netguard-server` | `handshake` up and down lines for the phone |

Write the results in `docs/notes/resume.md` and tick Day 16 in `docs/planning/daily-plan/PROGRESS.md`.

## Notes

- **The NAT is temporary.** `--masquerade` adds one masquerade rule and nothing else. Phase 2 replaces it with the full ruleset: forward policy, peer isolation, MSS clamping, and closing IPv6.
- **Hosts that run Docker** set the iptables `FORWARD` policy to `DROP`, which also blocks tunnel traffic on a systemd install. Use a host without Docker for Option B, or allow `wg0` forwarding in `DOCKER-USER`.
- **Client DNS** is `1.1.1.1` until Phase 2, when it becomes DNSentinel at `10.8.0.1`.
- **Back up `/var/lib/netguard`** (or the `netguard-state` volume). It holds the server key: if you lose it, every client config stops working.
