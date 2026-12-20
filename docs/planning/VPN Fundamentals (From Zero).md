# VPN Fundamentals: From Zero to WireGuard

This guide fills the gap the Learning Path leaves on purpose. That document assumes you already know "what a VPN is" and starts at the Noise protocol. This one starts earlier: what a tunnel actually is, how packets get into it, how the server sends them on, where the cryptography fits, and what happens, step by step, when a VPN "connects".

Read it before Day 1 of the [day-by-day plan](daily-plan/README.md). That is "Day 0", about 3 to 4 hours of reading, plus an optional 2 to 3 hours for the toy tunnel in section 13. All of it assumes you know IP addresses, TCP and UDP, and basic public-key cryptography.

---

## 1. The problem a VPN solves

You are on café Wi-Fi and open a website. Your packet goes:

```
your laptop ──Wi-Fi──► café router ──► café's ISP ──► internet ──► website
```

Everyone on that path can see, and someone on the café network can even **change**:
- **who you talk to**: the destination IP, and DNS lookups that are usually in cleartext;
- **what you say**, for anything that is not HTTPS;
- **metadata**: timing, sizes, which apps you use.

Someone on the same Wi-Fi can also put themselves *into* the path (ARP spoofing, a rogue DHCP server and so on). That is the man-in-the-middle problem NetGuard's detector looks for.

A VPN changes the path to this:

```
your laptop ══encrypted══► VPN server ──► internet ──► website
             (café, ISP and attacker see only this)
```

Everyone between you and the VPN server sees **one encrypted UDP stream to one address** and nothing else. The website sees the **VPN server's** address, not yours.

**The catch.** You have not removed trust, only moved it. The VPN server now sees everything the café used to see. That is a big reason to run your own: in NetGuard, the server is yours.

---

## 2. What a "tunnel" actually is: a packet inside a packet

A tunnel is **encapsulation**: you take a complete IP packet and carry it as the *payload* of another packet.

```
Original packet (what your app sends):
┌──────────────────────────┬─────────────────────────────┐
│ IP  src 10.8.0.2         │ TCP :443  "GET / HTTP/1.1…" │
│     dst 192.0.2.80 (web) │                             │
└──────────────────────────┴─────────────────────────────┘

After the VPN wraps it:
┌─────────────────────────┬──────────┬────────────┬─────────────────────────────────┬──────┐
│ IP  src 192.168.1.50    │ UDP      │ WireGuard  │ ENCRYPTED( the whole original   │ auth │
│     dst 198.51.100.10   │ → 51820  │ header     │            packet above )       │ tag  │
│     (laptop → server)   │          │            │                                 │      │
└─────────────────────────┴──────────┴────────────┴─────────────────────────────────┴──────┘
  outer header: the internet routes on this       inner packet: nobody on the path can read it
```

The two headers have different jobs:
- The **outer header** gets the packet from you to the VPN server across the real internet. Its addresses are real and public (or behind NAT).
- The **inner packet** is your actual traffic. Its addresses belong to the **tunnel network** (`10.8.0.0/24` in NetGuard), which exists only inside the tunnel.

When the server receives it, it removes the outer header, decrypts the payload, and finds an ordinary IP packet from `10.8.0.2` to the website. From there it is just routing.

**Unencrypted tunnels exist too.** GRE, IP-in-IP and VXLAN only encapsulate. A VPN is a tunnel *plus* cryptography. Section 13 builds both, so you can see the difference in tcpdump.

---

## 3. How packets get *into* the tunnel: the virtual interface

Your apps do not know a VPN exists. Your browser just calls `connect()`. So how does the VPN software get hold of the browser's packets?

It creates a **virtual network interface**. To the operating system it looks like a network card, but there is no hardware behind it.

| Type | Carries | Used by |
| --- | --- | --- |
| **TUN** | Layer 3: whole **IP packets** | WireGuard, OpenVPN (usually), most VPNs |
| **TAP** | Layer 2: whole **Ethernet frames** (with MACs, so ARP and broadcasts work) | Bridged VPNs, VM networking |

With a TUN device:
1. The kernel decides (from the routing table, section 4) that a packet should leave through `tun0`.
2. Instead of handing it to a driver, the kernel lets a **program** read it: the VPN program calls `read()` on `/dev/net/tun` and gets the raw IP packet.
3. The program encrypts it and sends it with a normal UDP socket to the server, so it leaves through the real interface (`wlan0` or `eth0`).
4. Going the other way, the program receives UDP, decrypts it and calls `write()` on the TUN device. The kernel treats the result as if a packet had just *arrived* on `tun0`, and delivers it to the browser.

That is the whole trick, and you write it yourself in section 13.

**Kernel compared with userspace.** OpenVPN and `wireguard-go` do steps 2 to 4 in a userspace program, so every packet crosses between the kernel and the program twice. The Linux kernel's WireGuard **does it inside the kernel**: `wg0` is a real kernel interface that encrypts by itself, with no program reading packets. That is a large part of why it is fast. The concept is the same either way.

---

## 4. Routing: deciding what goes into the tunnel

The **routing table** decides which interface each packet leaves through. A typical laptop has:

```
$ ip route
default via 192.168.1.1 dev wlan0            # everything else → Wi-Fi router
192.168.1.0/24 dev wlan0 scope link          # local network → directly on Wi-Fi
```

To send traffic through the VPN, you add routes that point at the tunnel interface:

```
10.8.0.0/24 dev wg0                          # tunnel network → tunnel
```

### Split tunnel and full tunnel

- **Split tunnel**: only some destinations go through the VPN, for example `10.8.0.0/24` or an office network. Everything else goes out as before.
- **Full tunnel**: **everything** goes through the VPN (`0.0.0.0/0` and `::/0`). This is what you want on café Wi-Fi, and what NetGuard uses.

### The routing loop

Full tunnel has a trap. If *everything* goes into `wg0`, that includes the **encrypted UDP packets to the VPN server**. They would be routed back into `wg0`, encrypted again, routed into `wg0` again, forever. The tunnel's own traffic must still go out through the **real** interface.

There are two classic solutions:

1. **The old way (OpenVPN and others).** Add a specific route for the server through the real gateway, then override the default route with two halves that are more specific than `0.0.0.0/0`:
   ```
   198.51.100.10/32 via 192.168.1.1 dev wlan0   # the VPN server: always the real path
   0.0.0.0/1        dev tun0                    # 0.0.0.0–127.255.255.255
   128.0.0.0/1      dev tun0                    # 128.0.0.0–255.255.255.255
   ```
   The longest prefix wins, so `/1` beats the original `/0` default, and `/32` beats everything for the server.

2. **WireGuard's way (`wg-quick`): policy routing with a firewall mark.** WireGuard marks its *own* UDP packets with a number (fwmark `51820`). Then:
   ```
   ip route add default dev wg0 table 51820          # a separate table that sends everything to wg0
   ip rule add not fwmark 51820 table 51820          # unmarked packets (your apps) use that table
   ip rule add table main suppress_prefixlength 0    # but keep local-network routes from main
   ```
   Your apps' packets are unmarked and go to `wg0`. WireGuard's own encrypted packets are marked, skip that table, and use the normal default route through `wlan0`. The loop is gone. Day 4 of the plan has you read the `wg-quick` script and find exactly these lines.

---

## 5. The server side: forwarding and NAT

The packet has arrived at the server and been decrypted:

```
src 10.8.0.2  →  dst 192.0.2.80 (the website)
```

Two things have to happen for this to work.

**1. IP forwarding.** By default Linux drops packets that are not addressed to itself. Turning on `net.ipv4.ip_forward=1` makes the server act as a **router**, passing packets from `wg0` out of `eth0`.

**2. NAT (masquerade).** `10.8.0.2` is a private address. If the packet left with that source, the website's reply would go to `10.8.0.2` somewhere on the internet, which leads nowhere. So the server **rewrites the source address** to its own public IP on the way out:

```
before NAT:  src 10.8.0.2        → dst 192.0.2.80
after NAT:   src 198.51.100.10   → dst 192.0.2.80   (conntrack remembers: port X belongs to 10.8.0.2)
```

The kernel's **connection tracking** (conntrack) remembers that mapping. When the reply comes back to `198.51.100.10`, it rewrites the destination back to `10.8.0.2` and routes the packet into `wg0`, where it is encrypted to your laptop.

In nftables (Day 20):

```nft
ip saddr 10.8.0.0/24 oifname "eth0" masquerade
```

This is also why websites see the VPN server's IP and not yours.

---

## 6. A full round trip, hop by hop

Here are the addresses at every hop. Read it slowly. If you understand this table you understand VPN routing.

Setup: laptop Wi-Fi IP `192.168.1.50`, café router public IP `203.0.113.7`, VPN server `198.51.100.10`, laptop tunnel IP `10.8.0.2`, website `192.0.2.80`.

| # | Where | Outer header | Inner packet | What happened |
| --- | --- | --- | --- | --- |
| 1 | Browser → kernel | none | `10.8.0.2 → 192.0.2.80` | The route says `wg0`. The source is `10.8.0.2` because that is `wg0`'s address |
| 2 | Leaves `wlan0` | `192.168.1.50:41000 → 198.51.100.10:51820` UDP | encrypted | WireGuard encrypted it and sent it with the fwmark through `wlan0` |
| 3 | Leaves the café router | `203.0.113.7:6000 → 198.51.100.10:51820` | encrypted | The café's NAT rewrote the **outer** source. The café sees only this |
| 4 | Server `eth0` → `wg0` | stripped | `10.8.0.2 → 192.0.2.80` | Decrypted, and the source checked against the peer's `AllowedIPs` |
| 5 | Leaves the server `eth0` | none (not tunnelled any more) | `198.51.100.10 → 192.0.2.80` | Forwarded and masqueraded |
| 6 | The reply arrives | none | `192.0.2.80 → 198.51.100.10` | conntrack maps it back to `10.8.0.2` |
| 7 | Server → laptop | `198.51.100.10:51820 → 203.0.113.7:6000` | encrypted `192.0.2.80 → 10.8.0.2` | Encrypted to the peer and sent to its **last known endpoint** |
| 8 | Laptop | stripped | `192.0.2.80 → 10.8.0.2` | Decrypted and delivered to the browser through `wg0` |

Notice that there are **two NATs**, the café's (on the outer header) and the server's (on the inner packet), and they never interfere with each other.

---

## 7. The cryptography: what a VPN tunnel needs

You already know RSA, Diffie–Hellman and TLS. Here is what a tunnel specifically needs from them:

| Property | Means | Without it |
| --- | --- | --- |
| **Confidentiality** | Nobody can read the inner packet | The café sees everything |
| **Integrity** | Nobody can change a packet unnoticed | An attacker flips bits in your traffic |
| **Authentication** | You are talking to *your* server, and it knows the packet is from *you* | Someone impersonates the server: a MITM against the VPN itself |
| **Replay protection** | An old packet sent again is rejected | Captured packets are replayed, for example "transfer ₹500" twice |
| **Forward secrecy** | Stealing a key later does not decrypt recorded traffic | Someone records today and decrypts after stealing the key next year |

Every VPN splits this into two phases, just like TLS:

1. **Handshake (asymmetric, rare).** Both sides prove who they are and agree on fresh **session keys** using Diffie–Hellman.
2. **Data phase (symmetric, every packet).** Each packet is encrypted with an AEAD cipher (ChaCha20-Poly1305 or AES-GCM) using the session key and a **counter** as the nonce. The AEAD tag gives integrity, and the counter gives replay protection: the receiver keeps a window of counters it has seen and drops repeats.

### How WireGuard does it (simplified)

- **Identity is just a key pair.** Each side has a static Curve25519 key pair. The config says "the server's public key is X" and "this peer's public key is Y". There are no certificates, usernames or certificate authorities. Possessing the private key *is* the identity.
- **The handshake is one round trip** (Noise IK pattern):
  1. **The initiator** (your laptop) makes a fresh **ephemeral** key pair. It computes DH(ephemeral, server static) and DH(own static, server static), and uses them to encrypt its static public key and a timestamp. It sends that in a 148-byte message.
  2. **The responder** (the server) checks it and makes its own ephemeral key. Together they compute DH(ephemeral, ephemeral) and DH(ephemeral, initiator static), mix in the optional pre-shared key, and reply with a 92-byte message.
  3. Both sides feed all of those DH results through a hash and KDF chain (BLAKE2s and HKDF) to get **two session keys**, one for each direction.
- **Forward secrecy** comes from the ephemeral-ephemeral DH. The ephemeral keys are thrown away, so the session keys cannot be recomputed later even with the static keys.
- **Rekeying.** A new handshake happens about every **2 minutes** while traffic flows, so a session key only ever covers a short window.
- **Silence.** The server **never answers** a packet that does not prove knowledge of its public key. A port scan sees nothing at all. Under a flood it sends small cookie replies (MAC1 and MAC2) instead of doing expensive DH.
- **No negotiation.** There is exactly one cipher suite, so there is no "downgrade to weak crypto" attack, the kind of attack that has hurt TLS and IPsec.

Compare this with TLS: TLS authenticates the server with a certificate chain and usually authenticates the client with a password *inside* the tunnel. WireGuard authenticates **both** sides with raw public keys that you configure in advance, like SSH `authorized_keys` in both directions.

### Cryptokey routing: WireGuard's core idea

In WireGuard, **routing and access control are the same table**. Each peer has `AllowedIPs`:

- **Sending:** "which peer owns the destination IP?" decides which key to encrypt with and where to send the packet.
- **Receiving:** after decrypting, the packet is accepted only if its **inner source IP** is in *that* peer's `AllowedIPs`. So peer A cannot send packets pretending to be peer B. You break this on purpose on Day 3.

---

## 8. MTU: why 1420

Ethernet carries at most 1500 bytes per packet (the MTU). Encapsulation adds outer headers:

```
outer IPv6 header 40 (IPv4: 20) + UDP 8 + WireGuard header 16 + auth tag 16 = 80 bytes (IPv4: 60)
1500 − 80 = 1420   ← so wg0's MTU is 1420, which is safe for both IPv4 and IPv6 outer headers
```

If an inner packet is too big after wrapping, it has to be fragmented or dropped. Many networks block the ICMP messages that would report the problem, so you get the classic symptom: **"small pages load, big ones hang."** The fix on the server is **MSS clamping**: rewrite the TCP handshake's maximum segment size so TCP never sends segments that are too big (Day 20).

---

## 9. NAT traversal, roaming and keepalive

- **Roaming.** WireGuard updates a peer's endpoint to the **source address of the last authenticated packet**. When your phone switches from Wi-Fi to 4G, its next packet comes from a new IP, the server notices and replies there. The tunnel survives with no reconnect.
- **NAT timeouts.** The café router forgets idle UDP mappings, often after 30 to 120 seconds. After that the server cannot reach you until you send something. `PersistentKeepalive = 25` sends a tiny packet every 25 seconds to keep the mapping open. Clients behind NAT need it, and the server does not.
- **UDP, not TCP.** Tunnelling TCP inside TCP causes "TCP meltdown": both layers retransmit on loss and make each other worse. WireGuard only uses UDP. OpenVPN *can* run over TCP, and suffers for it.

---

## 10. DNS, leaks and kill switches

**DNS is the usual leak.** The tunnel can carry every packet perfectly and you can still leak, because:

- Your OS may keep using the **DHCP-provided DNS server** (the café's) and send the query outside the tunnel, or to the café's resolver through the tunnel, which still tells the café what you look up.
- **IPv6.** If the tunnel only covers IPv4 and the café network gives you IPv6, everything that prefers IPv6 bypasses the tunnel completely.
- Browsers with their own **DNS-over-HTTPS** settings ignore the system resolver.

That is why NetGuard sets `DNS = 10.8.0.1` (DNSentinel, reachable *only* inside the tunnel), puts `::/0` in `AllowedIPs`, and *tests* for leaks (Days 22 and 23).

**Kill switch.** If the tunnel drops (the server is unreachable or the process dies), the routes may fall back to `wlan0` and traffic flows in cleartext without you noticing. A kill switch is a **firewall** rule set, not a route:

```
default policy: DROP everything outbound
allow: loopback
allow: anything out through wg0
allow: UDP to <server IP>:51820 out through the real interface (the tunnel itself)
allow: DHCP (so you can join the network at all)
```

Now if `wg0` disappears, nothing matches, and everything is dropped. No tunnel means no traffic, which is the safe failure. You write one by hand on Day 17.

---

## 11. What "connecting" actually does, step by step

When you run `wg-quick up wg0` (or tap "connect" in the app), this is everything that happens, mapped to the config file:

```ini
[Interface]
PrivateKey = <laptop's private key>     # 1. the identity
Address    = 10.8.0.2/32                # 3. the tunnel address
DNS        = 10.8.0.1                   # 6. DNS inside the tunnel
MTU        = 1420                       # 3.

[Peer]
PublicKey  = <server's public key>      # 2. who we trust
Endpoint   = 198.51.100.10:51820        # 2. where to send the encrypted UDP
AllowedIPs = 0.0.0.0/0, ::/0            # 2 and 4. what is routed to and accepted from this peer
PersistentKeepalive = 25                # 2. keep the NAT mapping open
```

1. `ip link add wg0 type wireguard`: create the virtual interface.
2. `wg setconf wg0 ...`: load the private key and the peer (public key, endpoint, AllowedIPs, keepalive).
3. `ip address add 10.8.0.2/32 dev wg0`, `ip link set mtu 1420 up dev wg0`: give it an address and bring it up.
4. Routes: for `0.0.0.0/0`, the fwmark plus policy-routing setup from section 4.
5. A few firewall rules that stop packets *claiming* to come from the tunnel address from arriving on other interfaces.
6. DNS: tell the system resolver (`resolvconf` or `systemd-resolved`) to use `10.8.0.1`.
7. **No handshake has happened yet.** The first packet your apps send makes WireGuard start one. A tunnel that is "up" but has never had a handshake is normal until traffic flows.

On the **server**, the equivalent is: interface, key, `ListenPort = 51820`, one `[Peer]` block per device with its `AllowedIPs = 10.8.0.X/32`, IP forwarding on, and the NAT and firewall rules. NetGuard's Phase 1 peer manager **automates all of the server side** and generates the client config above.

---

## 12. Other VPN types (so you can compare in an interview)

| | WireGuard | IPsec (IKEv2) | OpenVPN | "SSL VPN" (vendor appliances) | Mesh (Tailscale, ZeroTier) |
| --- | --- | --- | --- | --- | --- |
| Handshake | Noise IK, 1 round trip | IKEv2 (several round trips, negotiated) | TLS control channel | TLS or DTLS | WireGuard underneath (Tailscale) |
| Data packets | UDP | ESP (IP protocol 50), or UDP 4500 through NAT | UDP or TCP, in userspace | TLS or DTLS | WireGuard |
| Identity | Raw public keys | Certificates, PSK, EAP | Certificates and usernames | Usernames, SSO, certificates | SSO plus keys from a coordination server |
| Cipher choice | One fixed suite | Negotiated (and so misconfigurable) | Negotiated | Negotiated | Fixed |
| Code size | About 4k lines (kernel) | Very large | About 100k lines plus OpenSSL | Proprietary | — |
| Strength | Simple, fast, auditable, formally verified | Built into every OS, enterprise standard | Flexible, passes through TCP 443 firewalls | Browser-friendly, enterprise features | No central server for data, NAT traversal |
| Weakness | No built-in user management, so *you* build it (that is NetGuard Phase 1) | Complex, many past configuration CVEs | Slow, TCP meltdown when run over TCP | A frequent source of serious CVEs | Depends on a coordination service |

**Site-to-site compared with remote access.** Site-to-site joins two *networks*, such as two offices with routers tunnelling to each other. Remote access joins one *device* to a network or to the internet, which is NetGuard's case.

---

## 13. Hands-on: build a toy tunnel (optional, 2 to 3 hours)

You will never ship this. It exists so you *see* sections 2, 3 and 7 working. Use the two namespaces from Day 2 (`scripts/lab/manual-tunnel.sh`, but stop before the WireGuard part, so you only have the veth pair `192.168.50.1` ↔ `192.168.50.2`).

### Version 1: a plain tunnel (encapsulation only)

`scripts/lab/toytun.py`:

```python
#!/usr/bin/env python3
"""Toy L3 tunnel: TUN device <-> UDP. For learning only. Not secure."""

import argparse, fcntl, os, selectors, socket, struct

TUNSETIFF, IFF_TUN, IFF_NO_PI = 0x400454CA, 0x0001, 0x1000


def open_tun(name: str) -> int:
    fd = os.open("/dev/net/tun", os.O_RDWR)
    fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH", name.encode(), IFF_TUN | IFF_NO_PI))
    return fd  # read() gives raw IP packets, write() injects them


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--listen", required=True)  # 192.168.50.1:7000
    p.add_argument("--peer", required=True)  # 192.168.50.2:7000
    a = p.parse_args()
    lhost, lport = a.listen.split(":")
    phost, pport = a.peer.split(":")
    peer = (phost, int(pport))

    tun = open_tun("toy0")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((lhost, int(lport)))

    sel = selectors.DefaultSelector()
    sel.register(tun, selectors.EVENT_READ, "tun")
    sel.register(sock, selectors.EVENT_READ, "sock")
    while True:
        for key, _ in sel.select():
            if key.data == "tun":  # app -> kernel -> toy0 -> us: wrap and send
                packet = os.read(tun, 2048)
                sock.sendto(packet, peer)
            else:  # network -> us: unwrap and inject
                packet, _ = sock.recvfrom(2048)
                os.write(tun, packet)


if __name__ == "__main__":
    main()
```

Run it (in three terminals):

```bash
# terminal 1: server side
sudo ip netns exec ng-srv python3 scripts/lab/toytun.py --listen 192.168.50.1:7000 --peer 192.168.50.2:7000
# terminal 2: client side
sudo ip netns exec ng-cli python3 scripts/lab/toytun.py --listen 192.168.50.2:7000 --peer 192.168.50.1:7000
# terminal 3: give the tunnel addresses (the device exists once the script runs)
sudo ip -n ng-srv addr add 10.9.0.1/24 dev toy0 && sudo ip -n ng-srv link set toy0 up mtu 1400
sudo ip -n ng-cli addr add 10.9.0.2/24 dev toy0 && sudo ip -n ng-cli link set toy0 up mtu 1400
sudo ip netns exec ng-cli ping -c 3 10.9.0.1          # it works: you built a tunnel
sudo ip netns exec ng-srv tcpdump -ni veth-s -X udp port 7000
```

In tcpdump, look inside the UDP payload: **you can read the inner ICMP packet**, including `10.9.0.2 → 10.9.0.1`. That is encapsulation without encryption, which is what GRE does.

### Version 2: add encryption, integrity and replay protection

Replace the two forwarding lines with:

```python
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.exceptions import InvalidTag

KEY = bytes.fromhex(open("/tmp/toy.key").read().strip())  # 32 bytes, same file on both sides
aead = ChaCha20Poly1305(KEY)
send_ctr, last_seen = 0, -1

# sending: a counter as the nonce, a 16-byte tag appended by the AEAD
send_ctr += 1
nonce = send_ctr.to_bytes(12, "little")
sock.sendto(send_ctr.to_bytes(8, "little") + aead.encrypt(nonce, packet, None), peer)

# receiving
ctr = int.from_bytes(data[:8], "little")
if ctr <= last_seen:
    continue  # replay, so drop it (WireGuard uses a sliding window)
try:
    packet = aead.decrypt(ctr.to_bytes(12, "little"), data[8:], None)
except InvalidTag:
    continue  # tampered or wrong key, so drop it silently
last_seen = ctr
os.write(tun, packet)
```

Create the key with `python3 -c "import os;print(os.urandom(32).hex())" > /tmp/toy.key`, then:

1. tcpdump again: the payload is now random bytes. **Confidentiality.**
2. Use Scapy to send a captured packet again. It is dropped. **Replay protection.**
3. Flip one byte of a packet in flight (or send random bytes to the port). `InvalidTag`, dropped. **Integrity.**

### What your toy still lacks, which is exactly what WireGuard adds

- **No handshake.** Both sides share one fixed key forever. Steal `/tmp/toy.key` and every recorded packet decrypts, so there is **no forward secrecy**. WireGuard does an ephemeral DH and rekeys every 2 minutes.
- **No authentication of who you are**, only "knows the key". WireGuard binds each session to a static public key.
- **The counter resets when the program restarts**, so the receiver drops everything (or, if you reset the receiver too, nonces get reused, which is catastrophic for ChaCha20). WireGuard's handshake creates fresh keys each session so counters can start again safely.
- **No roaming, keepalive, cookies or multiple peers**, and no cryptokey routing.

Write these down in `docs/notes/00-toy-tunnel.md`. On Day 1 you will read the WireGuard paper and see each one solved.

---

## 14. What a VPN does *not* protect

Knowing this is what makes your threat model credible:

- **The VPN server sees everything** the café used to see. In NetGuard you control it, which is the point.
- **HTTPS still matters.** After the server, traffic travels in the clear on the internet, unless it is HTTPS.
- **A compromised device** is compromised inside the tunnel as well.
- **Tracking**: cookies, browser fingerprinting and logged-in accounts identify you whatever your IP is.
- **The moment before the tunnel is up**: joining Wi-Fi, captive portals and boot-time traffic, unless a kill switch is loaded early (the boot-time race in Phase 2).
- **Attacks on the local network itself**: ARP spoofing, rogue DHCP and so on. A VPN that is *off* or *starting* cannot help. **This is the gap NetGuard's detector and controller fill**: they notice the attack and bring the tunnel up.

---

## 15. Glossary

| Term | Meaning |
| --- | --- |
| Encapsulation | Carrying a packet as the payload of another packet |
| TUN / TAP | Virtual interfaces that hand IP packets (TUN) or Ethernet frames (TAP) to a program |
| Endpoint | The real IP and port where a peer's encrypted packets go |
| AllowedIPs | WireGuard's per-peer list: what to route to the peer and what source IPs to accept from it |
| Full / split tunnel | Everything goes through the VPN, or only some destinations |
| Policy routing | Choosing a routing *table* by rules (source, fwmark), not just by destination |
| fwmark | A number the kernel attaches to a packet, matched by `ip rule` and nftables |
| IP forwarding | Letting a host route packets that are not addressed to it |
| NAT / masquerade | Rewriting the source address to the router's own address on the way out |
| conntrack | The kernel's table of connections, which NAT and stateful firewalls need |
| MTU / MSS clamping | The maximum packet size / rewriting TCP's segment size to fit inside the tunnel |
| AEAD | Encryption that also authenticates (ChaCha20-Poly1305, AES-GCM) |
| Forward secrecy | Old sessions stay safe if long-term keys are stolen later |
| Handshake initiation / response | WireGuard's 148-byte and 92-byte key-exchange messages |
| Keepalive | A small periodic packet that keeps NAT mappings open |
| Kill switch | Firewall rules that block all traffic outside the tunnel |
| DNS leak | DNS queries escaping the tunnel or going to an untrusted resolver |

---

## 16. Where to read more

In this order:

1. **Julia Evans' networking zines** (wizardzines.com), for a fast and friendly refresher on routing, packets and tcpdump.
2. **Kurose and Ross, *Computer Networking: A Top-Down Approach***, the chapter on network security (IPsec and VPNs). This is the textbook view.
3. **Linux kernel docs, "Universal TUN/TAP device driver"** (`Documentation/networking/tuntap.rst`, also on kernel.org). The C equivalent of section 13.
4. **Avery Pennarun, "How Tailscale works"** and **"How NAT traversal works"** on the Tailscale blog. They are excellent on what happens around WireGuard.
5. **The `wg-quick` script itself.** Read it after this guide (Day 4).
6. **The WireGuard whitepaper**, then the Learning Path from Phase 0. Sections 7 to 9 here are the simplified version of what the paper says exactly.

**You are ready for Day 1 when you can**, without notes: draw the packet-in-packet picture with real addresses, explain why full tunnel needs the fwmark trick, say what NAT does on the server and why, name the five cryptographic properties and which part of WireGuard provides each one, and explain why DNS can leak even when the tunnel works.
