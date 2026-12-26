# Resume lines

Only measured, built and tested claims. Fill in the numbers as each phase finishes.

## Phase 1: VPN core (done 2026-12-23)

Built a WireGuard VPN service with automated peer lifecycle (key generation, address allocation,
QR provisioning, live revocation), deployed on AWS EC2 with Docker, and verified by namespace-based
integration tests against the kernel WireGuard module (including zero packet loss for existing peers
during live peer changes).

Measured so far:
- Integration suite: 6 tests on real kernel WireGuard, passing in a throwaway privileged container (`make test-integration-docker`). The CI job exists; a green run on GitHub is _not yet confirmed_.
- Real device (2026-12-23, reported by Dhruv): a phone joined the EC2 server by QR code and browsed through it.
- Revocation cut-off time on the real deployment: _to measure_ (time from `peer revoke` to the phone losing access).

## Phase 2: DNS and kill switch (in progress)

Draft line (finish when Phase 2 is done): integrated a custom C++ recursive resolver (DNSentinel) as the
VPN's DNS, serving tunnel peers only, with every query attributed to the device that sent it.

Measured so far:
- Real device (2026-12-26, reported by Dhruv): on the EC2 deployment (`deploy/server/compose.yaml`), the
  phone used DNSentinel at `10.8.0.1` through the tunnel, and `netguard dns watch` showed its queries
  under the peer name `phone`.
- Throwaway containers (2026-12-23): a WireGuard client resolved through the tunnel, `dns watch` tagged
  each query with its peer, and DNSentinel recovered after a `vpn` container restart.
- Not measured yet: DNS latency through the tunnel on EC2, leak-test results (Days 22–24).
