# Resume lines

Only measured, built and tested claims. Fill in the numbers as each phase finishes.

## Phase 1: VPN core (done 2026-12-23)

Built a WireGuard VPN service with automated peer lifecycle (key generation, address allocation,
QR provisioning, live revocation), deployed on AWS EC2 with Docker, and verified by namespace-based
integration tests against the kernel WireGuard module (including zero packet loss for existing peers
during live peer changes).

Measured so far:
- Integration suite: 6 tests on real kernel WireGuard, run in CI and in a throwaway container.
- Revocation cut-off time on the real deployment: _to measure_ (time from `peer revoke` to the phone losing access).
