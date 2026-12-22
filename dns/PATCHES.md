# Patches to the vendored DNSentinel

This is the only NetGuard-owned file under `dns/`. Everything else is DNSentinel, vendored with `git subtree`. Never edit it here: change it upstream, then pull it in.

## Upstream

| | |
| --- | --- |
| Repository | `git@github.com:SteganoSage/DNSentinal.git` (git remote `dnsentinel`) |
| Branch vendored | `dns-tunneling`, which holds DNSentinel's complete code |
| Vendored at | `8ec622e` (2026-12-23), squashed into NetGuard commit `26734f2` |
| Not merged | `pranav` (`16fed6d`): an earlier tunnel detector that `dns-tunneling` replaced; the two conflict. `dashboard-development` (`3338e2a`): the demo dashboard, brought into NetGuard's `dashboard/` in Phase 5 instead |

## How to change DNSentinel

1. In the DNSentinel repo, create the `netguard` branch from `dns-tunneling` once (when the first patch is needed, in Phase 4), and commit the change there with its tests.
2. In NetGuard, switch the subtree to that branch and pull:
   ```bash
   git subtree pull --prefix=dns dnsentinel netguard --squash
   ```
3. Add a row below.

## Patches

| Patch | Reason | Upstream commit | Date |
| --- | --- | --- | --- |
| *(none yet)* | Planned: `--envelope` for `analyzer.live` (Python) and the `set_mode` command (C++), both in Phase 4 | | |
