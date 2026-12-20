# NetGuard: Day-by-Day Working Plan

This is the working version of [NetGuard Phase-wise Implementation Plan](../NetGuard%20Phase-wise%20Implementation%20Plan.md). It uses the same phases and the same "done when" criteria, and it breaks each phase into work sessions ("days"). Every day says what to build, how to build it and how you know it is finished. The theory to study comes from [NetGuard Learning Path](../NetGuard%20Learning%20Path%20(Theory%20and%20Resources).md), and the study sessions are placed just before the code that needs them.

## How the plan is counted

- **One "day" is one work session of 2 to 2.5 hours.** There are four days per week, which comes to 8 to 10 hours.
- **Days are numbered from 1 to 88** and do not move. If a day overruns, push the rest back and do not skip ahead. Each phase ends with a buffer day, and you should use it.
- **Study is included.** The phase plan's 19 weeks count build time only. With the Learning Path's study hours added in, the core project (Phases 0 to 6) takes 20 weeks, and the optional honeypot adds 2 more.

| Phase | File | Weeks | Days | Calendar (starting Mon 14 Dec 2026) |
| --- | --- | --- | --- | --- |
| Before Day 1 | [VPN Fundamentals (From Zero)](../VPN%20Fundamentals%20(From%20Zero).md) | 0 | Day 0 | 12 – 13 Dec (weekend) |
| 0 Skeleton | [phase-0-skeleton.md](phase-0-skeleton.md) | 1–2 | 1–8 | 14 Dec – 27 Dec |
| 1 VPN core | [phase-1-vpn-core.md](phase-1-vpn-core.md) | 3–4 | 9–16 | 28 Dec – 10 Jan |
| 2 DNS in tunnel and kill switch | [phase-2-dns-killswitch.md](phase-2-dns-killswitch.md) | 5–6 | 17–24 | 11 Jan – 24 Jan |
| 3 MITM detector | [phase-3-detector.md](phase-3-detector.md) | 7–13 | 25–52 | 25 Jan – 14 Mar |
| 4 Control loop | [phase-4-control-loop.md](phase-4-control-loop.md) | 14–15 | 53–60 | 15 Mar – 28 Mar |
| 5 Dashboard | [phase-5-dashboard.md](phase-5-dashboard.md) | 16–17 | 61–68 | 29 Mar – 11 Apr |
| 6 Attack lab, evaluation and demo | [phase-6-lab-eval.md](phase-6-lab-eval.md) | 18–20 | 69–80 | 12 Apr – 2 May |
| 7 Honeypot (optional) | [phase-7-honeypot.md](phase-7-honeypot.md) | 21–22 | 81–88 | 3 May – 16 May |

The dates assume no holidays. The weeks around Christmas and New Year will probably slip, so move the calendar and keep the day numbers.

## The shape of every day

Each day in the phase files has the same parts:

- **Goal**: one sentence.
- **Steps**: what to do, in order, with commands and file names.
- **Code sketch**: on some days only. These are short excerpts that show the shape of the code. They are not finished code, and anything they say about DNSentinel's interfaces must be checked against its source.
- **Check**: the concrete test that ends the day. If it does not pass, the day is not done.

At the end of each day:

1. Run `make check` (lint, types and unit tests) and commit with a message that names the day, for example `day 12: wg wrapper with live peer add`.
2. Write two or three sentences in `docs/notes/` on what you learned or decided. These become the README's design notes later.
3. Tick the day off in `docs/planning/daily-plan/PROGRESS.md` (create it on Day 5). Mark days you skipped, so the record stays honest.

## Weekly rhythm

| Day of the week | Use |
| --- | --- |
| Session 1 | Hardest new thing of the week (study or a new module) |
| Session 2 | Continue it, plus tests |
| Session 3 | Next module |
| Session 4 | Finish, integrate, run the week's check |
| Weekend (30 min, optional) | Re-read the notes, update PROGRESS.md, look at the next week's days |

## Changes to the phase plan

Writing the plan day by day exposed a few gaps. These are the decisions taken here, and the phase files follow them.

1. **A server agent (`netguard/agent/`).** The detector and controller run on the laptop or Pi, but DNSentinel runs on the VPN server (EC2), and its command socket is a local Unix socket. So the server needs a small agent that listens only on the tunnel address `10.8.0.1` with a token, and it does three jobs. In Phase 3 it serves the "view from EC2" for the DNS and TLS comparisons. In Phase 4 it passes `set_mode` and `add_rule` on to DNSentinel. In Phase 5 it forwards DNSentinel's alerts and query events to the laptop's event bus. Until EC2 is in use, everything can run on one host.
2. **The event schema gains `id`, `v` and a `controller` source.** `id` lets the audit log link each action to the event that caused it, and `v` is the schema version. The controller's own records (`state_changed`, `action_taken`) need a source of their own.
3. **The JSONL file is the bus.** Each publisher, whether a CLI command or a daemon, appends one line with a single `O_APPEND` write. One bus process tails the file and fans it out over the Unix socket. That way a short-lived command such as `netguard peer add` never needs a running daemon to publish.
4. **Client private keys are never stored.** `peer add` creates the client key, shows the config and QR code once, and keeps only the public key.
5. **Detectors take time as an argument.** No detector or controller logic calls `time.time()` directly. Time comes from the packet (`pkt.time`) or from an injected clock, so pcap replays and property tests behave the same every run.

## Tools chosen

These follow the phase plan. Where it left a choice open, this plan picks:

- **Python 3.12, managed with `uv`.** Dependencies go in `pyproject.toml` and the lockfile in `uv.lock`.
- **`typer`** for the CLI, **`jinja2`** for config templates, **`pydantic` v2** for events and settings, **`structlog`** for logs.
- **The `src/` layout.** The package lives at `src/netguard/`, so the phase plan's `vpn/` is `src/netguard/vpn/`.
- **One `Makefile`** as the entry point for everything (`make check`, `make test-integration`, `make lab-up` and so on), so CI and your shell run the same commands.

## Development environment (WSL2)

The work is done in Ubuntu 24.04 on WSL2. The WSL2 kernel normally includes WireGuard. Check this on Day 1:

```bash
sudo ip link add wgtest type wireguard && echo "wireguard OK" && sudo ip link del wgtest
sudo apt install -y wireguard-tools nftables tcpdump iproute2 dnsutils tshark
```

If the check fails, use a small EC2 instance or the Pi for Phases 1 and 2, as the phase plan says. Run git and all build commands **inside WSL**, not from Windows. Windows git on a `\\wsl.localhost` path fails with a "dubious ownership" error.
