# DNSentinel event socket protocol

`stream.jsonl` next to this file was **captured from a real DNSentinel** (`dns-tunneling` @ `8ec622e`) on 2026-12-23, through `compose.yaml`'s `dns` service, while sending the commands below and making a few queries with `dig`. NetGuard's parser is tested against these lines, so it follows DNSentinel's real format, not a guess.

Sources: `dns/core/include/dnsentinel/telemetry/event_stream.h`, `dns/core/telemetry/query_event.cpp` and `dns/core/server/rule_commands.cpp`.

## The socket

- A Unix stream socket, by default `/run/dnsentinel/events.sock` (`telemetry.events.socket`), with **mode 0600**. Only the daemon's user can connect, because a reader can add rules that block names.
- Up to `max_readers` (8) readers. Each gets **every answered query** as one JSON line.
- A reader that falls `buffer_kb` (4 MB) behind loses events, then first receives `{"type":"dropped","count":N}`.
- Events and command replies come on the **same stream**, told apart by `type`.

## Message types (DNSentinel to reader)

| `type` | Fields |
| --- | --- |
| `query` | `timestamp` (UNIX seconds, float), `client` (IP, no port), `transport` (`udp`/`tcp`/`dot`/`doh`), `qname` (no trailing dot), `qtype` (`A`, `AAAA`, `TXT`, `TYPE65399`...), `rcode` (`NOERROR`, `NXDOMAIN`...), `answers`, `response_size`, `latency_us`, `action`, optional `rule`, optional `dga` (score) |
| `reply` | `op`, `ok`, then the op's fields, or `error` when `ok` is false |
| `dropped` | `count` |

`action` is one of `answer`, `block`, `cname_block`, `dynamic_rule`, `dga`, `refused`, `rate_limited`, `rejected`, `rebinding`. In DGA `monitor` mode a flagged name is still `answer`, and only its `dga` score shows it.

## Commands (reader to DNSentinel)

One JSON object per line. Each is answered with one `reply` line, in order.

| Command | Reply |
| --- | --- |
| `{"op":"ping"}` | `{"type":"reply","op":"ping","ok":true}` |
| `{"op":"add_rule","domain":D,"ttl":S,"client":"10.8.0.2/32","reason":R,"score":X,"source":SRC}` | `{"type":"reply","op":"add_rule","ok":true,"id":1,"ttl":120,"renewed":false}` |
| `{"op":"remove_rule","id":1}` | `{"type":"reply","op":"remove_rule","ok":true}` |
| `{"op":"list_rules"}` | `{"type":"reply","op":"list_rules","ok":true,"rules":[{"id","domain","client","expires_in","added","reason","score","source","hits"}]}` |
| anything else | `{"type":"reply","op":"nope","ok":false,"error":"unknown op (add_rule, remove_rule, list_rules, ping)"}` |

`client` on `add_rule` is a subnet. Leave it out (or pass `"~"`) for a rule that covers every client. There is no `set_mode` yet: that is the planned Phase 4 C++ patch.
