# Phase 5: Dashboard (Weeks 16–17, Days 61–68)

**Phase goal.** One screen shows network state, VPN peers, alerts with their evidence, and DNS activity, updating live.
**Phase done when.** Running a lab attack shows the alert, the state change and the VPN engaging in the UI without a page refresh.

You start from your own React and FastAPI dashboard on DNSentinel's `dashboard-development` branch. Most of the work is replacing `sample_data.py` with real sources.

---

## Week 16: Backend

### Day 61: Bring the dashboard in, and study SSE

**Study (about 45 minutes).** The SSE section of the HTML Living Standard (`id:`, `event:`, `retry:` and `Last-Event-ID`), and FastAPI's `StreamingResponse`.

**Steps**
1. Copy the frontend into `dashboard/` and the FastAPI backend into `src/netguard/dashboard_api/`. This is a fork into NetGuard, not a DNSentinel patch, so record its origin (branch and commit) in `dashboard/README.md`.
2. Get it running unchanged on its sample data: `uv run netguard dashboard serve`, plus `npm run dev` in `dashboard/`.
3. List every route and every place that reads `sample_data.py`. This list is the to-do list for Days 62 to 67.
4. **Exercise.** A 20-line SSE endpoint that counts upwards. Open it in the browser, kill the server, restart it, and watch the browser reconnect and send `Last-Event-ID`.

**Check.** The old dashboard runs inside NetGuard, and the to-do list is in `docs/notes/61-dashboard.md`.

### Day 62: Ingestion

**Goal.** Every source ends up in one SQLite database.

- `src/netguard/dashboard_api/ingest.py` follows `events.jsonl` (NetGuard's bus) and the alerts forwarded from DNSentinel. These arrive through the server agent (Phase 3) and are already enveloped (Phase 4). Lines are inserted into `events(rowid, id, ts, source, kind, severity, subject, detail_json)`.
- Turn on `PRAGMA journal_mode=WAL` and `synchronous=NORMAL`. Add a retention job that deletes info events after 7 days and keeps everything else for 90 days.
- **Restart safety.** Store the byte offset reached in each file, and handle files that are rotated or truncated (an inode change or a size smaller than the offset).
- The **rowid is the SSE event id**. It is ordered, which makes "send everything after N" a single query.

**Check.** Tests ingest a fixture file, restart, and check there are no duplicates. They also rotate the file and check that nothing is lost.

### Day 63: API, auth and the SSE stream

```python
@app.get("/api/stream")
async def stream(
    request: Request, last_event_id: int | None = Header(default=None)
) -> StreamingResponse:
    async def gen() -> AsyncIterator[str]:
        after = last_event_id or db.max_rowid()
        yield "retry: 3000\n\n"
        while not await request.is_disconnected():
            for row in db.events_after(after, limit=200):
                after = row.rowid
                yield f"id: {row.rowid}\nevent: {row.kind}\ndata: {row.json}\n\n"
            await asyncio.sleep(0.5)  # or wake on an asyncio.Event from the ingester

    return StreamingResponse(gen(), media_type="text/event-stream")
```

- **Routes**: `/api/state` (controller state per profile), `/api/peers`, `/api/alerts?severity=&since=`, `/api/incidents/{id}` (with its events, which is the evidence), `/api/dns/summary`.
- **Security**: bind to `127.0.0.1` only (and refuse to start on any other address unless `--i-know-what-im-doing`), require a token from `NETGUARD_DASHBOARD_TOKEN`, and compare tokens with `secrets.compare_digest`. `EventSource` cannot send headers, so the stream takes the token from an **HttpOnly cookie** set by `/api/login`, never from the URL.
- Add a strict CSP and turn CORS off. The frontend is served from the same origin.

**Check.** `httpx` tests: 401 without the token, 200 with it, and the stream resumes from `Last-Event-ID`.

### Day 64: Metrics and the peer view

- Scrape DNSentinel's Prometheus endpoint (`127.0.0.1:9153` on the server, reached through the agent as `GET /metrics/dns`) every 15 s. Parse it with `prometheus_client.parser.text_string_to_metric_families` and keep the few series you show: QPS, cache hit rate, blocks and alerts.
- `/api/peers` joins the peer store with the latest `handshake` events, to show online or offline and the last handshake.

**Check.** `/api/dns/summary` shows live numbers from your EC2 resolver, and `/api/peers` shows the phone as online.

---

## Week 17: Frontend and tests

### Day 65: The Overview and Peers pages

- **Overview**: one large state badge per profile (NORMAL in green, SUSPECT in amber, UNDER_ATTACK in red, RECOVERING in blue), the last five incidents, and tunnel and kill-switch status.
- **Peers**: a table showing name, tunnel IP, online state, last handshake, created and revoked. Revoking stays in the CLI (no write actions in the UI for now, which keeps the attack surface small).
- A `useEventStream()` hook opens one `EventSource` and sends events to every page that needs them.

**Check.** When the phone connects, the Peers page flips to online without a refresh.

### Day 66: The Alerts and Incidents pages

- **Alerts**: a filterable list. Clicking an alert shows its `detail`, for example the old and new MAC, the offers, or the local and EC2 TLS views side by side.
- **Incidents**: a timeline of events, state changes and controller actions in one ordered list, using `caused_by` links to draw "this event led to this action". This page is what interviewers look at, so make it clear.

**Check.** A seeded ARP incident shows its full chain: the alert, then UNDER_ATTACK, then the tunnel and kill switch actions.

### Day 67: The DNS page

- Queries per second, blocks, and tunnelling and DGA alerts per peer. The top blocked domains come from the DNS events, which are already tagged with peer names (Day 19).
- Rules currently active for each peer (`list_rules` through the agent), with their TTL remaining.

**Check.** Triggering a tunnelling-style query pattern from the phone shows the alert and the per-peer rule.

### Day 68: Tests, and the phase check (buffer day)

- **API**: finish the `pytest` and `httpx` coverage.
- **E2E**: Playwright against a seeded `events.jsonl` (`tests/e2e/seed/arp_incident.jsonl`). Start the backend with that file, open the Overview, append the next seeded lines **while the page is open**, and assert that the state badge changes to UNDER_ATTACK without a reload.
- Add the Playwright job to CI (it needs no root and no WireGuard).

**Check.** The live lab run from Day 60 repeated with the dashboard open shows the alert, the state change and the VPN engaging with no refresh. Record a short screen capture. **Phase 5 is done.**
