# Phase 7: Honeypot (Weeks 21–22, Days 81–88, optional)

**Start only after Phase 6 is green.** This is a stretch phase. Nothing here goes on the resume until its check passes.

**Phase goal.** Decoy services on the LAN whose every touch is a high-signal event, because no legitimate device should ever contact them.
**Phase done when.** A scripted intruder's commands appear on the dashboard with the ATT&CK tag, and the incident links to the earlier MITM alert.

---

## Week 21: Decoys

### Day 81: Study, and Cowrie by hand

**Study.** Interaction levels (low, medium, high), how attackers fingerprint honeypots, honeytokens, and containment.
**Exercise.** Run Cowrie in a lab container, attack it with `ssh` and `hydra` from `attacker`, and read `cowrie.json`. Write down which of its fields map onto your `Event` model.
**Check.** A note with the field mapping, and a list of three things that would give a fake SSH server away.

### Day 82: The fake SSH server

```python
class DecoySSH(asyncssh.SSHServer):
    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        self.peer = conn.get_extra_info("peername")[0]

    def begin_auth(self, username: str) -> bool:
        return True  # always ask for a password

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        publish(
            Event(
                source=Source.HONEYPOT,
                kind="decoy_hit",
                severity=Severity.HIGH,
                subject=self.peer,
                detail={
                    "service": "ssh",
                    "username": username,
                    "password": password,
                    "technique": "T1110",
                },
            )
        )
        return (username, password) in WEAK_CREDS  # let some in, to capture commands
```

For sessions that log in, a `process_factory` gives a fake prompt that records each command line (`technique: T1021.004`) and answers a handful of commands (`uname -a`, `id`, `ls`) from canned output. Use a realistic OpenSSH version banner and a host key that is generated once per install, not per run.

**Check.** `ssh` from `attacker` gives one `decoy_hit` per password tried and one event per command.

### Day 83: The HTTP admin panel and Telnet decoys

- **HTTP**: an `aiohttp` app that serves a believable router login page, records POSTed credentials, and returns "invalid password" after a realistic delay with some jitter.
- **Telnet**: an asyncio server with a banner and a login prompt that records what is typed.
- Both publish `decoy_hit` with `service`, the credentials and a technique tag.

**Check.** Scripted `curl` and `telnet` sessions produce the expected events.

### Day 84: The ARP decoy

- Pick 3 unused addresses in the profile's subnet, checked as unused with an ARP probe at startup **and** again before each reply.
- Sniff `arp and arp[6:2] == 1` (who-has). For a decoy address, reply `is-at` with a locally administered MAC and publish `decoy_hit` with `service="arp"`, `technique="T1046"` and the asker's IP and MAC.
- Rate-limit it: one event per asker every 5 minutes, so a scan is one event, not 254.

**Check.** An `nmap -sn 172.30.0.0/24` from `attacker` produces exactly one `decoy_hit` per decoy address.

---

## Week 22: Containment, integration, tests

### Day 85: Containment

```yaml
  decoys:
    build: lab/images/decoys
    networks: { lan: {} }          # internal network; no route out
    read_only: true
    tmpfs: [/tmp]
    cap_drop: [ALL]
    cap_add: [NET_RAW]             # only for the ARP decoy; run it as a separate service if you can
    mem_limit: 256m
    pids_limit: 64
    security_opt: [no-new-privileges:true]
```

The decoys publish events by writing to a bind-mounted JSONL file with `O_APPEND`, so they need no socket into the host.

**Check.** From a shell inside the decoy container, `curl 1.1.1.1` and a ping to `victim` both fail.

### Day 86: Events, ATT&CK tags and the controller rule

- Normalise every decoy event's `detail.technique`, and add a technique filter to the dashboard's Alerts page.
- **Controller rule:** a `decoy_hit` while the profile is in SUSPECT or UNDER_ATTACK counts as **critical**, and the engine adds it to the open MITM incident instead of creating a new one (the correlation table gains `({"arp_mac_changed", "decoy_hit"}, Severity.CRITICAL)`).
- Write a Cowrie log adapter (`honeypot/cowrie.py`) that turns `cowrie.json` lines into the same events, so you can compare your decoy with Cowrie.

**Check.** A unit test for "ARP alert, then a decoy hit within 120 s" gives one critical incident containing both.

### Day 87: Scripted attacker tests, and the egress check

- `lab/scenarios/intruder.yaml`: ARP spoofing, then `nmap -sn`, then SSH to a decoy with a small word list, then three commands.
- An egress test runs `tcpdump` on the host side of the lab bridge during the scenario and asserts that **no** packet comes from the decoy container's IP with a destination outside `lan`.
- Add both to the runner, so `make lab-run SCENARIO=intruder` covers everything.

**Check.** Both tests pass 10 runs in a row.

### Day 88: Dashboard, write-up and the phase check (buffer day)

- Incidents page: decoy events show their technique and the captured commands inline.
- README: a "Deception layer" section with what the decoys capture, what they cannot fool, and how they are contained.
- Resume line, only now that the check below passes.

**Check.** After the intruder scenario, the dashboard shows a single critical incident linking the ARP alert, the scan, the SSH logins and the commands, each with its ATT&CK tag. **Phase 7 is done.**
