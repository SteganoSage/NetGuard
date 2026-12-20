from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest

from netguard.events import Event, Severity
from netguard.vpn.keys import public_key
from netguard.vpn.peers import PeerStore
from netguard.vpn.server import ServerConfig
from netguard.vpn.service import PeerService, RevokeNotApplied
from netguard.vpn.wg import WgError, WireGuard
from tests.conftest import fixed_key
from tests.unit.fakes import FakeRunner

SERVER = ServerConfig(endpoint="vpn.example.com:51820", public_key=fixed_key(1))
SERVER_PRIVATE = fixed_key(2)


class Harness:
    def __init__(self, tmp_path: Path, runner: FakeRunner | None) -> None:
        self.store = PeerStore(":memory:")
        self.events: list[Event] = []
        self.runner = runner
        self.config_path = tmp_path / "wg0.conf"
        self.svc = PeerService(
            store=self.store,
            server=SERVER,
            server_private_key=SERVER_PRIVATE,
            config_path=self.config_path,
            publish=self.events.append,
            wg=WireGuard("wg0", run=runner) if runner is not None else None,
            clock=lambda: datetime(2026, 12, 19, tzinfo=UTC),
        )


@pytest.fixture
def h(tmp_path: Path) -> Iterator[Harness]:
    harness = Harness(tmp_path, FakeRunner())
    yield harness
    harness.store.close()


def _private_key_from(config: str) -> str:
    line = next(line for line in config.splitlines() if line.startswith("PrivateKey"))
    return line.split("=", 1)[1].strip()


def test_add_issues_a_working_config(h: Harness) -> None:
    issued = h.svc.add("phone")
    client_private = _private_key_from(issued.client_config)
    assert public_key(client_private) == issued.peer.public_key
    assert issued.peer.psk is not None


def test_add_applies_live_writes_config_and_publishes(h: Harness) -> None:
    issued = h.svc.add("phone")
    assert h.runner is not None
    assert h.runner.argvs[0][:5] == ["wg", "set", "wg0", "peer", issued.peer.public_key]

    conf = h.config_path.read_text()
    assert h.config_path.stat().st_mode & 0o777 == 0o600
    assert issued.peer.public_key in conf
    assert _private_key_from(issued.client_config) not in conf  # client key never stored

    [event] = h.events
    assert event.kind == "peer_added" and event.subject == "phone"
    assert event.detail["tunnel_ip"] == "10.8.0.2"


def test_failed_live_add_rolls_back(tmp_path: Path) -> None:
    h = Harness(tmp_path, FakeRunner(fail="set"))
    with pytest.raises(WgError):
        h.svc.add("phone")
    assert h.store.get("phone") is None
    assert h.events == []
    assert not h.config_path.exists()


def test_no_apply_mode_skips_wg(tmp_path: Path) -> None:
    h = Harness(tmp_path, runner=None)
    h.svc.add("phone")
    assert h.store.require("phone").active
    assert h.events[0].detail["live"] is False


def test_revoke_removes_live_and_from_config(h: Harness) -> None:
    pub = h.svc.add("phone").peer.public_key
    h.svc.revoke("phone")
    assert h.runner is not None
    assert h.runner.argvs[-1] == ["wg", "set", "wg0", "peer", pub, "remove"]
    assert pub not in h.config_path.read_text()
    event = h.events[-1]
    assert event.kind == "peer_revoked" and event.severity is Severity.LOW
    assert event.detail["live_removed"] is True


def test_revoke_still_revokes_when_live_removal_fails(tmp_path: Path) -> None:
    runner = FakeRunner()
    h = Harness(tmp_path, runner)
    pub = h.svc.add("phone").peer.public_key
    runner.fail = "remove"
    with pytest.raises(RevokeNotApplied, match="server sync"):
        h.svc.revoke("phone")
    assert not h.store.require("phone").active
    assert pub not in h.config_path.read_text()
    assert h.events[-1].detail["live_removed"] is False
