import base64
import shutil
import subprocess

import pytest

from netguard.vpn.keys import (
    InvalidKey,
    generate_preshared_key,
    generate_private_key,
    is_valid_key,
    public_key,
)

needs_wg = pytest.mark.skipif(shutil.which("wg") is None, reason="wireguard-tools not installed")


def test_private_key_format_and_clamping() -> None:
    for _ in range(50):
        key = generate_private_key()
        raw = base64.b64decode(key)
        assert len(key) == 44 and len(raw) == 32
        assert raw[0] & 0b0000_0111 == 0
        assert raw[31] & 0b1000_0000 == 0
        assert raw[31] & 0b0100_0000


def test_rfc7748_test_vector() -> None:
    # RFC 7748 section 6.1, Alice's key pair.
    alice_priv = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    alice_pub = bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    assert public_key(base64.b64encode(alice_priv).decode()) == base64.b64encode(alice_pub).decode()


def test_public_key_is_deterministic_and_distinct() -> None:
    a, b = generate_private_key(), generate_private_key()
    assert public_key(a) == public_key(a)
    assert public_key(a) != public_key(b)


def test_preshared_key_format() -> None:
    psk = generate_preshared_key()
    assert len(base64.b64decode(psk)) == 32
    assert psk != generate_preshared_key()


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "not base64 at all!",
        base64.b64encode(b"too short").decode(),
        base64.b64encode(bytes(33)).decode(),
    ],
)
def test_rejects_bad_keys(bad: str) -> None:
    assert not is_valid_key(bad)
    with pytest.raises(InvalidKey):
        public_key(bad)


@needs_wg
def test_matches_wg_pubkey() -> None:
    for _ in range(20):
        ours = generate_private_key()
        theirs = subprocess.run(
            ["wg", "pubkey"], input=ours, capture_output=True, text=True, check=True
        ).stdout.strip()
        assert theirs == public_key(ours)


@needs_wg
def test_accepts_wg_genkey_output() -> None:
    for _ in range(20):
        priv = subprocess.run(["wg", "genkey"], capture_output=True, text=True, check=True)
        key = priv.stdout.strip()
        pub = subprocess.run(
            ["wg", "pubkey"], input=key, capture_output=True, text=True, check=True
        ).stdout.strip()
        assert public_key(key) == pub
