"""WireGuard keys, in exactly the format ``wg genkey``, ``wg pubkey`` and ``wg genpsk`` use.

A key is 32 bytes, base64-encoded to 44 characters. Private keys are clamped as
RFC 7748 describes, which is what ``wg genkey`` does.
"""

import base64
import binascii
import os

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from netguard.errors import NetGuardError

KEY_LEN = 32


class InvalidKey(NetGuardError):
    pass


def _clamp(raw: bytes) -> bytes:
    b = bytearray(raw)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return bytes(b)


def _encode(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def decode_key(key: str) -> bytes:
    """Decode a base64 WireGuard key, rejecting anything that is not 32 bytes."""
    try:
        raw = base64.b64decode(key, validate=True)
    except (binascii.Error, ValueError) as e:
        raise InvalidKey("not a valid base64 WireGuard key") from e
    if len(raw) != KEY_LEN:
        raise InvalidKey(f"WireGuard keys are {KEY_LEN} bytes, got {len(raw)}")
    return raw


def is_valid_key(key: str) -> bool:
    try:
        decode_key(key)
    except InvalidKey:
        return False
    return True


def generate_private_key() -> str:
    return _encode(_clamp(os.urandom(KEY_LEN)))


def public_key(private_key: str) -> str:
    """Derive the public key, as ``echo <private> | wg pubkey`` would."""
    priv = X25519PrivateKey.from_private_bytes(decode_key(private_key))
    return _encode(priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))


def generate_preshared_key() -> str:
    return _encode(os.urandom(KEY_LEN))
