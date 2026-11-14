"""minisign signature verification (and test-only signing) in pure Python (plan section 3b, decision 12).

Formats (https://jedisct1.github.io/minisign/):
- public key: ``untrusted comment: ...`` + base64(``Ed`` | key_id[8] | ed25519_pk[32])
- signature:  ``untrusted comment: ...`` + base64(``ED`` | key_id[8] | sig[64]) + ``trusted comment: ...`` +
  base64(global_sig[64]); ``ED`` signs BLAKE2b-512(file) (the default since minisign 0.10), legacy ``Ed`` signs the
  file itself; the global signature covers sig[64] + the trusted comment text.

The real index key is made with the minisign CLI and stays offline with the maintainer. ``sign()`` exists for tests
and CI fixtures only; it reads an unencrypted TEST key (``Ed`` | key_id | seed[32]), never a real minisign secret key.
"""

from __future__ import annotations

import base64
import hashlib
import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


class MinisignError(Exception):
    pass


@dataclass
class PublicKey:
    key_id: bytes
    key: Ed25519PublicKey
    comment: str = ""

    @property
    def key_id_hex(self) -> str:
        return self.key_id[::-1].hex().upper()  # minisign prints the id little-endian


def _payload(text: str, what: str) -> tuple[str, bytes]:
    lines = [l for l in text.strip().splitlines() if l.strip()]
    if len(lines) < 2 or not lines[0].startswith("untrusted comment:"):
        raise MinisignError(f"not a minisign {what}")
    try:
        return lines[0], base64.b64decode(lines[1], validate=True)
    except ValueError as e:
        raise MinisignError(f"bad base64 in {what}") from e


def load_public_key(text: str) -> PublicKey:
    text = text.strip()
    if not text.startswith("untrusted comment:"):  # bare base64 (as printed by `minisign -G`)
        text = "untrusted comment: key\n" + text
    comment, raw = _payload(text, "public key")
    if len(raw) != 42 or raw[:2] != b"Ed":
        raise MinisignError("unsupported public key format")
    return PublicKey(raw[2:10], Ed25519PublicKey.from_public_bytes(raw[10:42]), comment)


def verify(data: bytes, sig_text: str, keys: list[PublicKey]) -> str:
    """Verify; returns the trusted comment. Raises MinisignError if no key verifies the signature."""
    lines = [l for l in sig_text.strip().splitlines() if l.strip()]
    if len(lines) != 4 or not lines[2].startswith("trusted comment: "):
        raise MinisignError("malformed signature file")
    _, raw = _payload("\n".join(lines[:2]), "signature")
    if len(raw) != 74 or raw[:2] not in (b"Ed", b"ED"):
        raise MinisignError("unsupported signature algorithm")
    alg, key_id, sig = raw[:2], raw[2:10], raw[10:74]
    trusted = lines[2][len("trusted comment: "):]
    try:
        gsig = base64.b64decode(lines[3], validate=True)
    except ValueError as e:
        raise MinisignError("bad global signature encoding") from e
    key = next((k for k in keys if k.key_id == key_id), None)
    if key is None:
        raise MinisignError("signed with an unknown key (key id %s)" % key_id[::-1].hex().upper())
    msg = hashlib.blake2b(data, digest_size=64).digest() if alg == b"ED" else data
    try:
        key.key.verify(sig, msg)
        key.key.verify(gsig, sig + trusted.encode())
    except InvalidSignature as e:
        raise MinisignError("signature does not verify") from e
    return trusted


# ---------------------------------------------------------------- TEST ONLY
def generate_test_keypair(comment: str = "TEST ONLY drawbridge index key") -> tuple[str, str]:
    """Returns (public key file text, TEST secret key file text). Never use for a real index."""
    seed = os.urandom(32)
    key_id = os.urandom(8)
    sk = Ed25519PrivateKey.from_private_bytes(seed)
    pk = sk.public_key().public_bytes_raw()
    pub = f"untrusted comment: {comment} public key\n" + base64.b64encode(b"Ed" + key_id + pk).decode() + "\n"
    sec = (f"untrusted comment: {comment} - UNENCRYPTED TEST SECRET KEY, NOT A MINISIGN SECRET KEY\n"
           + base64.b64encode(b"Ed" + key_id + seed).decode() + "\n")
    return pub, sec


def sign(data: bytes, test_secret_text: str, trusted_comment: str = "", prehash: bool = True) -> str:
    _, raw = _payload(test_secret_text, "test secret key")
    if len(raw) != 42 or raw[:2] != b"Ed":
        raise MinisignError("not a drawbridge TEST secret key")
    key_id, seed = raw[2:10], raw[10:42]
    sk = Ed25519PrivateKey.from_private_bytes(seed)
    msg = hashlib.blake2b(data, digest_size=64).digest() if prehash else data
    sig = sk.sign(msg)
    trusted = trusted_comment or "timestamp:0"
    gsig = sk.sign(sig + trusted.encode())
    alg = b"ED" if prehash else b"Ed"
    return ("untrusted comment: signature from drawbridge TEST key\n"
            + base64.b64encode(alg + key_id + sig).decode() + "\n"
            + f"trusted comment: {trusted}\n" + base64.b64encode(gsig).decode() + "\n")
