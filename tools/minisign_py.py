"""minisign signature verification (and test-only signing) in pure Python (plan section 3b, decision 12).

Formats (https://jedisct1.github.io/minisign/):
- public key: ``untrusted comment: ...`` + base64(``Ed`` | key_id[8] | ed25519_pk[32])
- signature:  ``untrusted comment: ...`` + base64(``ED`` | key_id[8] | sig[64]) + ``trusted comment: ...`` +
  base64(global_sig[64]); ``ED`` signs BLAKE2b-512(file) (the default since minisign 0.10), legacy ``Ed`` signs the
  file itself; the global signature covers sig[64] + the trusted comment text.

``generate_keypair()`` writes a real minisign key pair (secret key UNENCRYPTED, kdf "none", as `minisign -G -W` does).
``encrypt_secret()`` turns it into a passphrase-protected minisign secret key (kdf "Sc": scrypt, as the minisign CLI
writes them). ``sign()`` reads unencrypted and encrypted minisign secret keys (the passphrase comes from a callback)
and the unencrypted TEST key format (``Ed`` | key_id | seed[32]) used by the tests.

minisign secret key layout (base64 on the second line), 158 bytes:
``sig_alg "Ed" | kdf_alg ("Sc" or 00 00) | chk_alg "B2" | kdf_salt[32] | opslimit u64le | memlimit u64le |
keynum_sk[104] = key_id[8] | ed25519_sk[64] (seed + public key) | checksum[32]``. checksum = BLAKE2b-256(sig_alg | key_id |
ed25519_sk). With "Sc", keynum_sk is XORed with scrypt(passphrase, salt, N, r, p, 104 bytes), N/r/p derived from
opslimit/memlimit like libsodium's crypto_pwhash_scryptsalsa208sha256 (``_scrypt_params``). Defaults are minisign's
(opslimit 33554432, memlimit 1 GiB -> N=2^20, r=8, p=1). Written from the minisign/libsodium sources; not yet
cross-checked against the minisign binary (not installed here).
"""

from __future__ import annotations

import base64
import hashlib
import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


KDF_NONE = bytes(2)  # minisign secret key without a passphrase
KDF_SCRYPT = b"Sc"
OPSLIMIT_SENSITIVE = 33554432        # libsodium crypto_pwhash_scryptsalsa208sha256_OPSLIMIT_SENSITIVE (minisign default)
MEMLIMIT_SENSITIVE = 1073741824      # ..._MEMLIMIT_SENSITIVE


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
def generate_test_keypair(comment: str = "TEST ONLY moatgate index key") -> tuple[str, str]:
    """Returns (public key file text, TEST secret key file text). Never use for a real index."""
    seed = os.urandom(32)
    key_id = os.urandom(8)
    sk = Ed25519PrivateKey.from_private_bytes(seed)
    pk = sk.public_key().public_bytes_raw()
    pub = f"untrusted comment: {comment} public key\n" + base64.b64encode(b"Ed" + key_id + pk).decode() + "\n"
    sec = (f"untrusted comment: {comment} - UNENCRYPTED TEST SECRET KEY, NOT A MINISIGN SECRET KEY\n"
           + base64.b64encode(b"Ed" + key_id + seed).decode() + "\n")
    return pub, sec


def generate_keypair(comment: str = "moatgate index") -> tuple[str, str]:
    """A real minisign key pair: (public key file text, UNENCRYPTED minisign secret key file text)."""
    seed = os.urandom(32)
    key_id = os.urandom(8)
    sk = Ed25519PrivateKey.from_private_bytes(seed)
    pk = sk.public_key().public_bytes_raw()
    sk64 = seed + pk
    chk = hashlib.blake2b(b"Ed" + key_id + sk64, digest_size=32).digest()
    raw = b"Ed" + KDF_NONE + b"B2" + bytes(32) + bytes(8) + bytes(8) + key_id + sk64 + chk
    kid = key_id[::-1].hex().upper()
    pub = f"untrusted comment: minisign public key {kid} ({comment})\n" + base64.b64encode(b"Ed" + key_id + pk).decode() + "\n"
    sec = "untrusted comment: minisign secret key (unencrypted)\n" + base64.b64encode(raw).decode() + "\n"
    return pub, sec


def _scrypt_params(opslimit: int, memlimit: int) -> tuple[int, int, int]:
    """libsodium's pickparams() for crypto_pwhash_scryptsalsa208sha256: returns (N, r, p)."""
    opslimit = max(opslimit, 32768)
    r = 8
    if opslimit < memlimit // 32:
        p = 1
        max_n = opslimit // (r * 4)
    else:
        max_n = memlimit // (r * 128)
    n_log2 = 1
    while n_log2 < 63 and (1 << n_log2) <= max_n // 2:
        n_log2 += 1
    if not opslimit < memlimit // 32:
        maxrp = min((opslimit // 4) // (1 << n_log2), 0x3FFFFFFF)
        p = maxrp // r
    return 1 << n_log2, r, max(1, p)


def _stream(password: str, salt: bytes, opslimit: int, memlimit: int) -> bytes:
    """scrypt(passphrase, salt, N, r, p) -> 104 bytes. Uses `cryptography`'s Scrypt: hashlib.scrypt's maxmem is a C
    long, which is 32-bit on Windows and can't express the ~1 GiB minisign's default parameters need."""
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

    n, r, p = _scrypt_params(opslimit, memlimit)
    return Scrypt(salt=salt, length=104, n=n, r=r, p=p).derive(password.encode("utf-8"))


def is_encrypted(text: str) -> bool:
    _, raw = _payload(text, "secret key")
    return len(raw) == 158 and raw[2:4] == KDF_SCRYPT


def encrypt_secret(text: str, password: str, opslimit: int = OPSLIMIT_SENSITIVE,
                   memlimit: int = MEMLIMIT_SENSITIVE) -> str:
    """Unencrypted minisign secret key text -> scrypt-encrypted minisign secret key text."""
    _, raw = _payload(text, "secret key")
    if len(raw) != 158 or raw[:2] != b"Ed" or raw[2:4] != KDF_NONE or raw[4:6] != b"B2":
        raise MinisignError("not an unencrypted minisign secret key")
    keynum = raw[54:158]
    if hashlib.blake2b(b"Ed" + keynum[:72], digest_size=32).digest() != keynum[72:]:
        raise MinisignError("secret key checksum mismatch")
    salt = os.urandom(32)
    enc = bytes(a ^ b for a, b in zip(keynum, _stream(password, salt, opslimit, memlimit)))
    out = (b"Ed" + KDF_SCRYPT + b"B2" + salt + opslimit.to_bytes(8, "little") + memlimit.to_bytes(8, "little") + enc)
    return "untrusted comment: minisign encrypted secret key\n" + base64.b64encode(out).decode() + "\n"


def decrypt_secret(text: str, password: str) -> str:
    """Encrypted minisign secret key text -> the unencrypted minisign secret key text (kdf none, zero salt/limits, the
    same bytes `generate_keypair` writes). Raises MinisignError on a wrong passphrase (checksum mismatch)."""
    _, raw = _payload(text, "secret key")
    if len(raw) != 158 or raw[:2] != b"Ed" or raw[2:4] != KDF_SCRYPT or raw[4:6] != b"B2":
        raise MinisignError("not an encrypted minisign secret key")
    ops, mem = int.from_bytes(raw[38:46], "little"), int.from_bytes(raw[46:54], "little")
    keynum = bytes(a ^ b for a, b in zip(raw[54:158], _stream(password, raw[6:38], ops, mem)))
    if hashlib.blake2b(b"Ed" + keynum[:72], digest_size=32).digest() != keynum[72:]:
        raise MinisignError("wrong passphrase or damaged secret key (checksum mismatch)")
    out = b"Ed" + KDF_NONE + b"B2" + bytes(32) + bytes(8) + bytes(8) + keynum
    return "untrusted comment: minisign secret key (unencrypted)\n" + base64.b64encode(out).decode() + "\n"


def _secret(text: str, password=None) -> tuple[bytes, bytes]:
    """(key_id, ed25519 seed) from a secret key file text. `password`: a str or a zero-argument callable."""
    _, raw = _payload(text, "secret key")
    if len(raw) == 42 and raw[:2] == b"Ed":  # moatgate TEST key format
        return raw[2:10], raw[10:42]
    if len(raw) == 158 and raw[:2] == b"Ed" and raw[4:6] == b"B2":
        keynum = raw[54:158]
        if raw[2:4] == KDF_SCRYPT:
            if password is None:
                raise MinisignError("encrypted secret key: a passphrase is needed")
            pw = password() if callable(password) else password
            salt = raw[6:38]
            ops, mem = int.from_bytes(raw[38:46], "little"), int.from_bytes(raw[46:54], "little")
            keynum = bytes(a ^ b for a, b in zip(keynum, _stream(pw, salt, ops, mem)))
        elif raw[2:4] != KDF_NONE:
            raise MinisignError("unknown key derivation in the secret key")
        key_id, sk64, chk = keynum[:8], keynum[8:72], keynum[72:104]
        if hashlib.blake2b(b"Ed" + key_id + sk64, digest_size=32).digest() != chk:
            raise MinisignError("wrong passphrase or damaged secret key (checksum mismatch)")
        return key_id, sk64[:32]
    raise MinisignError("unsupported secret key format")


def public_key_of(secret_text: str, password=None) -> PublicKey:
    key_id, seed = _secret(secret_text, password)
    return PublicKey(key_id, Ed25519PrivateKey.from_private_bytes(seed).public_key())


def sign(data: bytes, secret_text: str, trusted_comment: str = "", prehash: bool = True, password=None) -> str:
    key_id, seed = _secret(secret_text, password)
    sk = Ed25519PrivateKey.from_private_bytes(seed)
    msg = hashlib.blake2b(data, digest_size=64).digest() if prehash else data
    sig = sk.sign(msg)
    trusted = trusted_comment or "timestamp:0"
    gsig = sk.sign(sig + trusted.encode())
    alg = b"ED" if prehash else b"Ed"
    return ("untrusted comment: signature from minisign secret key\n"
            + base64.b64encode(alg + key_id + sig).decode() + "\n"
            + f"trusted comment: {trusted}\n" + base64.b64encode(gsig).decode() + "\n")
