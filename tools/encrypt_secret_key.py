"""Encrypt the index's minisign secret key with a passphrase (minisign's own scrypt format).

    python tools/encrypt_secret_key.py [--key <unencrypted key>] [--out <encrypted key>]

Defaults: %USERPROFILE%\\.moatgate\\index-signing\\moatgate-index.key -> ...\\moatgate-index.key.enc
(falls back to the old %USERPROFILE%\\.drawbridge\\index-signing\\drawbridge-index.key if the new one doesn't exist)

- The passphrase is read with getpass, twice. It is never taken from an argument or an environment variable and
  never printed or logged.
- The output is a standard minisign encrypted secret key (kdf "Sc", minisign's default scrypt cost: about 1 GiB of RAM
  and a few seconds per use), so `minisign -S -s <file>` can use it too.
- Before anything is deleted, the new file is read back, decrypted in memory with the passphrase, and its public key
  must equal keys/moatgate-index.pub (and the .pub next to the key, if present). Only then does the tool offer to
  delete the unencrypted key (overwritten with random bytes first).
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import minisign_py as minisign  # noqa: E402

_HOME = Path(os.environ.get("USERPROFILE") or Path.home())
DEFAULT_DIR = _HOME / ".moatgate" / "index-signing"
OLD_DIR = _HOME / ".drawbridge" / "index-signing"   # before the rename to Moatgate; still found for now


def default_key() -> Path:
    new = DEFAULT_DIR / "moatgate-index.key"
    old = OLD_DIR / "drawbridge-index.key"
    return new if new.exists() or not old.exists() else old
MIN_LEN = 12


def wipe(path: Path) -> None:
    size = path.stat().st_size
    with open(path, "r+b") as f:
        f.write(os.urandom(size))
        f.flush()
        os.fsync(f.fileno())
    path.unlink()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--key", type=Path, default=default_key())
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument("--pub", type=Path, default=HERE.parent / "keys" / "moatgate-index.pub")
    a = ap.parse_args()
    out = a.out or a.key.with_name(a.key.name + ".enc")

    sec = a.key.read_text(encoding="utf-8")
    if minisign.is_encrypted(sec):
        print(f"{a.key} is already encrypted; nothing to do.")
        return 1
    expected = [minisign.load_public_key(a.pub.read_text(encoding="utf-8"))]
    side = a.key.with_suffix(".pub")
    if side.is_file():
        expected.append(minisign.load_public_key(side.read_text(encoding="utf-8")))
    own = minisign.public_key_of(sec)
    for k in expected:
        if (k.key_id, k.key.public_bytes_raw()) != (own.key_id, own.key.public_bytes_raw()):
            print(f"the secret key does not belong to {a.pub if k is expected[0] else side}; stopping.")
            return 1
    if out.exists():
        print(f"{out} already exists; move it away first. Nothing changed.")
        return 1

    pw = getpass.getpass("New passphrase for the index signing key: ")
    if len(pw) < MIN_LEN:
        print(f"Use at least {MIN_LEN} characters. Nothing changed.")
        return 1
    if getpass.getpass("Same passphrase again: ") != pw:
        print("The two passphrases differ. Nothing changed.")
        return 1

    print("Encrypting (scrypt, about 1 GiB of RAM, a few seconds)...")
    enc = minisign.encrypt_secret(sec, pw)
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", newline="\n") as f:
        f.write(enc)
        f.flush()
        os.fsync(f.fileno())

    print("Checking: reading the encrypted file back and decrypting it in memory...")
    back = minisign.public_key_of(out.read_text(encoding="utf-8"), pw)
    del pw
    if (back.key_id, back.key.public_bytes_raw()) != (own.key_id, own.key.public_bytes_raw()):
        print(f"CHECK FAILED: {out} does not decrypt to the same key. The unencrypted key was NOT deleted.")
        return 2
    print(f"OK: {out} decrypts to key id {back.key_id_hex}, matching {a.pub.name}.")

    ans = input(f"Delete the unencrypted key {a.key} now? Type 'delete' to confirm: ").strip()
    if ans == "delete":
        wipe(a.key)
        print(f"Deleted {a.key}. Keep the passphrase safe: without it the encrypted key can't sign.")
    else:
        print(f"Kept {a.key}. Delete it yourself once the encrypted copy is stored safely.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
