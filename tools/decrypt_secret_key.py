"""Restore the index's plain minisign secret key from the encrypted backup.

    python tools/decrypt_secret_key.py [--enc <file.key.enc>] [--pub <file.pub>] [--out <file.key>] [--force]

Defaults: --enc %USERPROFILE%\\.moatgate\\index-signing\\moatgate-index.key.enc, --pub keys/moatgate-index.pub,
--out %USERPROFILE%\\.moatgate\\index-signing\\moatgate-index.key.

The passphrase is read with getpass (never from arguments, environment or logs). The key is decrypted in memory and
checked against the public key; a wrong passphrase or a key that doesn't match is refused. The output is the
unencrypted minisign secret key format (as `minisign -G -W` writes it). An existing output file is never
overwritten unless --force is given.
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

KEY_DIR = Path(os.environ.get("USERPROFILE") or Path.home()) / ".moatgate" / "index-signing"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--enc", type=Path, default=KEY_DIR / "moatgate-index.key.enc")
    ap.add_argument("--pub", type=Path, default=HERE.parent / "keys" / "moatgate-index.pub")
    ap.add_argument("--out", type=Path, default=KEY_DIR / "moatgate-index.key")
    ap.add_argument("--force", action="store_true", help="overwrite an existing output file")
    a = ap.parse_args()

    if a.out.exists() and not a.force:
        print(f"{a.out} already exists; not overwriting (use --force to replace it). Nothing changed.")
        return 1
    enc = a.enc.read_text(encoding="utf-8")
    if not minisign.is_encrypted(enc):
        print(f"{a.enc} is not an encrypted minisign secret key.")
        return 1
    expected = minisign.load_public_key(a.pub.read_text(encoding="utf-8"))
    pw = getpass.getpass(f"Passphrase for {a.enc.name}: ")
    print("Decrypting (scrypt, about 1 GiB of RAM, a few seconds)...")
    try:
        plain = minisign.decrypt_secret(enc, pw)
    except minisign.MinisignError:
        print("Wrong passphrase (or a damaged file). Nothing written.")
        return 2
    finally:
        del pw
    own = minisign.public_key_of(plain)
    if (own.key_id, own.key.public_bytes_raw()) != (expected.key_id, expected.key.public_bytes_raw()):
        print(f"The decrypted key does not match {a.pub} (key id {expected.key_id_hex}). Nothing written.")
        return 2
    a.out.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if a.force else os.O_EXCL)
    fd = os.open(a.out, flags, 0o600)
    with os.fdopen(fd, "w", newline="\n") as f:
        f.write(plain)
    print(f"Restored: {a.out} (key id {own.key_id_hex}, matches {a.pub.name}). Keep it out of every repository.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
