import json
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import index_tools  # noqa: E402
import minisign_py  # noqa: E402


def test_repo_validates():
    assert index_tools.validate() == []


def test_build_and_signature(tmp_path):
    out = index_tools.build(ROOT, tmp_path)
    d = json.loads(out.read_text())
    assert d["schema"] == 1 and {p["id"] for p in d["plugins"]} >= {"qwen38-27b", "drama3", "whisper"}
    key = (ROOT / "tests/keys/test-index.key").read_text()
    pub = minisign_py.load_public_key((ROOT / "tests/keys/test-index.pub").read_text())
    sig = minisign_py.sign(out.read_bytes(), key, "test")
    assert minisign_py.verify(out.read_bytes(), sig, [pub]) == "test"
    with pytest.raises(minisign_py.MinisignError):
        minisign_py.verify(out.read_bytes() + b" ", sig, [pub])


def test_schema_rejects_bad_entry(tmp_path):
    shutil.copytree(ROOT / "schema", tmp_path / "schema")
    (tmp_path / "plugins").mkdir()
    shutil.copy(ROOT / "boards.yaml", tmp_path)
    shutil.copy(ROOT / "releases.yaml", tmp_path)
    (tmp_path / "plugins" / "bad.yaml").write_text("id: bad\nname: x\nsummary: x\nmodality: chat\nrepo: http://x\n"
                                                   "maintainer: x\ntrust: super\ncode_licence: x\nmodels: []\n"
                                                   "releases: [{version: '1', commit: zz}]\n")
    errs = index_tools.validate(tmp_path)
    assert any("trust" in e for e in errs) and any("repo" in e for e in errs) and any("commit" in e for e in errs)


def test_signed_index_verifies_and_is_current():
    """The committed index.json is signed with the real key and matches what `build` produces from the sources."""
    pub = minisign_py.load_public_key((ROOT / "keys" / "moatgate-index.pub").read_text())
    raw = (ROOT / "index.json").read_bytes()
    minisign_py.verify(raw, (ROOT / "index.json.minisig").read_text(), [pub])
    assert json.loads(raw) == json.loads((index_tools.build(ROOT, ROOT / "build")).read_bytes())


def test_encrypt_tool_flow(tmp_path, monkeypatch):
    """encrypt_secret_key.py with fake prompts and fast scrypt params: writes .enc, verifies, keeps the key unless
    'delete' is typed."""
    import encrypt_secret_key as tool
    pub, sec = minisign_py.generate_keypair("t")
    (tmp_path / "k.key").write_text(sec)
    (tmp_path / "k.pub").write_text(pub)
    answers = iter(["a long passphrase", "a long passphrase"])
    monkeypatch.setattr(tool.getpass, "getpass", lambda prompt="": next(answers))
    monkeypatch.setattr("builtins.input", lambda prompt="": "no")
    orig = minisign_py.encrypt_secret
    monkeypatch.setattr(tool.minisign, "encrypt_secret",
                        lambda s, pw: orig(s, pw, opslimit=524288, memlimit=16777216))
    monkeypatch.setattr(sys, "argv", ["x", "--key", str(tmp_path / "k.key"), "--pub", str(tmp_path / "k.pub")])
    assert tool.main() == 0
    enc = (tmp_path / "k.key.enc").read_text()
    assert minisign_py.is_encrypted(enc) and (tmp_path / "k.key").exists()
    assert minisign_py.public_key_of(enc, "a long passphrase").key_id == minisign_py.load_public_key(pub).key_id
    assert "a long passphrase" not in enc


def test_encrypt_real_default_parameters():
    """The exact parameters encrypt_secret_key.py uses (minisign defaults, ~1 GiB scrypt), as on Sebastian's machine."""
    pub, sec = minisign_py.generate_keypair("t")
    enc = minisign_py.encrypt_secret(sec, "a real passphrase")
    k = minisign_py.load_public_key(pub)
    assert minisign_py.public_key_of(enc, "a real passphrase").key_id == k.key_id
    sig = minisign_py.sign(b"x", enc, "tc", password=lambda: "a real passphrase")
    assert minisign_py.verify(b"x", sig, [k]) == "tc"


def test_decrypt_secret_restores_original_bytes():
    pub, sec = minisign_py.generate_keypair("t")
    enc = minisign_py.encrypt_secret(sec, "pw for test", opslimit=524288, memlimit=16777216)
    assert minisign_py.decrypt_secret(enc, "pw for test") == sec
    with pytest.raises(minisign_py.MinisignError, match="wrong passphrase"):
        minisign_py.decrypt_secret(enc, "nope")
