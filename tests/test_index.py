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
    pub = minisign_py.load_public_key((ROOT / "keys" / "drawbridge-index.pub").read_text())
    raw = (ROOT / "index.json").read_bytes()
    minisign_py.verify(raw, (ROOT / "index.json.minisig").read_text(), [pub])
    assert json.loads(raw) == json.loads((index_tools.build(ROOT, ROOT / "build")).read_bytes())
