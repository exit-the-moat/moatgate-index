"""Moatgate index tools: validate, pin a release, build index.json, check releases, verify and (TEST-only) sign.

    python tools/index_tools.py validate
    python tools/index_tools.py pin <plugin-repo-path> [--trust official] [--commit <sha>]
    python tools/index_tools.py build --out build/            # index.json from plugins/, boards.yaml, releases.yaml
    python tools/index_tools.py check-releases                # clone each release, compare commit + tree hash
    python tools/index_tools.py verify <dir> --key <pubkey>   # minisign signature of <dir>/index.json
    python tools/index_tools.py sign <dir> --key <secret key>   # minisign key (encrypted: asks for the passphrase)

The real index key's secret half stays outside every repo (maintainer only). The minisign CLI works too:
    minisign -S -s <secret key> -m index.json -t "moatgate-index <date>"

Tree hash (same definition as Moatgate's ``store/fetch.py``): sha256 over the sorted lines
``<path>\\0<sha256 of the blob bytes>\\n`` for every file in the commit.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import minisign_py as minisign  # noqa: E402  (a copy of moatgate/minisign.py; keep them in sync)


def git(*args: str, cwd: Path) -> str:
    return subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, check=True).stdout.decode()


def tree_hash_git(repo: Path, commit: str) -> str:
    lines = []
    for row in git("ls-tree", "-r", "--full-tree", commit, cwd=repo).splitlines():
        meta, path = row.split("\t", 1)
        _mode, typ, sha = meta.split()
        if typ != "blob":
            continue
        blob = subprocess.run(["git", "cat-file", "blob", sha], cwd=str(repo), capture_output=True, check=True).stdout
        lines.append(f"{path}\0{hashlib.sha256(blob).hexdigest()}\n")
    return hashlib.sha256("".join(sorted(lines)).encode()).hexdigest()


def blob_sha256(repo: Path, commit: str, path: str) -> str:
    data = subprocess.run(["git", "show", f"{commit}:{path}"], cwd=str(repo), capture_output=True, check=True).stdout
    return hashlib.sha256(data).hexdigest()


def load_yaml(p: Path):
    return yaml.safe_load(p.read_text(encoding="utf-8"))


def validate(root: Path = ROOT) -> list[str]:
    import jsonschema
    errs = []
    schemas = {n: json.loads((root / "schema" / f"{n}.schema.json").read_text()) for n in ("plugin", "releases",
                                                                                            "boards")}
    ids = set()
    for f in sorted((root / "plugins").glob("*.yaml")):
        d = load_yaml(f)
        for e in jsonschema.Draft202012Validator(schemas["plugin"]).iter_errors(d):
            errs.append(f"{f.name}: {'/'.join(map(str, e.path))}: {e.message}")
        if isinstance(d, dict):
            if d.get("id") != f.stem:
                errs.append(f"{f.name}: id '{d.get('id')}' must match the file name")
            if d.get("id") in ids:
                errs.append(f"{f.name}: duplicate id")
            ids.add(d.get("id"))
            vers = [r.get("version") for r in d.get("releases", [])]
            if len(vers) != len(set(vers)):
                errs.append(f"{f.name}: duplicate release versions")
    for name in ("releases", "boards"):
        d = load_yaml(root / f"{name}.yaml")
        for e in jsonschema.Draft202012Validator(schemas[name]).iter_errors(d):
            errs.append(f"{name}.yaml: {'/'.join(map(str, e.path))}: {e.message}")
    return errs


def build(root: Path, out: Path) -> Path:
    errs = validate(root)
    if errs:
        raise SystemExit("validation failed:\n" + "\n".join(errs))
    idx = {
        "schema": 1,
        "plugins": [load_yaml(f) for f in sorted((root / "plugins").glob("*.yaml"))],
        "boards": load_yaml(root / "boards.yaml")["boards"],
        "releases": load_yaml(root / "releases.yaml")["releases"],
    }
    out.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(idx, indent=2, sort_keys=False).encode()
    (out / "index.json").write_bytes(raw)
    return out / "index.json"


def pin(repo: Path, trust: str, commit: str | None, root: Path = ROOT) -> Path:
    """Add or update plugins/<id>.yaml with a release pinned to a commit of a local plugin checkout."""
    commit = commit or git("rev-parse", "HEAD", cwd=repo).strip()
    mf = "moatgate.yaml"
    try:
        git("cat-file", "-e", f"{commit}:{mf}", cwd=repo)
    except subprocess.CalledProcessError:
        mf = "drawbridge.yaml"  # releases from before the rename to Moatgate
    m = yaml.safe_load(git("show", f"{commit}:{mf}", cwd=repo))
    f = root / "plugins" / f"{m['id']}.yaml"
    entry = load_yaml(f) if f.exists() else {
        "id": m["id"], "name": m["display_name"], "summary": m.get("summary", ""), "modality": m["modality"],
        "repo": f"https://github.com/exit-the-moat/moatgate-plugin-{m['id']}", "maintainer": "exit-the-moat",
        "trust": trust, "code_licence": "Apache-2.0",
        "models": [{"repo": w["repo"], "licence": w.get("licence", "see model card"),
                    **({"size_gb": w["size_gb"]} if "size_gb" in w else {})} for w in m.get("models", [])],
        "releases": [],
    }
    req = m.get("requires", {})
    rel = {
        "version": m["version"], "tag": f"v{m['version']}", "commit": commit,
        "tree_sha256": tree_hash_git(repo, commit), "manifest_sha256": blob_sha256(repo, commit, mf),
        "plugin_api": req.get("plugin_api", 1), "moatgate": req.get("moatgate", ">=0.1"),
        "runtime": req.get("runtime", "none"),
        **({"firmware": req["firmware"]} if req.get("firmware") else {}),
        **({"tt_kmd": req["tt_kmd"]} if req.get("tt_kmd") else {}),
        "boards": req.get("boards", []),
        **({"cache_gb": m["cache_gb"]} if m.get("cache_gb") else {}),
        "topologies": [{k: t[k] for k in ("name", "cards", "links", "card_dram_gb", "host_ram_gb") if k in t}
                       for t in m["topologies"]],
        "artifacts": [], "yanked": False,
    }
    entry["releases"] = [r for r in entry["releases"] if r["version"] != rel["version"]] + [rel]
    f.write_text(yaml.safe_dump(entry, sort_keys=False, width=120), encoding="utf-8")
    return f


def check_releases(root: Path = ROOT) -> list[str]:
    """Clone each release's repo, check the commit exists and the tree hash matches. Unreachable repos are reported
    as warnings (e.g. before the plugin repos are public)."""
    msgs = []
    for f in sorted((root / "plugins").glob("*.yaml")):
        d = load_yaml(f)
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "repo"
            p = subprocess.run(["git", "clone", "--quiet", "--no-checkout", d["repo"], str(dest)], capture_output=True,
                               env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
            if p.returncode:
                msgs.append(f"WARN {d['id']}: {d['repo']} not reachable; releases not checked")
                continue
            for r in d["releases"]:
                try:
                    th = tree_hash_git(dest, r["commit"])
                except subprocess.CalledProcessError:
                    msgs.append(f"FAIL {d['id']} {r['version']}: commit {r['commit']} not found")
                    continue
                if th != r["tree_sha256"]:
                    msgs.append(f"FAIL {d['id']} {r['version']}: tree hash {th} != {r['tree_sha256']}")
                else:
                    msgs.append(f"OK   {d['id']} {r['version']}")
    return msgs


def default_signing_key() -> Path:
    """Plain key first (the maintainer keeps it locally), then the encrypted one; new folder first, then the old one."""
    home = Path(os.environ.get("USERPROFILE") or Path.home())
    cands = [home / ".moatgate/index-signing/moatgate-index.key", home / ".drawbridge/index-signing/drawbridge-index.key"]
    for c in cands + [c.with_name(c.name + ".enc") for c in cands]:
        if c.is_file():
            return c
    raise SystemExit("no signing key found; pass --key")


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("validate")
    b = sub.add_parser("build")
    b.add_argument("--out", default="build")
    pn = sub.add_parser("pin")
    pn.add_argument("repo")
    pn.add_argument("--trust", default="official")
    pn.add_argument("--commit")
    sub.add_parser("check-releases")
    v = sub.add_parser("verify")
    v.add_argument("dir")
    v.add_argument("--key", required=True, action="append")
    s = sub.add_parser("sign")
    s.add_argument("dir")
    s.add_argument("--key", default=None, help="default: the plain key if present, else the .enc, in ~/.moatgate (then ~/.drawbridge)")
    a = ap.parse_args()
    if a.cmd == "validate":
        errs = validate()
        print("\n".join(errs) or "OK")
        sys.exit(1 if errs else 0)
    if a.cmd == "build":
        print(build(ROOT, Path(a.out)))
    elif a.cmd == "pin":
        print(pin(Path(a.repo), a.trust, a.commit))
    elif a.cmd == "check-releases":
        msgs = check_releases()
        print("\n".join(msgs))
        sys.exit(1 if any(m.startswith("FAIL") for m in msgs) else 0)
    elif a.cmd == "verify":
        d = Path(a.dir)
        keys = [minisign.load_public_key(Path(k).read_text()) for k in a.key]
        print("OK, trusted comment:", minisign.verify((d / "index.json").read_bytes(),
                                                      (d / "index.json.minisig").read_text(), keys))
    elif a.cmd == "sign":
        import datetime
        d = Path(a.dir)
        ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        tc = f"moatgate-index {ts} file:index.json"
        import getpass
        if not a.key:
            a.key = str(default_signing_key())
            print("using key:", a.key)
        sec = Path(a.key).read_text()
        ask = (lambda: getpass.getpass(f"Passphrase for {a.key}: ")) if minisign.is_encrypted(sec) else None
        sig = minisign.sign((d / "index.json").read_bytes(), sec, tc, password=ask)
        # check against the published key before writing anything
        minisign.verify((d / "index.json").read_bytes(), sig,
                        [minisign.load_public_key((ROOT / "keys" / "moatgate-index.pub").read_text())])
        (d / "index.json.minisig").write_bytes(sig.encode())
        print("signed and verified against keys/moatgate-index.pub:", d / "index.json.minisig")

if __name__ == "__main__":
    main()
