# drawbridge-index

The plugin index of [Drawbridge](https://github.com/exit-the-moat/drawbridge): which plugins exist, where their code
lives, and exactly which commit each release is. Drawbridge downloads `index.json`, refuses it unless its minisign
signature verifies, and fetches plugin code only at the pinned commits (checking a tree hash it computes itself).

## Layout

| Path | What |
|---|---|
| `plugins/<id>.yaml` | one file per plugin: repo, maintainer, trust level, model licences, releases (commit + tree hash + manifest hash) |
| `boards.yaml` | board facts for the fit check (p150a usable DRAM 33.9 GB, measured in Episode 0) |
| `releases.yaml` | Drawbridge releases: version, image digest, supported `plugin_api` range (empty until the first release) |
| `schema/` | JSON Schemas for the files above; CI validates every PR |
| `tools/index_tools.py` | validate, pin a release from a plugin checkout, build `index.json`, check releases, verify signatures |
| `examples/local/` | an index built from this repo and signed with the **TEST** key, for Drawbridge's fake mode |
| `tests/keys/` | the TEST key pair (protects nothing; see its README) |

## Trust levels

`official` (Exit the Moat's own plugins), `community` (third-party, added by a reviewed PR), `experimental`. A review
checks the manifest, licences, build steps and the commit pin; it doesn't audit all of the code. Installing a plugin
means trusting its authors, and Drawbridge's install screen says so.

## Adding or updating a plugin release

```sh
python -m venv .venv && .venv/bin/pip install pyyaml jsonschema cryptography pytest
python tools/index_tools.py pin ../drawbridge-plugin-<id>      # writes commit, tree hash, manifest hash
python tools/index_tools.py validate
python tools/index_tools.py check-releases                     # clones each repo and recomputes the tree hash
```

Open a PR. After review and merge, the maintainer builds and signs the index offline:

```sh
python tools/index_tools.py build --out build/
minisign -S -s <secret key> -m build/index.json -t "drawbridge-index <date>"
```

The real public key goes to `keys/drawbridge-index.pub` and into every Drawbridge release. **It doesn't exist yet**: the
private key is created and kept offline by the maintainer. A key rotation needs a Drawbridge release that carries both
keys for a while.

## Only published workloads

The index lists only plugins whose episode is published. Unpublished work runs as a local, unsigned plugin folder on
the owner's box and never appears here.

## Status

The three entries (`qwen38-27b`, `drama3`, `whisper`) are pinned to **local commits** of plugin repos that are not
published yet; `check-releases` reports them as unreachable until they are.

Licence: Apache-2.0.
