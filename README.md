# drawbridge-index

The plugin index of [Drawbridge](https://github.com/exit-the-moat/drawbridge): which plugins exist, where their code
lives, and exactly which commit each release is. Drawbridge downloads `index.json`, refuses it unless its minisign
signature verifies, and fetches plugin code only at the pinned commits (checking a tree hash it computes itself).

## Signing key

`index.json` is signed with this minisign key (also in `keys/drawbridge-index.pub` and built into Drawbridge):

```
untrusted comment: minisign public key B36BBD3104EF4DD4 (drawbridge-index)
RWTUTe8EMb1rs1NHV8LdaNCETtKMT5XqpQrwbQQER4TpKeiyfQf7voPC
```

Check it yourself: `minisign -Vm index.json -P RWTUTe8EMb1rs1NHV8LdaNCETtKMT5XqpQrwbQQER4TpKeiyfQf7voPC`

The secret key is kept by the maintainer outside every repository, encrypted with a passphrase in minisign's own
format (scrypt). `tools/encrypt_secret_key.py` does that encryption (passphrase via getpass, checked by decrypting
the result before it offers to delete the unencrypted key); `tools/index_tools.py sign` asks for the passphrase. A key
rotation needs a Drawbridge release that carries both keys for a while.

## Layout

| Path | What |
|---|---|
| `plugins/<id>.yaml` | one file per plugin: repo, maintainer, trust level, model licences, releases (commit + tree hash + manifest hash) |
| `boards.yaml` | board facts for the fit check (p150a usable DRAM 33.9 GB, measured in Episode 0) |
| `releases.yaml` | Drawbridge releases: version, image digest, supported `plugin_api` range (empty until the first release) |
| `schema/` | JSON Schemas for the files above; CI validates every PR |
| `index.json`, `index.json.minisig` | the generated index and its signature |
| `keys/drawbridge-index.pub` | the public key above |
| `tools/index_tools.py` | validate, pin a release from a plugin checkout, build `index.json`, check releases, sign, verify |
| `tests/keys/` | a TEST key pair for the tool tests only (protects nothing; see its README) |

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

Open a PR. After review and merge, the maintainer rebuilds and signs:

```sh
python tools/index_tools.py build --out .
python tools/index_tools.py sign . --key <secret key>          # or: minisign -S -s <key> -m index.json
python tools/index_tools.py verify . --key keys/drawbridge-index.pub
```

CI checks that the committed signature verifies and that `index.json` matches the sources.

## Only published workloads

The index lists only plugins whose episode is published. Unpublished work runs as a local, unsigned plugin folder on
the owner's box and never appears here.

## Status

The three entries (`qwen38-27b`, `drama3`, `whisper`) are pinned to commits of plugin repos that are not public yet;
`check-releases` reports them as unreachable until they are.

Licence: Apache-2.0.
