# moatgate-index

Signed plugin registry for [Moatgate](https://github.com/exit-the-moat/moatgate).

Moatgate fetches `index.json`, verifies its `minisign` signature against the embedded public key, and installs plugins only at pinned commits whose computed tree hash matches.

## Signing Key

Public key (`keys/moatgate-index.pub`, also bundled in Moatgate):

```text
untrusted comment: minisign public key B36BBD3104EF4DD4 (moatgate-index)
RWTUTe8EMb1rs1NHV8LdaNCETtKMT5XqpQrwbQQER4TpKeiyfQf7voPC
```

Verify locally:

```sh
minisign -Vm index.json -P RWTUTe8EMb1rs1NHV8LdaNCETtKMT5XqpQrwbQQER4TpKeiyfQf7voPC
```

The secret key is stored offline, encrypted with `scrypt` via `tools/encrypt_secret_key.py`.

## Repository Layout

| Path | Purpose |
| --- | --- |
| `plugins/<id>.yaml` | Per-plugin metadata: repository URL, maintainer, trust level, model licenses, and pinned releases (commit, tree SHA-256, manifest SHA-256) |
| `boards.yaml` | Hardware specs used for VRAM/fit checks (Blackhole `p150a`: `33.9 GB` usable DRAM) |
| `releases.yaml` | Moatgate release versions, container digests, and supported `plugin_api` ranges |
| `schema/` | JSON Schemas validated in CI |
| `index.json`, `index.json.minisig` | Generated registry and `minisign` signature |
| `keys/moatgate-index.pub` | Public signing key |
| `tools/index_tools.py` | CLI for `pin`, `validate`, `build`, `check-releases`, `sign`, and `verify` |
| `tests/keys/` | Throwaway test key pair used only by unit tests |

## Trust Levels

- `official` — Exit the Moat plugins (currently 14 published plugins)
- `community` — Third-party plugins added via PR
- `experimental` — Early or work-in-progress plugins

PR review checks the manifest, licenses, build steps, and commit pin; it is not a full line-by-line code audit.

## Updating or Adding a Plugin

```sh
python -m venv .venv
.venv/bin/pip install pyyaml jsonschema cryptography pytest
python tools/index_tools.py pin ../moatgate-plugin-<id>
python tools/index_tools.py validate
python tools/index_tools.py check-releases
```

After merge, rebuild and re-sign:

```sh
python tools/index_tools.py build
python tools/index_tools.py sign build
cp build/index.json build/index.json.minisig .
python tools/index_tools.py verify --key keys/moatgate-index.pub .
```

## License

Licensed under the **Moatgate Personal Use License (v1.1)** — see [LICENSE](LICENSE) (personal non-commercial use, Patreon Beta commercial exception, and Section 0 Anthropic exclusion).
