# moatgate-index

The plugin index of [Moatgate](https://github.com/exit-the-moat/moatgate): which plugins exist, where their code
lives, and exactly which commit each release is. Moatgate downloads `index.json`, refuses it unless its minisign
signature verifies, and fetches plugin code only at the pinned commits (checking a tree hash it computes itself).

## Signing key

`index.json` is signed with this minisign key (also in `keys/moatgate-index.pub` and built into Moatgate):

```
untrusted comment: minisign public key B36BBD3104EF4DD4 (moatgate-index)
RWTUTe8EMb1rs1NHV8LdaNCETtKMT5XqpQrwbQQER4TpKeiyfQf7voPC
```

Check it yourself: `minisign -Vm index.json -P RWTUTe8EMb1rs1NHV8LdaNCETtKMT5XqpQrwbQQER4TpKeiyfQf7voPC`

The secret key is kept by the maintainer outside every repository, encrypted with a passphrase in minisign's own
format (scrypt). `tools/encrypt_secret_key.py` does that encryption (passphrase via getpass, checked by decrypting
the result before it offers to delete the unencrypted key); `tools/index_tools.py sign` asks for the passphrase. `tools/decrypt_secret_key.py` restores the plain key from the encrypted one (getpass, checked against the public key, never overwrites without `--force`). A key
rotation needs a Moatgate release that carries both keys for a while.

## Layout

| Path | What |
|---|---|
| `plugins/<id>.yaml` | one file per plugin: repo, maintainer, trust level, model licences, releases (commit + tree hash + manifest hash) |
| `boards.yaml` | board facts for the fit check (p150a usable DRAM 33.9 GB, measured in Episode 0) |
| `releases.yaml` | Moatgate releases: version, image digest, supported `plugin_api` range (empty until the first release) |
| `schema/` | JSON Schemas for the files above; CI validates every PR |
| `index.json`, `index.json.minisig` | the generated index and its signature |
| `keys/moatgate-index.pub` | the public key above |
| `tools/index_tools.py` | validate, pin a release from a plugin checkout, build `index.json`, check releases, sign, verify |
| `tests/keys/` | a TEST key pair for the tool tests only (protects nothing; see its README) |

## Trust levels

`official` (Exit the Moat's own plugins), `community` (third-party, added by a reviewed PR), `experimental`. A review
checks the manifest, licences, build steps and the commit pin; it doesn't audit all of the code. Installing a plugin
means trusting its authors, and Moatgate's install screen says so.

## Adding or updating a plugin release

```sh
python -m venv .venv && .venv/bin/pip install pyyaml jsonschema cryptography pytest
python tools/index_tools.py pin ../moatgate-plugin-<id>      # writes commit, tree hash, manifest hash
python tools/index_tools.py validate
python tools/index_tools.py check-releases                     # clones each repo and recomputes the tree hash
```

Open a PR. After review and merge, the maintainer rebuilds and signs:

```sh
python tools/index_tools.py build --out .
python tools/index_tools.py sign .     # plain key if present, else the .enc (asks for the passphrase)
python tools/index_tools.py verify . --key keys/moatgate-index.pub
```

CI checks that the committed signature verifies and that `index.json` matches the sources.

## Only published workloads

The index lists only plugins whose episode is published. Unpublished work runs as a local, unsigned plugin folder on
the owner's box and never appears here.

## Status

The three entries (`qwen38-27b`, `drama3`, `whisper`) are pinned to commits of plugin repos that are not public yet;
`check-releases` reports them as unreachable until they are.

Licence: Exit the Moat Public License v1.0 (Apache-2.0 terms with Anthropic Exclusion — see [LICENSE](LICENSE)). **Anthropic PBC and any AI models created or operated by Anthropic** (Claude, Fable, Opus, Sonnet, Haiku, etc.) are strictly prohibited from accessing, training on, or using any part of this repository — in response to Anthropic's [December 18, 2026 announcement](https://www.anthropic.com/news/expanding-safeguards-ai-research) and [Exit the Moat Episode 7](https://youtu.be/hUXQGK12asw).
