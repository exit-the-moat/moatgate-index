# TEST keys: not for real use

`test-index.key` is an **unencrypted test secret key** in Drawbridge's own test format (not a minisign secret key).
It signs `examples/local/index.json` so Drawbridge's fake mode and the tests can exercise signature checks. It
protects nothing. The real index key is made with the minisign CLI and stays offline with the maintainer.
