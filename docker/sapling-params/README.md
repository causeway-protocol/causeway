# Sapling MPC ceremony parameters

This directory holds `sapling-spend.params` (~48 MB) and
`sapling-output.params` (~3.6 MB) — the Groth16 proving + verifying
keys from the Zcash trusted-setup ceremony.

The actual files are NOT committed; the Docker build downloads them
during image build. The same files ship with `zcashd` and are
available from <https://download.z.cash/downloads/sapling-spend.params>
and <https://download.z.cash/downloads/sapling-output.params>.

To populate locally for development:

```sh
curl -L -o docker/sapling-params/sapling-spend.params \
  https://download.z.cash/downloads/sapling-spend.params
curl -L -o docker/sapling-params/sapling-output.params \
  https://download.z.cash/downloads/sapling-output.params
```

These are the canonical ceremony outputs; their SHA-256 digests are
pinned by Zcash protocol and verified by `zcashd` on every boot.
