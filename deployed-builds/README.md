# Older deployed build

One in-scope mainnet contract runs a build older than
[`../contracts`](../contracts).
The directory here holds the source files that build compiled from, taken from
the commit that was live when it was deployed. As in `contracts/`, a few
comments were edited for publication; the code is unchanged.

| Directory | Deployed | Contracts | Mainnet addresses |
| --- | --- | --- | --- |
| `2026-07-18/` | 2026-07-18 | `SignatureVerifier` | the MarginBank withdrawal verifier, `0xd1bed9ff7d14dad059e124645b86dc5d5463c2ed` |

It has a Foundry profile in [`../foundry.toml`](../foundry.toml). The check
compares every in-scope contract, so run all three builds from the repository
root first:

```sh
forge build
FOUNDRY_PROFILE=forwarder forge build contracts/MinimalForwarder.sol
FOUNDRY_PROFILE=deployed-2026-07-18 forge build
python3 scripts/verify-mainnet.py
```

The build uses 1,000,000 optimizer runs.
