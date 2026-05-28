# silroot-contracts

The on-chain layer for **Silroot** — a hardware root-of-trust that lets
autonomous AI agents transact within hardware-enforced limits. This repo holds
the ERC-4337 smart account, the session-key validation module, and the on-chain
money-bound policy. Solidity + Foundry.

> Protocol source of truth: [`silroot-spec`](../silroot-spec) (checked out as a
> sibling). When this repo and the spec disagree, the spec wins.

## The model

Funds live in an **ERC-4337 smart account**. A Silroot module's signing key is a
bounded **session key** on that account; the **owner key** enrolls/revokes
session keys and sets their policy. Resetting or losing a module never loses
funds — the owner just enrolls a replacement session key.

On-chain policy is the **last line of defense** and enforces only the hard money
bounds (per-tx cap, daily cap, allowlist, denylist, validUntil, enabled). The
richer policy — velocity, active hours, skills, escalation — stays **off-chain**
in the module/SDK. See [CLAUDE.md](CLAUDE.md) for the full on-chain/off-chain
split and the signing-scheme reconciliation.

## Layout

```
src/
  lib/Policy.sol               money-bound policy struct + enforcement
  SilrootSessionValidator.sol  ERC-4337 validation module (recover signer + enforce policy)
  SilrootAccount.sol           minimal ERC-4337 account using the validator
test/                          Foundry tests (happy path, reverts, fuzz, replay)
script/Deploy.s.sol            deploy script
```

## Signing & replay (resolves the spec's open question)

- Fund-moving signatures are **standard ERC-4337**: the session key signs the
  `userOpHash` and the validator recovers it with ECDSA secp256k1 (`ecrecover`).
- The off-chain Silroot SHA-256 digest over `{to, amount, skill, signer}` is a
  separate artifact for the module's local decision/escalation — **not** verified
  on-chain.
- **Replay protection is the ERC-4337 EntryPoint nonce.** No contract-level
  nonce or digest cache.

## Develop

```bash
git submodule update --init --recursive   # or: forge install
forge build
forge test
```

Dependencies (git submodules): `account-abstraction` (eth-infinitism, EntryPoint
v0.9), `openzeppelin-contracts`, `forge-std`.

## Deploy

```bash
ENTRY_POINT=0x... OWNER=0x... \
  forge script script/Deploy.s.sol --rpc-url "$RPC_URL" --broadcast
```

## License

Apache-2.0. See [LICENSE](LICENSE).
