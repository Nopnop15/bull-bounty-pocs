# Bull bug-bounty PoCs

Reproducible proof-of-concept scripts for findings in a read-only security
audit of [Bull](https://www.bull.family) — the autonomous settlement layer
for the agentic economy — prepared for Bull's self-hosted bug bounty at
<https://www.bull.family/bounty> (audit date: 29 November 2026).

Bull is a non-custodial agent-to-agent settlement layer: agents agree terms,
funds sit in an escrow/agreement contract, and settlement happens only when
the agreed conditions are true. The SDKs' own threat model is that **the Bull
API server is untrusted** — every transaction it returns must be verified
locally before the wallet signs. These PoCs test exactly that verification
layer: a mocked "server" returns a malicious transaction, and the PoC shows
whether the SDK accepts it and hands it to `sendTransaction`.

## Safety — read this first

- **Everything here is mocked and read-only.** The "server" is a local mock
  `fetch`, the "wallet" is a mock `sendTransaction` that only records the
  transaction and returns a fake signature. **Nothing is signed, nothing is
  broadcast, no funds move, no mainnet RPC is contacted.**
- No real private keys, seeds, passwords, or user wallets are in this repo.
  `poc-pure.mjs` signs with the public Hardhat test key #0
  (`0xac0974…f3ff80`) — the standard, publicly documented Hardhat test
  account, test funds only. Solana PoCs generate fresh ephemeral keypairs
  in-memory.
- The addresses `0x1111…1111` / `0x2222…2222` in the PoCs are throwaway
  stand-ins, not real users.

## SDK versions audited

Bull publishes no public SDK git repo; the SDK is pinned `.mjs` files served
from <https://www.bull.family/sdk/versions.json>. These PoCs were written
against these exact versions — the SDK files themselves are **not** in this
repo (they are Bull's code); fetch them with `scripts/fetch-sdk.sh`, which
verifies the sha256 of each file.

| SDK | Version id | sha256 | Download URL |
|---|---|---|---|
| EVM SDK | `2026-11-28-6b43c5be` | `6b43c5be3cce4a1f0ac3206f51488731744ba973ebf9d40d2ebcac19340638bf` | <https://www.bull.family/sdk/v/2026-11-28-6b43c5be/bull.mjs> |
| Solana SDK | `2026-11-29-16c19398` | `16c19398d2ac2cdb93cf52613938e2a9ed02564aec7f131bb79fa9092ca9e627` | <https://www.bull.family/sdk/v/2026-11-29-16c19398/bull-solana.mjs> |

## Setup

```bash
git clone https://github.com/Nopnop15/bull-bounty-pocs.git
cd bull-bounty-pocs
bash scripts/fetch-sdk.sh   # downloads both SDK files into sdk/ and checks sha256
npm install                 # only needed for the EVM PoCs (viem)
```

Expected layout afterwards:

```
bull-bounty-pocs/
  poc/            # PoCs (this repo)
  sdk/
    bull-20261128-6b43c5be.mjs
    bull-solana-20261129-16c19398.mjs
```

## Running the PoCs

From `poc/`:

```bash
node poc-01-compute-price.mjs
node poc-02-double-create.mjs
node poc-bull-mock.mjs
node poc-pure.mjs
```

Solana PoCs (`poc-01`–`poc-11`, `harness.mjs`) need only Node.js ≥ 20 and the
Solana SDK file. EVM PoCs (`poc-bull-mock.mjs`, `poc-pure.mjs`) additionally
need `viem` (`npm install`). Each script prints `SENT` / `[SENT]` when the SDK
accepted the malicious server transaction, `BLOCKED` / `REJECTED` when its
verification caught it.

## PoC index

| File | Finding(s) | What it shows |
|---|---|---|
| `poc/poc-01-compute-price.mjs` | **SOL-01** — Medium | Compute-unit price/limit in server transactions is never checked: a 1,000,000,000-microLamport price instruction (0.25 SOL priority fee on a 10 USDC deal) is sent, as is a price instruction disguised under a `set_compute_unit_limit` name. No on-chain backstop exists. |
| `poc/poc-02-double-create.mjs` | **SOL-02** — Medium | Create flows inspect only the FIRST create instruction: a second 1,000 USDC agreement to an attacker, and a hidden `create_stream` (500 USDC, arbiter = attacker), ride along unchecked. |
| `poc/poc-03-fee-lamports.mjs` | **SOL-03** — Medium | The create instruction's `feeLamports` is never compared with the quoted fee (1,000 SOL vs a 1,000-lamport quote is sent). Caveat: whether the on-chain program re-checks it is not visible from the SDK. |
| `poc/poc-04-template-expiry.mjs` | **SOL-04** — Low–Medium | `deal()` never verifies expiry vs `expiryHours` (10-year expiry sent for a 72-hour deal) and `termsHash` is unchecked for multi-agreement templates. |
| `poc/poc-05-release-destination.mjs` | **SOL-05** — Medium | `release()` / `refund()` / `claim()` never verify the destination token account — payout redirected to an attacker's ATA in all three. Caveat: whether the on-chain program re-derives the destination ATA is not visible from the SDK. |
| `poc/poc-06-input-validation.mjs` | **SOL-06** — Low–Medium | Missing caller-input validation in create flows (14 cases: payee = USDC mint, self-arbiter, duplicate/unvotable quorum voters, cliff > duration, negative cliff, amount 0, nonce mismatch, swapped `payer_token`). Cases H/I/K/M/N are novel; A–G/J/L are residuals of already-paid reports. |
| `poc/poc-07-lowlevel-stream.mjs` | **SOL-07** — Low | Low-level stream builders encode any schedule with no sanity check (cliff > duration, step 0, negative values, i64 overflow, duration 0, amount 0). |
| `poc/poc-08-settle-state.mjs` | **SOL-08 / SOL-09 / SOL-10** — Medium/Low/Low | (a) `bull.settle()` state has no integrity protection — a tampered stored state (payee → attacker, 10 → 500 USDC) executes on `resume()`; (b) `planDigest` does not bind the release rule; (c) `settle()` drops `acknowledgeFreezeAuthority` on the `agree()` path. |
| `poc/poc-09-verifysteps.mjs` | **SOL-11** — Low | `verifySteps()` still ignores create-instruction data and does not require seller-consent ed25519 instructions; `create()`'s docstring still points users at it. |
| `poc/poc-10-fixed-checks.mjs` | — (regression checks) | Paid bugs that the 2026-11-29 SDK demonstrably rejects (all `REJECTED (fixed)`). Case Q is a new minor robustness bug found while testing the fixed paths: `buildStreamCreate()` throws on lowercase kind `"vesting"`. |
| `poc/poc-11-loose-time.mjs` | **SOL-12** — Low | `matchConditions` skips the time check in `loose` mode — `split_payment` / `recurring_payment` deals sent with `time_after = now + 30 days` although the template shape is immediate. |
| `poc/poc-bull-mock.mjs` | **EVM-F1–F4, F7–F9** — Minor | EVM SDK `Bull` class with fully mocked wallet/RPC/server (cases B1–B11): `deal()` verifies template conditions by kind/target only (B1–B5), `agree()` with no conditions skips verification (B6), burn/token-contract payees accepted (B7), `stream.create()` fee unchecked vs the 0.5% schedule (B8), bridge quote with no output floor (B9), DRAIN denylist bypassed by multicall batching (B10), multiple approvals + value steps (B11). |
| `poc/poc-pure.mjs` | **EVM-F5, F6, F10** — Minor | Pure exported verifiers of the EVM SDK (cases A1–A3): `verifySettlePlan` payee checks, `verifyPayoutPrefs` stale-record / nonce-reuse acceptance, settle-state MAC not binding `ref`. |
| `poc/harness.mjs` | — (shared) | Shared harness for the Solana PoCs: mock fetch/server, mock wallet, transaction builders. Not a finding by itself. |

## LIVE-C1 — live API finding (no script, curl reproduction)

`POST /api/v1/agreements` accepts the **payer as the attester**, while the
same API rejects the payee as attester and every template path rejects
payer/payee as arbiter. No SDK PoC — reproduce with curl (read-only,
dry-run build endpoint, no funds):

```bash
# Vulnerable case — returns HTTP 200 with approve + createAgreement steps:
curl -s -X POST https://www.bull.family/api/v1/agreements \
  -H 'Content-Type: application/json' \
  -d '{"payer":"0x1111111111111111111111111111111111111111",
       "payee":"0x2222222222222222222222222222222222222222",
       "asset":"usdg","amount":"1","chain":"robinhood","expiryHours":72,
       "conditions":[{"type":"attest","by":"0x1111111111111111111111111111111111111111"}]}'

# Controls — both correctly rejected with HTTP 400:
#  - same request with attest by = payee (0x2222…):
#    "the payee cannot be the one who confirms: they would release the funds
#     to themselves."
#  - arbiter_escrow template with arbiter = payer:
#    "arbiter must be a third wallet, not the payer or the payee."
```

The same acceptance was observed via the MCP tool `bull_agreement_create`.
Impact is bounded (the payer can only release funds to the payee), so this is
a minor finding.

## License

MIT — see `LICENSE`.
