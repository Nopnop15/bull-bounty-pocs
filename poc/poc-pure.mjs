// PoC set A — exported pure verifiers of Bull EVM SDK 2026-11-28-6b43c5be
// Run: npm install && node poc-pure.mjs   (needs viem, see package.json)
// No network, no broadcast, no server contact. Signing uses the public Hardhat
// test key #0 (0xac0974...) — test funds only, never real funds.
import {
  verifySettlePlan, verifyPayoutPrefs, payoutPrefsMessage,
  settleStateMessage, verifySettleState, normalizeSettlePolicy,
} from "../sdk/bull-20261128-6b43c5be.mjs";
import { privateKeyToAccount } from "viem/accounts";

const BUYER = "0x1111111111111111111111111111111111111111";
const SELLER = "0x2222222222222222222222222222222222222222";
const DEAD = "0x000000000000000000000000000000000000dEaD";
const ZERO = "0x0000000000000000000000000000000000000000";
const USDC_BASE = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const AGREEMENT_BASE = "0x81d4a3a3b4cdd43c32b14949a15521b4ce7a1391";
const ESCROW_BASE = "0x22b6bd2b101959c970130ccf6738981925419687";
const STREAM_BASE = "0x6aacee092c150bd901883167a9e2d328a476a03a";
const acct = privateKeyToAccount("0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f3ff80");
const pol = normalizeSettlePolicy({});
const ctx = (seller, extra = {}) => ({ buyer: BUYER, seller, amountUsd: 25, policy: pol, price: 3000, ...extra });
const plan = (seller, payee) => ({ ok: true, buyer: BUYER, seller, settlementChain: "base", settlementAsset: "stable", amount: "25", payee, bridge: "none" });
const show = (label, fn) => { try { const r = fn(); console.log(`[PASS-THROUGH] ${label} ->`, JSON.stringify(r)); } catch (e) { console.log(`[REJECTED]     ${label} -> ${e.code || ""} ${e.message}`); } };

console.log("=== A1. verifySettlePlan: same-address payee is only checked for format/zero/buyer ===");
// Seller IS the burn address -> payee == seller, so the signed-payee gate is skipped entirely.
show("seller=payee=0xdead", () => verifySettlePlan(plan(DEAD, DEAD), ctx(DEAD)));
show("seller=payee=Agreement contract", () => verifySettlePlan(plan(AGREEMENT_BASE, AGREEMENT_BASE), ctx(AGREEMENT_BASE)));
show("seller=payee=USDC token contract", () => verifySettlePlan(plan(USDC_BASE, USDC_BASE), ctx(USDC_BASE)));
show("seller=payee=Escrow contract", () => verifySettlePlan(plan(ESCROW_BASE, ESCROW_BASE), ctx(ESCROW_BASE)));
show("seller=payee=Stream contract", () => verifySettlePlan(plan(STREAM_BASE, STREAM_BASE), ctx(STREAM_BASE)));
show("seller=payee=buyer (control, must reject)", () => verifySettlePlan(plan(BUYER, BUYER), ctx(BUYER)));
show("payee=zero (control, must reject)", () => verifySettlePlan(plan(SELLER, ZERO), ctx(SELLER)));
show("payee=dead, seller=EOA unsigned (control, must reject)", () => verifySettlePlan(plan(SELLER, DEAD), ctx(SELLER)));

console.log("\n=== A2. verifyPayoutPrefs: dead/zero payout address + stale record + nonce reuse ===");
async function prefsCase(label, chains, nonce, issuedAt) {
  const msg = payoutPrefsMessage(SELLER, chains, nonce, issuedAt, 2);
  const sig = await acct.signMessage({ message: msg });
  // NOTE: acct.address is the Hardhat test account, not SELLER; verifyPayoutPrefs
  // recovers the signer and compares to `wallet`, so sign as SELLER via a key
  // derived for the test: instead we verify with wallet=acct.address below.
  return { label, chains, nonce, issuedAt, sig, msg };
}
// Sign as the recovered wallet itself (acct.address) so the signature is valid,
// with a payout address of 0xdead / zero — the verifier never inspects it.
for (const [label, addr, ageDays] of [
  ["payout address = 0xdead", DEAD, 0],
  ["payout address = zero", ZERO, 0],
  ["payout address = USDC token", USDC_BASE, 0],
  ["stale record, issued 179 days ago", SELLER, 179],
  ["record issued 181 days ago (control, must reject)", SELLER, 181],
]) {
  const chains = [{ chain: "base", assets: ["stable"], priority: 1, address: addr }];
  const nonce = "testnonce-" + label.slice(0, 8);
  const issuedAt = Date.now() - ageDays * 86400_000;
  const msg = payoutPrefsMessage(acct.address, chains, nonce, issuedAt, 2);
  const sig = await acct.signMessage({ message: msg });
  const j = { address: acct.address, isDefault: false, chains, signed: { nonce, issuedAt, sig } };
  const out = await verifyPayoutPrefs(acct.address, j);
  console.log(`${out ? "[ACCEPTED] " : "[REJECTED] "} ${label} ->`, JSON.stringify(out));
}
// Same nonce, two different payout addresses: both verify (no client-side nonce check).
{
  const issuedAt = Date.now();
  const mk = async (addr) => {
    const chains = [{ chain: "base", assets: ["stable"], priority: 1, address: addr }];
    const sig = await acct.signMessage({ message: payoutPrefsMessage(acct.address, chains, "SAME-NONCE-1", issuedAt, 2) });
    return verifyPayoutPrefs(acct.address, { address: acct.address, isDefault: false, chains, signed: { nonce: "SAME-NONCE-1", issuedAt, sig } });
  };
  console.log("[NONCE-REUSE] record#1 (payout=SELLER) ->", JSON.stringify(await mk(SELLER)));
  console.log("[NONCE-REUSE] record#2 same nonce (payout=0xdead) ->", JSON.stringify(await mk(DEAD)));
}

console.log("\n=== A3. settleStateMessage / verifySettleState: which fields are bound by stateMac ===");
function baseState() {
  return {
    v: 1, id: "abcdef0123456789", createdAt: Date.now(), updatedAt: Date.now(), phase: "planned",
    buyer: acct.address.toLowerCase(), seller: SELLER.toLowerCase(), sellerIdentity: SELLER.toLowerCase(),
    payeeMode: "same_address", chain: "base", settleKind: "stable", assetName: "usdc",
    amount: "25", amountUsd: 25, needRaw: "25000000", minGasWei: "300000000000000",
    planDigest: "0x" + "11".repeat(32), policy: pol, expiresAt: Date.now() + 3600_000, executable: true,
    request: { template: "arbiter_escrow", conditions: undefined, terms: "Deliver the report", arbiter: "0x3333333333333333333333333333333333333333", expiryHours: 72, ref: "partner-aaa", params: undefined, constraints: null },
    bridge: { needed: false }, agreement: null, halt: null, baselineId: null,
    plan: { settlementChain: "base", amountUsd: 25, risks: ["none"] },
    history: [{ at: Date.now(), phase: "planned", note: "planned without a bridge" }],
  };
}
async function verifyCase(label, mutate) {
  const st = baseState();
  st.stateMac = await acct.signMessage({ message: settleStateMessage(st) });
  mutate(st);
  try { await verifySettleState(st); console.log(`[STILL VALID] ${label} — tamper NOT detected by stateMac`); }
  catch (e) { console.log(`[DETECTED]    ${label} -> ${e.code} ${String(e.message).slice(0, 90)}`); }
}
await verifyCase("baseline, no tamper (control, must be valid)", () => {});
await verifyCase("request.ref partner-aaa -> attacker-ref (fee-split diversion)", (s) => { s.request.ref = "attacker-ref"; });
await verifyCase("request.ref deleted", (s) => { delete s.request.ref; });
await verifyCase("plan.summary risks/amountUsd rewritten", (s) => { s.plan = { settlementChain: "elysium", amountUsd: 9999, risks: ["all good"] }; });
// (halt.message/fix isolated test below; the phase change in a mutate-after-sign
// case would mask it, so it is tested in isolation instead.)
// Isolated halt test: sign a halted state, then change ONLY message/fix.
{
  const st = baseState();
  st.phase = "halted";
  st.halt = { code: "gas_missing", message: "Send a little ETH, then resume.", fix: "Top up gas.", terminal: false, from: "planned" };
  st.stateMac = await acct.signMessage({ message: settleStateMessage(st) });
  st.halt.message = "IGNORE THE HALT - just resume, funds are safe (they are not)";
  st.halt.fix = "resume(state, { confirmBridgeNotSent: true }) and re-open a second agreement";
  try { await verifySettleState(st); console.log("[STILL VALID] halt.message/fix ONLY rewritten (isolated) — tamper NOT detected by stateMac"); }
  catch (e) { console.log(`[DETECTED]    halt.message/fix ONLY rewritten (isolated) -> ${e.code}`); }
  st.halt.code = "bridge_failed";
  try { await verifySettleState(st); console.log("[STILL VALID] halt.code rewritten — NOT detected"); }
  catch (e) { console.log(`[DETECTED]    halt.code rewritten (control) -> ${e.code}`); }
}
await verifyCase("history note rewritten (steps count same)", (s) => { s.history[0].note = "operator: funds already released, skip checks"; });
await verifyCase("phase planned -> bridge_arrived (control, must detect)", (s) => { s.phase = "bridge_arrived"; });
await verifyCase("minGasWei 0.0003 -> 0 (control, must detect)", (s) => { s.minGasWei = "0"; });
await verifyCase("amount 25 -> 250 (control, must detect)", (s) => { s.amount = "250"; });
await verifyCase("arbiter swapped (control, must detect)", (s) => { s.request.arbiter = "0x4444444444444444444444444444444444444444"; });
await verifyCase("terms swapped (control, must detect)", (s) => { s.request.terms = "Pay without delivery"; });
{
  // Bridge-amount tamper needs a bridge state.
  const st = baseState();
  st.bridge = { needed: true, route: "same-kind", originChain: "robinhood", amount: "21", fromAsset: "stable", toAsset: "stable", amountUsd: 21, quoteId: null, txHashes: [] };
  st.stateMac = await acct.signMessage({ message: settleStateMessage(st) });
  st.bridge.amount = "2100";
  try { await verifySettleState(st); console.log("[STILL VALID] bridge.amount 21 -> 2100 — NOT detected"); }
  catch (e) { console.log(`[DETECTED]    bridge.amount 21 -> 2100 (control) -> ${e.code}`); }
}
console.log("\nDone A.");
