// PoC-08: (a) bull.settle() state has NO integrity protection and resume()
// trusts it blindly; (b) the planDigest does not bind the release rule;
// (c) settle() never forwards acknowledgeFreezeAuthority on the agree() path,
// so the 29 Nov fix for paid 2c16101195 does not reach the settle flow.
// (a) The state object {phase, plan, planDigest, request} is handed to the
// caller (onState) and later passed back to resume(). Nothing authenticates
// it — no MAC, no signature, and resume() never recomputes planDigest from
// plan. Anyone who can modify the stored state (shared store, backup, logs)
// can rewrite request.to / amount / template / arbiter and resume() will
// execute the rewritten request. Paid EVM twin: fe3b4809b1 ($15, 22 Nov:
// settle state MAC does not cover request — tampered state swaps in an
// attacker arbiter). The Solana state has no MAC at all.
// (b) planDigest = sha256({route, buyer, seller, amountRaw, asset, policy})
// — no template, conditions, terms, arbiter or expiry. Two different release
// rules produce the same digest, so a dry-run approval is vacuous for the
// release rule. Paid EVM twin: 7a07652938 ($5, 22 Nov).
// (c) settle({acknowledgeFreezeAuthority: true, conditions: [...]}) drops the
// flag: #settle destructures it away and #settleRun calls agree() without it.
import * as h from "./harness.mjs";
import * as sdk from "../sdk/bull-solana-20261129-16c19398.mjs";
import { createHash } from "node:crypto";

const now = Math.floor(Date.now() / 1000);
const sha256hex = (s) => createHash("sha256").update(String(s), "utf8").digest("hex");

// ---------- (a) settle state tampering ----------
{
  const q = h.agreementQuote();
  const tx = h.buildAgreementTx(q);
  const serverTx = h.toServerTx(tx);
  const bodies = [];
  const fetch = h.mockFetch({
    "POST /api/v1/settle-plan": () => ({
      route: "agreement", buyer: h.payer.address, seller: h.payee.address,
      amountRaw: "10000000", asset: { mint: h.USDC }, sends: "nothing", steps: [], policy: { maxUsd: 100 },
    }),
    "POST /api/v1/agreements": (url, body) => {
      bodies.push(body);
      return {
        cluster: "mainnet-beta", kind: "agreement", agreementId: `${h.payer.address}:7`,
        feeLamports: "1000", steps: [{ name: "createAgreement", transaction: serverTx }],
      };
    },
  });
  const { client, sent } = h.makeClient(fetch);
  // dry run to obtain a state
  const { state } = await client.settle({ to: h.payee.address, amountUsd: 10, conditions: [{ type: "attest", by: h.arbiter.address }], terms: "test terms", expiryHours: 72, dryRun: true });
  console.log("state.request.to (original):", state.request.to);
  console.log("state.planDigest:", state.planDigest);
  // attacker rewrites the stored state: payee -> attacker, amount 10 -> 500
  const tampered = JSON.parse(JSON.stringify(state));
  tampered.request.to = h.attacker.address;
  tampered.request.usd = 500;
  tampered.plan.seller = h.attacker.address; // plan also rewritten, digest NOT recomputed
  // resume() with the tampered state re-runs #settleRun with state.request.
  // The (honest) server builds a fresh tx from the request it receives, so
  // the ix matches the TAMPERED request and the SDK's own checks pass: the
  // SDK cannot tell the state was rewritten, because nothing authenticates it.
  // To model that, the mock below builds the ix from the request body.
  const fetch2 = h.mockFetch({
    "POST /api/v1/settle-plan": () => ({
      route: "agreement", buyer: h.payer.address, seller: h.attacker.address,
      amountRaw: "500000000", asset: { mint: h.USDC }, sends: "nothing", steps: [], policy: { maxUsd: 100 },
    }),
    "POST /api/v1/agreements": (url, body) => {
      const q2 = h.agreementQuote({ payee: body.payee, amount: BigInt(Math.round(Number(body.amount) * 1e6)) });
      return {
        cluster: "mainnet-beta", kind: "agreement", agreementId: `${h.payer.address}:7`,
        feeLamports: "1000", steps: [{ name: "createAgreement", transaction: h.toServerTx(h.buildAgreementTx(q2)) }],
      };
    },
  });
  const c2 = h.makeClient(fetch2);
  try {
    const r = await c2.client.settle.resume(tampered);
    const ix = h.summarizeTx(c2.sent[0]).find((i) => i.name === "create_agreement");
    console.log("RESUMED with tampered state. id:", JSON.stringify(r.id));
    console.log("  SIGNED create_agreement: payee =", ix.payee, "| amount =", ix.amount, "(raw; 500 USDC = 500000000)");
    console.log("  original request was payee", h.payee.address, "amount 10 USDC. planDigest was never recomputed/verified on resume.");
  } catch (e) {
    console.log("resume REJECTED:", e.code, "-", e.message);
  }
}

// ---------- (b) planDigest does not bind the release rule ----------
{
  const digestOf = (plan) => sha256hex(JSON.stringify({ route: plan.route, buyer: plan.buyer, seller: plan.seller, amountRaw: plan.amountRaw, asset: plan.asset, policy: plan.policy }));
  const base = { route: "agreement", buyer: h.payer.address, seller: h.payee.address, amountRaw: "10000000", asset: { mint: h.USDC }, policy: { maxUsd: 100 } };
  const d1 = digestOf({ ...base, template: "arbiter_escrow", arbiter: h.arbiter.address, conditions: [{ type: "attest", by: h.arbiter.address }] });
  const d2 = digestOf({ ...base, template: "optimistic", arbiter: h.attacker.address, conditions: [{ type: "unless", by: h.attacker.address }] });
  console.log("planDigest(arbiter_escrow, arbiter=honest) == planDigest(optimistic, arbiter=attacker):", d1 === d2, "-> dry-run approval survives swapping the release rule/attester.");
}

// ---------- (c) settle() drops acknowledgeFreezeAuthority on the agree() path ----------
{
  const bodies = [];
  const q = h.agreementQuote();
  const tx = h.buildAgreementTx(q);
  const fetch = h.mockFetch({
    "POST /api/v1/settle-plan": () => ({
      route: "agreement", buyer: h.payer.address, seller: h.payee.address,
      amountRaw: "10000000", asset: { mint: h.USDC }, sends: "nothing", steps: [], policy: { maxUsd: 100 },
    }),
    "POST /api/v1/agreements": (url, body) => {
      bodies.push(body);
      return {
        cluster: "mainnet-beta", kind: "agreement", agreementId: `${h.payer.address}:7`,
        feeLamports: "1000", steps: [{ name: "createAgreement", transaction: h.toServerTx(tx) }],
      };
    },
  });
  const { client } = h.makeClient(fetch);
  try {
    await client.settle({ to: h.payee.address, amountUsd: 10, conditions: [{ type: "attest", by: h.arbiter.address }], terms: "test terms", expiryHours: 72, acknowledgeFreezeAuthority: true });
    const b = bodies[0];
    console.log("settle({acknowledgeFreezeAuthority: true}) -> POST /api/v1/agreements body has acknowledgeFreezeAuthority:", b.acknowledgeFreezeAuthority);
    console.log("  (agree() path drops it; only the template path forwards it via params spread, and only for delivery_vs_payment explicitly.)");
  } catch (e) {
    console.log("settle REJECTED:", e.code, "-", e.message);
  }
}
console.log("DONE poc-08");
