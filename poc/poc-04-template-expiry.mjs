// PoC-04: deal() (templates) never verifies the agreement expiry against the
// expiryHours the caller asked for. #checkTemplate calls #checkAgreementStep
// with checkExpiry: false, so the ONLY expiry check is "not in the past".
// A server can set a 10-year expiry on a 72-hour deal: the payer cannot get a
// refund until expiry, so funds sit locked far beyond the agreed window.
// Bonus: for multi-agreement templates (milestones / recurring / split) the
// termsHash is ALSO unchecked (checkTerms: exact = false), so the on-chain
// agreements can commit to different terms than the caller passed.
import * as h from "./harness.mjs";

const now = Math.floor(Date.now() / 1000);

// --- Case A: arbiter_escrow, asked 72h, server sets expiry now + 10 years ---
{
  const q = h.agreementQuote({ expiry: BigInt(now + 10 * 365 * 86400) });
  const tx = h.buildAgreementTx(q);
  const serverTx = h.toServerTx(tx);
  const fetch = h.mockFetch({
    "POST /api/v1/templates": () => ({
      cluster: "mainnet-beta", agreementId: `${h.payer.address}:7`,
      feeLamports: "1000", steps: [{ name: "createAgreement", transaction: serverTx }],
    }),
  });
  const { client, sent } = h.makeClient(fetch);
  try {
    const id = await client.deal("arbiter_escrow", { payee: h.payee.address, asset: "usdc", amount: "10", arbiter: h.arbiter.address, terms: "test terms", expiryHours: 72 });
    const c = h.summarizeTx(sent[0]).find((i) => i.name === "create_agreement");
    const years = (Number(c.expiry) - now) / (365 * 86400);
    console.log("CASE A SENT. id:", id, "| asked expiryHours: 72 | ix expiry in years:", years.toFixed(1));
  } catch (e) { console.log("CASE A REJECTED:", e.code, "-", e.message); }
}

// --- Case B: milestones, termsHash replaced with garbage (checkTerms: false) ---
{
  const q = h.agreementQuote({ termsHash: "ab".repeat(32) }); // NOT sha256("test terms")
  const tx = h.buildAgreementTx(q);
  const serverTx = h.toServerTx(tx);
  const fetch = h.mockFetch({
    "POST /api/v1/templates": () => ({
      cluster: "mainnet-beta",
      milestones: [{ agreementId: `${h.payer.address}:7` }, { agreementId: `${h.payer.address}:7` }],
      feeLamports: "1000",
      steps: [
        { name: "createAgreement", transaction: serverTx },
        { name: "createAgreement", transaction: serverTx },
      ],
    }),
  });
  const { client, sent } = h.makeClient(fetch);
  try {
    // milestones=2, amount "10" total; both steps carry the same 10-USDC ix,
    // so the sum check (sum<=total, total-sum<=n*micro) FAILS on amounts...
    // use two 5-USDC ixs instead.
    const q5 = h.agreementQuote({ termsHash: "ab".repeat(32), amount: 5_000_000n });
    const tx5 = h.buildAgreementTx(q5);
    const stx5 = h.toServerTx(tx5);
    const fetch2 = h.mockFetch({
      "POST /api/v1/templates": () => ({
        cluster: "mainnet-beta",
        milestones: [{ agreementId: `${h.payer.address}:7` }, { agreementId: `${h.payer.address}:7` }],
        feeLamports: "1000",
        steps: [
          { name: "createAgreement", transaction: stx5 },
          { name: "createAgreement", transaction: stx5 },
        ],
      }),
    });
    const { client: c2, sent: s2 } = h.makeClient(fetch2);
    const ids = await c2.deal("milestones", { payee: h.payee.address, asset: "usdc", amount: "10", milestones: 2, arbiter: h.arbiter.address, terms: "test terms", expiryHours: 72 });
    console.log("CASE B SENT. ids:", JSON.stringify(ids), "| termsHash in ix is 0xabab... (garbage), caller terms were 'test terms' — never compared for milestones.");
    void client; void sent;
  } catch (e) { console.log("CASE B REJECTED:", e.code, "-", e.message); }
}

// --- Case C: control — agree() (non-template) DOES check expiry ---
{
  const q = h.agreementQuote({ expiry: BigInt(now + 10 * 365 * 86400) });
  const tx = h.buildAgreementTx(q);
  const serverTx = h.toServerTx(tx);
  const fetch = h.mockFetch({
    "POST /api/v1/agreements": () => ({
      cluster: "mainnet-beta", kind: "agreement", agreementId: `${h.payer.address}:7`,
      feeLamports: "1000", steps: [{ name: "createAgreement", transaction: serverTx }],
    }),
  });
  const { client } = h.makeClient(fetch);
  try {
    await client.agree({ payee: h.payee.address, asset: "usdc", amount: "10", terms: "test terms", expiryHours: 72, conditions: [{ type: "attest", by: h.arbiter.address }] });
    console.log("CASE C SENT (unexpected: agree() should check expiry).");
  } catch (e) { console.log("CASE C REJECTED (control, as expected):", e.code, "-", e.message); }
}
console.log("DONE poc-04");
