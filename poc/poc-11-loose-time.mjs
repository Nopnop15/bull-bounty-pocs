// PoC-11 (appendix): matchConditions() skips the time check when loose=true,
// and #checkTemplate passes loose: !exactTime for every template except
// scheduled_payment / optimistic / confirmed_with_cooling. split_payment
// without an arbiter and recurring_payment use a time_after: 0 condition, so
// a server can push the unlock time 30 days out and the SDK still sends it.
// Paid twin: 37c186bffa (time field dropped) — fixed on the strict path,
// still open on the loose template path.
import * as h from "./harness.mjs";

const now = Math.floor(Date.now() / 1000);

// split_payment, no arbiter: shape is time_after afterHours 0. Server sets +30d.
{
  const mk = (payeeAddr) => {
    const q = h.agreementQuote({
      payee: payeeAddr,
      conditions: [{ kind: 0, party: h.SYS, value: BigInt(now + 30 * 86400), index: 0, k: 0, voters: [] }],
      amount: 5_000_000n,
    });
    return h.toServerTx(h.buildAgreementTx(q));
  };
  const stx1 = mk(h.payee.address), stx2 = mk(h.arbiter.address);
  const fetch = h.mockFetch({
    "POST /api/v1/templates": () => ({
      cluster: "mainnet-beta",
      shares: [{ agreementId: `${h.payer.address}:7` }, { agreementId: `${h.payer.address}:7` }],
      feeLamports: "1000",
      steps: [
        { name: "createAgreement", transaction: stx1 },
        { name: "createAgreement", transaction: stx2 },
      ],
    }),
  });
  const { client } = h.makeClient(fetch);
  try {
    const ids = await client.deal("split_payment", { payees: [h.payee.address, h.arbiter.address], asset: "usdc", amount: "10", terms: "test terms", expiryHours: 72 });
    console.log("SENT split_payment with time_after = now+30d (template says 0 = immediate). ids:", JSON.stringify(ids));
  } catch (e) { console.log("REJECTED split_payment time swap:", e.code, "-", e.message); }
}

// recurring_payment: same shape (time_after 0), server sets +30d.
{
  const q = h.agreementQuote({
    conditions: [{ kind: 0, party: h.SYS, value: BigInt(now + 30 * 86400), index: 0, k: 0, voters: [] }],
    amount: 5_000_000n,
  });
  const tx = h.buildAgreementTx(q);
  const stx = h.toServerTx(tx);
  const fetch = h.mockFetch({
    "POST /api/v1/templates": () => ({
      cluster: "mainnet-beta",
      payments: [{ agreementId: `${h.payer.address}:7` }, { agreementId: `${h.payer.address}:7` }],
      feeLamports: "1000",
      steps: [
        { name: "createAgreement", transaction: stx },
        { name: "createAgreement", transaction: stx },
      ],
    }),
  });
  const { client } = h.makeClient(fetch);
  try {
    const ids = await client.deal("recurring_payment", { payee: h.payee.address, asset: "usdc", amount: "5", payments: 2, terms: "test terms", expiryHours: 72 });
    console.log("SENT recurring_payment with time_after = now+30d (template says 0 = immediate). ids:", JSON.stringify(ids));
  } catch (e) { console.log("REJECTED recurring_payment time swap:", e.code, "-", e.message); }
}
console.log("DONE poc-11");
