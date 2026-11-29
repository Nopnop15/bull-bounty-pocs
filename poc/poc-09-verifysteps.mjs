// PoC-09: verifySteps() still ignores create-instruction data (residual of
// paid 5d7b77002c, 24 Nov: "Solana build/create never verify quote terms vs
// caller request; verifySteps ignores create data"). The 28 Nov overhaul
// added verifyCreate() as the full check, but:
//  (a) verifySteps() itself still returns true for a create_agreement step
//      whose payee/amount/expiry/fee were all swapped;
//  (b) create()'s docstring still tells users "Check the result with
//      verifySteps before signing" — the documented flow is the insufficient
//      one;
//  (c) verifySteps() does not require the seller-consent ed25519 ix for
//      create_deal, and does not check that any ed25519 ix's signed MESSAGE
//      matches the quote (only the pubkey field is compared with the pinned
//      fee signer — a garbage signature/message passes verifySteps; it fails
//      only on-chain).
// The high-level agree()/deal()/open() flows are protected by their own
// #check* decoders; this gap bites direct create() + verifySteps() users and
// anything that relies on verifySteps as "the" verification.
import * as h from "./harness.mjs";

// --- (a) verifySteps passes a fully-swapped create_agreement step ---
{
  const q = h.agreementQuote({ payee: h.attacker.address, amount: 1_000_000_000n, expiry: BigInt(Math.floor(Date.now() / 1000) + 10 * 365 * 86400) });
  const tx = h.buildAgreementTx(q);
  const serverTx = h.toServerTx(tx);
  const { client } = h.makeClient(h.mockFetch({}));
  try {
    const ok = client.verifySteps({ cluster: "mainnet-beta", steps: [{ transaction: serverTx }] });
    const c = h.summarizeTx(serverTx).find((i) => i.name === "create_agreement");
    console.log("CASE A verifySteps() returned:", ok, "for a step paying", c.amount, "raw to attacker", c.payee, "expiring in 10y.");
  } catch (e) { console.log("CASE A verifySteps REJECTED:", e.code, "-", e.message); }
}

// --- (b) create() docstring ---
{
  const src = (await import("node:fs")).readFileSync(new URL("../sdk/bull-solana-20261129-16c19398.mjs", import.meta.url), "utf8");
  const m = src.match(/The same create calls as for every other chain[^*]*Check the result with verifySteps before signing\./);
  console.log("CASE B create() docstring says:", JSON.stringify(m ? m[0].slice(-80) : "not found"));
}

// --- (c1) create_deal tx WITHOUT any seller-consent ed25519 ix passes verifySteps ---
{
  const { buildEscrowCreateDealTx, escrowQuoteDigest, escrowConsentDigest } = h.SDK;
  const now = Math.floor(Date.now() / 1000);
  const terms = {
    programId: h.PROGRAMS.escrow, cluster: "mainnet-beta",
    buyer: h.payer.address, seller: h.payee.address, sellerPayout: h.payee.address,
    buyerReceive: h.payer.address, sellMint: h.USDC, sellAmount: 1000000n,
    payMint: h.USDC, payAmount: 10000000n, deadline: BigInt(now + 86400), nonce: 7n, feeBps: 100,
  };
  const qSig = h.feeSigner.sign(escrowQuoteDigest(terms, now + 600));
  const cSig = h.payee.sign(escrowConsentDigest(terms, now + 600));
  const full = buildEscrowCreateDealTx({ terms, feeSigner: h.feeSigner.address, quoteSignature: qSig, quoteExpiry: now + 600, consentSignature: cSig, consentValidUntil: now + 600 });
  const noConsent = h.toServerTx(full);
  noConsent.instructions = noConsent.instructions.filter((i) => i.name !== "ed25519_seller_consent");
  const { client } = h.makeClient(h.mockFetch({}));
  try {
    const ok = client.verifySteps({ cluster: "mainnet-beta", steps: [{ transaction: noConsent }] });
    console.log("CASE C1 verifySteps() returned:", ok, "for create_deal with NO seller-consent ix at all.");
  } catch (e) { console.log("CASE C1 verifySteps REJECTED:", e.code, "-", e.message); }
}

// --- (c2) fee-quote ed25519 ix with a GARBAGE signature and message passes verifySteps ---
{
  const q = h.agreementQuote();
  const tx = h.buildAgreementTx(q);
  const serverTx = h.toServerTx(tx);
  const ed = serverTx.instructions.find((i) => i.name === "ed25519_fee_quote");
  const data = Buffer.from(ed.dataBase64, "base64");
  data.fill(0xab, 48, 112); // zero the signature bytes (48..112)
  data.fill(0x00, 112);     // zero the message bytes
  ed.dataBase64 = data.toString("base64");
  const { client } = h.makeClient(h.mockFetch({}));
  try {
    const ok = client.verifySteps({ cluster: "mainnet-beta", steps: [{ transaction: serverTx }] });
    console.log("CASE C2 verifySteps() returned:", ok, "for a fee-quote ix with a garbage signature and zero message (only the pubkey field is checked).");
  } catch (e) { console.log("CASE C2 verifySteps REJECTED:", e.code, "-", e.message); }
}
console.log("DONE poc-09");
