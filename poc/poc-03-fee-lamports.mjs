// PoC-03: the create_agreement / create_stream instruction's feeLamports is
// never compared with the quote's feeLamports. #checkAgreementStep,
// #checkStream and #checkLock all decode the instruction (they HAVE
// d.feeLamports) but only #feeCap(q) runs — and that caps the QUOTE's fee,
// not the instruction's. A malicious server can inflate the SOL protocol fee
// taken from the payer (here 1e12 lamports = 1000 SOL on a 10 USDC agreement
// whose quote says 1000 lamports). Whether the on-chain program re-checks
// ix.feeLamports against the signed quote is unknown from the SDK; the SDK's
// own verify-before-sign layer does not. The same gap covers d.quoteExpiry
// (never compared with q.quoteExpiry) and d.nonce (never compared with the
// agreementId/streamId nonce) — demonstrated in poc-06 cases M/N.
import * as h from "./harness.mjs";

function tamperFee(serverTx, newFee) {
  // create_agreement layout: disc(8) nonce(8) quoteHash(32) payee(32)
  // amount(8) expiry(8) termsHash(32) blobLen u32(4) blob feeLamports(8) quoteExpiry(8)
  const ix = serverTx.instructions.find((i) => i.name === "create_agreement" || i.name === "create_stream");
  const data = Buffer.from(ix.dataBase64, "base64");
  if (ix.name === "create_agreement") {
    const n = data.readUInt32LE(128);
    data.writeBigUInt64LE(BigInt(newFee), 132 + n);
  } else {
    data.writeBigUInt64LE(BigInt(newFee), 153); // create_stream feeLamports offset
  }
  ix.dataBase64 = data.toString("base64");
  return serverTx;
}

// --- Case A: agreement, ix fee 1e12 lamports vs quote fee 1000 ---
{
  const tx = h.buildAgreementTx(h.agreementQuote());
  const serverTx = tamperFee(h.toServerTx(tx), 1_000_000_000_000n);
  const fetch = h.mockFetch({
    "POST /api/v1/agreements": () => ({
      cluster: "mainnet-beta", kind: "agreement", agreementId: `${h.payer.address}:7`,
      feeLamports: "1000", steps: [{ name: "createAgreement", transaction: serverTx }],
    }),
  });
  const { client, sent } = h.makeClient(fetch);
  try {
    await client.agree({ payee: h.payee.address, asset: "usdc", amount: "10", terms: "test terms", expiryHours: 72, conditions: [{ type: "attest", by: h.arbiter.address }] });
    const c = h.summarizeTx(sent[0]).find((i) => i.name === "create_agreement");
    console.log("CASE A SENT. ix feeLamports:", c.feeLamports, "= 1000 SOL, quote feeLamports: 1000.");
  } catch (e) { console.log("CASE A REJECTED:", e.code, "-", e.message); }
}

// --- Case B: stream, ix fee 5e11 lamports vs quote fee 1000 ---
{
  const tx = h.buildStreamTx(h.streamQuote());
  const serverTx = tamperFee(h.toServerTx(tx), 500_000_000_000n);
  const fetch = h.mockFetch({
    "POST /api/v1/streams": () => ({
      cluster: "mainnet-beta", kind: "stream", streamId: `${h.payer.address}:7`,
      feeLamports: "1000", steps: [{ name: "createStream", transaction: serverTx }],
    }),
  });
  const { client, sent } = h.makeClient(fetch);
  try {
    await client.stream.create({ payee: h.payee.address, amount: "10", token: "usdc", durationDays: 1 });
    const c = h.summarizeTx(sent[0]).find((i) => i.name === "create_stream");
    console.log("CASE B SENT. ix feeLamports:", c.feeLamports, "= 500 SOL, quote feeLamports: 1000.");
  } catch (e) { console.log("CASE B REJECTED:", e.code, "-", e.message); }
}

// --- Case C: vesting lock, ix fee 2e11 lamports vs quote fee 1000 ---
{
  const q = h.streamQuote({ kind: 1, duration: 172800n, cliffSecs: 86400n, stepSecs: 86400n });
  const tx = h.buildStreamTx(q);
  const serverTx = tamperFee(h.toServerTx(tx), 200_000_000_000n);
  const fetch = h.mockFetch({
    "POST /api/v1/vesting": () => ({
      cluster: "mainnet-beta", kind: "vesting", vestingId: `${h.payer.address}:7`,
      feeLamports: "1000", steps: [{ name: "createLock", transaction: serverTx }],
    }),
  });
  const { client, sent } = h.makeClient(fetch);
  try {
    await client.lock({ token: "usdc", amount: "10", beneficiary: h.payee.address, cliffDays: 1, durationDays: 2, stepDays: 1 });
    const c = h.summarizeTx(sent[0]).find((i) => i.name === "create_stream");
    console.log("CASE C SENT. ix feeLamports:", c.feeLamports, "= 200 SOL, quote feeLamports: 1000.");
  } catch (e) { console.log("CASE C REJECTED:", e.code, "-", e.message); }
}
console.log("DONE poc-03");
