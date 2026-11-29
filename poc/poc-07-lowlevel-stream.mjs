// PoC-07: the LOW-LEVEL stream builders perform no sanity check on the
// schedule at all. buildStreamCreateTx() (exported pure builder) encodes any
// i64 cliff/step/duration, including cliff > duration, step = 0 with a cliff,
// negative values, and cliff+step sums that overflow i64. buildStreamCreate()
// (the quote-level builder) only checks the quote EQUALS expect — it never
// checks the values make sense, so a caller who asks for a broken schedule
// (or a server that echoes one) gets a signed instruction built for it.
// The fe0f8a128e fix (28 Nov) added the cliff/step==0 check to the HIGH-level
// stream.create() only; the builders below it still encode anything.
// NOTE: whether the on-chain stream program rejects these is not visible from
// the SDK; the SDK is the layer that is supposed to refuse before signing.
import * as h from "./harness.mjs";
import * as sdk from "../sdk/bull-solana-20261129-16c19398.mjs";

function tryBuild(name, over) {
  const q = h.streamQuote(over);
  try {
    const tx = h.buildStreamTx(q);
    const ix = tx.instructions.find((i) => i.name === "create_stream");
    const d = sdk.decodeCreateStreamIx({ dataBase64: Buffer.from(ix.data).toString("base64") });
    console.log(`BUILT  ${name}: duration=${d.durationSecs} cliff=${d.cliffSecs} step=${d.stepSecs} amount=${d.amount}`);
  } catch (e) {
    console.log(`THREW  ${name}: ${e.code || ""} ${e.message}`);
  }
}

tryBuild("cliff > duration (cliff 10d, duration 1d)", { duration: 86400n, cliffSecs: 864000n, stepSecs: 0n });
tryBuild("step = 0 with cliff > 0 (vesting never steps)", { kind: 1, duration: 86400n, cliffSecs: 43200n, stepSecs: 0n });
tryBuild("negative cliff", { kind: 1, duration: 86400n, cliffSecs: -3600n, stepSecs: 0n });
tryBuild("negative step", { kind: 1, duration: 86400n, cliffSecs: 0n, stepSecs: -3600n });
tryBuild("negative duration", { duration: -86400n, cliffSecs: 0n, stepSecs: 0n });
tryBuild("cliff+step overflow (2^62 + 2^62 > i64 max)", { kind: 1, duration: 86400n, cliffSecs: 2n ** 62n, stepSecs: 2n ** 62n });
tryBuild("duration = 0", { duration: 0n, cliffSecs: 0n, stepSecs: 0n });
tryBuild("amount = 0", { amount: 0n });

// buildStreamCreate(): expect-cliff equality only, no sanity.
// NOTE: the server's kind string must be capitalised ("Vesting"), because
// streamQuoteMessage only accepts STREAM_KIND keys Stream/Vesting (or a
// number) — lowercase "vesting" passes buildStreamCreate's own
// toLowerCase() check and then throws bad_kind. See poc-10 case Q.
{
  const { client } = h.makeClient(h.mockFetch({}));
  const q = h.streamQuote({ kind: 1, duration: 86400n, cliffSecs: 864000n, stepSecs: 0n }); // cliff 10x duration
  const resp = {
    kind: "vesting", programId: h.PROGRAMS.stream, cluster: "mainnet-beta",
    feeSigner: h.feeSigner.address, treasury: h.TREASURY, nonce: "7", feeLamports: "1000",
    quoteExpiry: Math.floor(Date.now() / 1000) + 600,
    quote: { signature: Buffer.from(h.signStreamQuote(q)).toString("hex") },
    terms: { programId: h.PROGRAMS.stream, cluster: "mainnet-beta", kind: "Vesting",
      payer: h.payer.address, payee: h.payee.address, arbiter: h.SYS, mint: h.USDC,
      amount: "10000000", start: "0", durationSecs: "86400", cliffSecs: "864000", stepSecs: "0" },
  };
  try {
    const tx = client.buildStreamCreate(resp, { expect: { payee: h.payee.address, amount: "10", cliffSecs: 864000, stepSecs: 0 } });
    const ix = tx.instructions.find((i) => i.name === "create_stream");
    const d = sdk.decodeCreateStreamIx({ dataBase64: Buffer.from(ix.data).toString("base64") });
    console.log(`BUILT  buildStreamCreate() with expect.cliffSecs=864000 > duration 86400: cliff=${d.cliffSecs} duration=${d.durationSecs} (equality with expect is the only check)`);
  } catch (e) {
    console.log(`THREW  buildStreamCreate(): ${e.code || ""} ${e.message}`);
  }
}
console.log("DONE poc-07");
