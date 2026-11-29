// PoC-10: KILLED / FIXED checks — paid bugs that today's SDK (2026-11-29)
// demonstrably rejects. Each case shows the SDK throwing instead of sending.
// Case Q is a NEW minor robustness bug found while testing the fixed paths.
import * as h from "./harness.mjs";
import * as sdk from "../sdk/bull-solana-20261129-16c19398.mjs";

const now = Math.floor(Date.now() / 1000);
function report(name, rejected, detail) {
  console.log(`${rejected ? "REJECTED (fixed)" : "SENT (NOT fixed!) "} ${name}${detail ? " — " + detail : ""}`);
}
function agreeFetch(q) {
  const tx = h.buildAgreementTx(q);
  return h.mockFetch({
    "POST /api/v1/agreements": () => ({
      cluster: "mainnet-beta", kind: "agreement", agreementId: `${h.payer.address}:${q.nonce}`,
      feeLamports: "1000", steps: [{ name: "createAgreement", transaction: h.toServerTx(tx) }],
    }),
  });
}
async function tryAgree(name, args, qOver = {}) {
  const { client } = h.makeClient(agreeFetch(h.agreementQuote(qOver)));
  try { await client.agree(args); report(name, false); }
  catch (e) { report(name, true, `${e.code}: ${e.message}`); }
}

// 1. fe0f8a128e ($15, 28 Nov): stream.create() with cliff/step in the ix.
{
  const q = h.streamQuote({ cliffSecs: 3600n, stepSecs: 3600n });
  const tx = h.buildStreamTx(q);
  const fetch = h.mockFetch({
    "POST /api/v1/streams": () => ({
      cluster: "mainnet-beta", kind: "stream", streamId: `${h.payer.address}:7`,
      feeLamports: "1000", steps: [{ name: "createStream", transaction: h.toServerTx(tx) }],
    }),
  });
  const { client } = h.makeClient(fetch);
  try {
    await client.stream.create({ payee: h.payee.address, amount: "10", token: "usdc", durationDays: 1 });
    report("1 fe0f8a128e stream.create() ix cliff=3600 step=3600", false);
  } catch (e) { report("1 fe0f8a128e stream.create() ix cliff=3600 step=3600", true, `${e.code}`); }
}

// 2. fad2181ce5 ($5, 24 Nov): token_balance_gte watched account swapped.
await tryAgree("2 fad2181ce5 token_balance_gte watches attacker's ATA",
  { payee: h.payee.address, asset: "usdc", amount: "10", terms: "test terms", expiryHours: 72,
    conditions: [{ type: "token_balance_gte", token: "usdc", holder: h.payee.address, min: "5" }] },
  { conditions: [{ kind: 5, party: sdk.associatedTokenAddress(h.attacker.address, h.USDC), value: 5000000n, index: 0, k: 0, voters: [] }] });

// 3. fad2181ce5, threshold swapped (min 5 asked, ix min 1).
await tryAgree("3 fad2181ce5 token_balance_gte threshold 1 instead of 5",
  { payee: h.payee.address, asset: "usdc", amount: "10", terms: "test terms", expiryHours: 72,
    conditions: [{ type: "token_balance_gte", token: "usdc", holder: h.payee.address, min: "5" }] },
  { conditions: [{ kind: 5, party: sdk.associatedTokenAddress(h.payee.address, h.USDC), value: 1000000n, index: 0, k: 0, voters: [] }] });

// 4. 37c186bffa ($5, 26 Nov): TimeAfter time swapped (asked +72h, ix +1h).
await tryAgree("4 37c186bffa time_after +1h instead of +72h",
  { payee: h.payee.address, asset: "usdc", amount: "10", terms: "test terms", expiryHours: 72,
    conditions: [{ type: "time_after", afterHours: 72 }] },
  { conditions: [{ kind: 0, party: h.SYS, value: BigInt(now + 3600), index: 0, k: 0, voters: [] }] });

// 5. 37c186bffa, Unless time swapped.
await tryAgree("5 37c186bffa unless window +1h instead of +24h",
  { payee: h.payee.address, asset: "usdc", amount: "10", terms: "test terms", expiryHours: 72,
    conditions: [{ type: "unless", by: h.arbiter.address, afterHours: 24 }] },
  { conditions: [{ kind: 2, party: h.arbiter.address, value: BigInt(now + 3600), index: 0, k: 0, voters: [] }] });

// 6. 5d7b77002c ($5, 24 Nov): quote payee swapped.
await tryAgree("6 5d7b77002c ix payee = attacker (asked payee)",
  { payee: h.payee.address, asset: "usdc", amount: "10", terms: "test terms", expiryHours: 72, conditions: [{ type: "attest", by: h.arbiter.address }] },
  { payee: h.attacker.address });

// 7. 5d7b77002c: quote amount swapped (1000 asked, ix 10).
await tryAgree("7 5d7b77002c ix amount 10x asked",
  { payee: h.payee.address, asset: "usdc", amount: "10", terms: "test terms", expiryHours: 72, conditions: [{ type: "attest", by: h.arbiter.address }] },
  { amount: 100_000_000n });

// 8. 2c16101195 ($5, 29 Nov): acknowledgeFreezeAuthority IS forwarded by agree/stream/lock.
{
  const bodies = [];
  const fetch = h.mockFetch({
    "POST /api/v1/agreements": (url, body) => {
      bodies.push(body);
      return { cluster: "mainnet-beta", kind: "agreement", agreementId: `${h.payer.address}:7`, feeLamports: "1000",
        steps: [{ name: "createAgreement", transaction: h.toServerTx(h.buildAgreementTx(h.agreementQuote())) }] };
    },
  });
  const { client } = h.makeClient(fetch);
  try {
    await client.agree({ payee: h.payee.address, asset: "usdc", amount: "10", terms: "test terms", expiryHours: 72,
      conditions: [{ type: "attest", by: h.arbiter.address }], acknowledgeFreezeAuthority: true });
    console.log(`FORWARDED  8 2c16101195 agree() sends acknowledgeFreezeAuthority=${bodies[0]?.acknowledgeFreezeAuthority} (fix present in 29 Nov release)`);
  } catch (e) { console.log("REJECTED 8 2c16101195 agree() ack test:", e.code, e.message); }
}

// 9. Unsupported templates refused client-side.
{
  const { client } = h.makeClient(h.mockFetch({}));
  for (const t of ["price_trigger", "token_price_trigger", "after_deal"]) {
    try { await client.deal(t, { payee: h.payee.address, amount: "10" }); console.log(`SENT (NOT fixed!)  9 deal(${t}) not refused`); }
    catch (e) { console.log(`REJECTED (fixed)  9 deal(${t}): ${e.code}`); }
  }
}

// 10. deal_settled / call_gte conditions refused.
{
  const { client } = h.makeClient(h.mockFetch({}));
  try {
    await client.agree({ payee: h.payee.address, asset: "usdc", amount: "10", terms: "t", expiryHours: 72, conditions: [{ type: "deal_settled" }] });
    console.log("SENT (NOT fixed!)  10 agree() with deal_settled condition");
  } catch (e) { console.log(`REJECTED (fixed)  10 agree() deal_settled: ${e.code}`); }
}

// Q. NEW minor robustness bug: buildStreamCreate() accepts lowercase "vesting"
// in its own check (toLowerCase) but streamQuoteMessage only knows "Vesting".
{
  const { client } = h.makeClient(h.mockFetch({}));
  const q = h.streamQuote({ kind: 1, duration: 86400n, cliffSecs: 0n, stepSecs: 0n });
  const resp = {
    kind: "vesting", programId: h.PROGRAMS.stream, cluster: "mainnet-beta",
    feeSigner: h.feeSigner.address, treasury: h.TREASURY, nonce: "7", feeLamports: "1000",
    quoteExpiry: now + 600,
    quote: { signature: Buffer.from(h.signStreamQuote(q)).toString("hex") },
    terms: { programId: h.PROGRAMS.stream, cluster: "mainnet-beta", kind: "vesting",
      payer: h.payer.address, payee: h.payee.address, arbiter: h.SYS, mint: h.USDC,
      amount: "10000000", start: "0", durationSecs: "86400", cliffSecs: "0", stepSecs: "0" },
  };
  try {
    client.buildStreamCreate(resp, { expect: { payee: h.payee.address, amount: "10" } });
    console.log("OK  Q buildStreamCreate() with lowercase kind 'vesting' works");
  } catch (e) {
    console.log(`BUG  Q buildStreamCreate() lowercase kind 'vesting' throws: ${e.code}: ${e.message} (its own kind check lowercases, but streamQuoteMessage only maps 'Stream'/'Vesting')`);
  }
}
console.log("DONE poc-10");
