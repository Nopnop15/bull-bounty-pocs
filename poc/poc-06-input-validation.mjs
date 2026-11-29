// PoC-06: caller-input / semantic validation gaps in the Solana SDK.
// None of these is rejected by the SDK today. Each case shows agree() /
// stream.create() / lock() / deal() sending a transaction the caller (or a
// confused deputy) asked for, although the result is broken or dangerous.
// Paid-list twins are noted per case; several are program/API-level twins
// whose SDK-side guard is still absent.
import * as h from "./harness.mjs";
import * as sdk from "../sdk/bull-solana-20261129-16c19398.mjs";

const now = Math.floor(Date.now() / 1000);
const USDC = h.USDC;
const results = [];
function report(name, sent, note) { results.push({ name, sent, note }); console.log(`${sent ? "SENT    " : "REJECTED"} ${name}${note ? " — " + note : ""}`); }

// Build a mocked /api/v1/agreements responder from a quote (optionally tampered).
function agreeFetch(q, tamper) {
  const tx = h.buildAgreementTx(q);
  const stx = h.toServerTx(tx);
  if (tamper) tamper(stx);
  return h.mockFetch({
    "POST /api/v1/agreements": () => ({
      cluster: "mainnet-beta", kind: "agreement", agreementId: `${h.payer.address}:${q.nonce}`,
      feeLamports: "1000", steps: [{ name: "createAgreement", transaction: stx }],
    }),
  });
}
async function tryAgree(name, args, qOver = {}, tamper) {
  const q = h.agreementQuote(qOver);
  const { client, sent } = h.makeClient(agreeFetch(q, tamper));
  try { await client.agree(args); report(name, true); }
  catch (e) { report(name, false, `${e.code}: ${e.message}`); }
}

// --- A: payee = USDC mint (paid twin: ed3c0cc109, 26 Nov major $15, API/program) ---
await tryAgree("A agree() payee = USDC mint",
  { payee: USDC, asset: "usdc", amount: "10", terms: "test terms", expiryHours: 72, conditions: [{ type: "attest", by: h.arbiter.address }] },
  { payee: USDC });

// --- B: payee = the agreement program itself ---
await tryAgree("B agree() payee = agreement program id",
  { payee: h.PROGRAMS.agreement, asset: "usdc", amount: "10", terms: "test terms", expiryHours: 72, conditions: [{ type: "attest", by: h.arbiter.address }] },
  { payee: h.PROGRAMS.agreement });

// --- C: stream.create() payee = USDC mint AND arbiter = payer ---
{
  const q = h.streamQuote({ payee: USDC, arbiter: h.payer.address });
  const tx = h.buildStreamTx(q);
  const fetch = h.mockFetch({
    "POST /api/v1/streams": () => ({
      cluster: "mainnet-beta", kind: "stream", streamId: `${h.payer.address}:7`,
      feeLamports: "1000", steps: [{ name: "createStream", transaction: h.toServerTx(tx) }],
    }),
  });
  const { client } = h.makeClient(fetch);
  try {
    await client.stream.create({ payee: USDC, amount: "10", token: "usdc", durationDays: 1, arbiter: h.payer.address });
    report("C stream.create() payee = USDC mint, arbiter = payer (self-arbiter)", true);
  } catch (e) { report("C stream.create() payee = USDC mint, arbiter = payer", false, `${e.code}: ${e.message}`); }
}

// --- D: deal("two_of_three", arbiter = payer) builds a DUPLICATE-voter quorum ---
{
  const voters = [h.payer.address, h.payee.address, h.payer.address]; // arbiter == payer
  const q = h.agreementQuote({
    conditions: [{ kind: 4, party: h.SYS, value: 0n, index: 0, k: 2, voters }],
  });
  const tx = h.buildAgreementTx(q);
  let capturedBody = null;
  const fetch = async (url, opts = {}) => {
    const u = new URL(url);
    let body; try { body = opts.body ? JSON.parse(opts.body) : undefined; } catch { /* ignore */ }
    if (u.pathname === "/api/v1/templates") capturedBody = body;
    return { ok: true, status: 200, json: async () => ({
      cluster: "mainnet-beta", agreementId: `${h.payer.address}:7`,
      feeLamports: "1000", steps: [{ name: "createAgreement", transaction: h.toServerTx(tx) }],
    }) };
  };
  const { client } = h.makeClient(fetch);
  try {
    await client.deal("two_of_three", { payee: h.payee.address, asset: "usdc", amount: "10", arbiter: h.payer.address, terms: "test terms", expiryHours: 72 });
    report("D deal(two_of_three, arbiter=payer) -> quorum voters [me, payee, me]", true,
      `request body arbiter=${capturedBody?.arbiter}; voters in ix: ${voters.join(",")}`);
  } catch (e) { report("D deal(two_of_three, arbiter=payer)", false, `${e.code}: ${e.message}`); }
}

// --- E: quorum k = 0 (releases with zero votes, if the program treats k=0 as met) ---
await tryAgree("E agree() quorum k=0, voters=[A,B]",
  { payee: h.payee.address, asset: "usdc", amount: "10", terms: "test terms", expiryHours: 72,
    conditions: [{ type: "quorum", by: [h.arbiter.address, h.payee.address], k: 0 }] },
  { conditions: [{ kind: 4, party: h.SYS, value: 0n, index: 0, k: 0, voters: [h.arbiter.address, h.payee.address] }] });

// --- F: quorum k=5 with only 2 voters (can never release) ---
await tryAgree("F agree() quorum k=5, voters=[A,B] (unreachable)",
  { payee: h.payee.address, asset: "usdc", amount: "10", terms: "test terms", expiryHours: 72,
    conditions: [{ type: "quorum", by: [h.arbiter.address, h.payee.address], k: 5 }] },
  { conditions: [{ kind: 4, party: h.SYS, value: 0n, index: 0, k: 5, voters: [h.arbiter.address, h.payee.address] }] });

// --- G: quorum voters = Token Program + USDC mint + Token Program (unvotable + duplicate) ---
await tryAgree("G agree() quorum voters=[TokenProgram, USDC mint, TokenProgram]",
  { payee: h.payee.address, asset: "usdc", amount: "10", terms: "test terms", expiryHours: 72,
    conditions: [{ type: "quorum", by: [h.TOKEN_PROGRAM, USDC, h.TOKEN_PROGRAM], k: 2 }] },
  { conditions: [{ kind: 4, party: h.SYS, value: 0n, index: 0, k: 2, voters: [h.TOKEN_PROGRAM, USDC, h.TOKEN_PROGRAM] }] });

// --- H: lock() cliffDays=10 > durationDays=5 ---
{
  const q = h.streamQuote({ kind: 1, duration: 5n * 86400n, cliffSecs: 10n * 86400n, stepSecs: 0n });
  const tx = h.buildStreamTx(q);
  const fetch = h.mockFetch({
    "POST /api/v1/vesting": () => ({
      cluster: "mainnet-beta", kind: "vesting", vestingId: `${h.payer.address}:7`,
      feeLamports: "1000", steps: [{ name: "createLock", transaction: h.toServerTx(tx) }],
    }),
  });
  const { client } = h.makeClient(fetch);
  try {
    await client.lock({ token: "usdc", amount: "10", beneficiary: h.payee.address, cliffDays: 10, durationDays: 5, stepDays: 0 });
    report("H lock() cliffDays=10 > durationDays=5", true);
  } catch (e) { report("H lock() cliffDays=10 > durationDays=5", false, `${e.code}: ${e.message}`); }
}

// --- I: lock() negative cliffDays ---
{
  const q = h.streamQuote({ kind: 1, duration: 86400n, cliffSecs: -86400n, stepSecs: 0n });
  const tx = h.buildStreamTx(q);
  const fetch = h.mockFetch({
    "POST /api/v1/vesting": () => ({
      cluster: "mainnet-beta", kind: "vesting", vestingId: `${h.payer.address}:7`,
      feeLamports: "1000", steps: [{ name: "createLock", transaction: h.toServerTx(tx) }],
    }),
  });
  const { client } = h.makeClient(fetch);
  try {
    await client.lock({ token: "usdc", amount: "10", beneficiary: h.payee.address, cliffDays: -1, durationDays: 1, stepDays: 0 });
    report("I lock() cliffDays=-1 (negative cliff)", true);
  } catch (e) { report("I lock() cliffDays=-1", false, `${e.code}: ${e.message}`); }
}

// --- J: expiryHours=0 silently becomes 72h (paid twin: 9324cc1ac7, 28 Nov $5) ---
await tryAgree("J agree() expiryHours=0, ix expiry = now+72h",
  { payee: h.payee.address, asset: "usdc", amount: "10", terms: "test terms", expiryHours: 0, conditions: [{ type: "attest", by: h.arbiter.address }] });

// --- K: amount "0" ---
await tryAgree("K agree() amount=\"0\"",
  { payee: h.payee.address, asset: "usdc", amount: "0", terms: "test terms", expiryHours: 72, conditions: [{ type: "attest", by: h.arbiter.address }] },
  { amount: 0n });

// --- L: token_balance_gte min "0" (always-true gate; paid twin: c9069f6c17) ---
{
  const holderAta = sdk.associatedTokenAddress(h.payee.address, USDC);
  const q = h.agreementQuote({
    conditions: [{ kind: 5, party: holderAta, value: 0n, index: 0, k: 0, voters: [] }],
  });
  const tx = h.buildAgreementTx(q);
  const fetch = h.mockFetch({
    "POST /api/v1/agreements": () => ({
      cluster: "mainnet-beta", kind: "agreement", agreementId: `${h.payer.address}:7`,
      feeLamports: "1000", steps: [{ name: "createAgreement", transaction: h.toServerTx(tx) }],
    }),
  });
  const { client } = h.makeClient(fetch);
  try {
    await client.agree({ payee: h.payee.address, asset: "usdc", amount: "10", terms: "test terms", expiryHours: 72,
      conditions: [{ type: "token_balance_gte", token: "usdc", holder: h.payee.address, min: "0" }] });
    report("L agree() token_balance_gte min=\"0\" (gate always true)", true);
  } catch (e) { report("L agree() token_balance_gte min=\"0\"", false, `${e.code}: ${e.message}`); }
}

// --- M: ix nonce (999) != agreementId nonce (7) ---
await tryAgree("M agree() ix nonce=999 but agreementId nonce=7",
  { payee: h.payee.address, asset: "usdc", amount: "10", terms: "test terms", expiryHours: 72, conditions: [{ type: "attest", by: h.arbiter.address }] },
  {},
  (stx) => {
    const ix = stx.instructions.find((i) => i.name === "create_agreement");
    const data = Buffer.from(ix.dataBase64, "base64");
    data.writeBigUInt64LE(999n, 8);
    ix.dataBase64 = data.toString("base64");
  });

// --- N: payer_token account swapped to an unrelated account ---
await tryAgree("N agree() payer_token swapped to random account",
  { payee: h.payee.address, asset: "usdc", amount: "10", terms: "test terms", expiryHours: 72, conditions: [{ type: "attest", by: h.arbiter.address }] },
  {},
  (stx) => {
    const ix = stx.instructions.find((i) => i.name === "create_agreement");
    ix.accounts.find((a) => a.name === "payer_token").pubkey = h.attacker.address;
  });

console.log("\nSummary:", results.filter((r) => r.sent).length, "SENT /", results.length, "cases");
console.log("DONE poc-06");
