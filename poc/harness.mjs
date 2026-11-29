// Shared harness for Bull Solana SDK (2026-11-29-16c19398) audit PoCs.
// READ-ONLY: no keypair is ever used to sign a real transaction, no broadcast,
// no mainnet RPC. The "server" is a local mock fetch; the "wallet" is a mock
// sendTransaction that only records the tx and returns a fake signature.
import * as sdk from "../sdk/bull-solana-20261129-16c19398.mjs";
import * as crypto from "node:crypto";

export const SDK = sdk;
export const USDC = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
export const PROGRAMS = {
  escrow: "6dvYHfL9gHLgvR3ZEcLMaZU7FxAnKA1mXi747bqEHYAC",
  agreement: "6uhj2rB3axeVpHrF4vye1o8nrPkCHHUKNL8HazqDVWvf",
  stream: "ADR7YQ9UobarqNUZ6hbxDxZgUysszWTSrbhmMWTbhJKt",
};
export const TREASURY = "ACyVmSDotAtUDsFLRc1Si7uicvUv32JUe6bDsdyEvEyA";
export const SYS = "11111111111111111111111111111111";
export const TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
export const sha256hex = (s) => crypto.createHash("sha256").update(String(s), "utf8").digest("hex");

// ---- local ed25519 keypairs (test-only, never funded, never broadcast) ----
const PKCS8 = Buffer.from("302e020100300506032b657004220420", "hex");
export function makeKeypair() {
  const seed = crypto.randomBytes(32);
  const priv = crypto.createPrivateKey({ key: Buffer.concat([PKCS8, seed]), format: "der", type: "pkcs8" });
  const pub = crypto.createPublicKey(priv).export({ format: "der", type: "spki" }).subarray(-32);
  const address = sdk.base58Encode(new Uint8Array(pub));
  return {
    seed, priv, pub: Buffer.from(pub), address,
    sign: (msg) => crypto.sign(null, Buffer.from(msg), priv),
  };
}
export const feeSigner = makeKeypair();   // stands in for Bull's fee signer (pinned)
export const payer = makeKeypair();
export const payee = makeKeypair();
export const attacker = makeKeypair();
export const arbiter = makeKeypair();

export const PINS = {
  programIds: { ...PROGRAMS },
  feeSigner: feeSigner.address,
  treasury: TREASURY,
  cluster: "mainnet-beta",
};

export function fakeSig() {
  return sdk.base58Encode(new Uint8Array(crypto.randomBytes(64)));
}

// ---- quote builders (locally signed by our test fee signer) ----
export function agreementQuote(over = {}) {
  const now = Math.floor(Date.now() / 1000);
  return {
    programId: PROGRAMS.agreement, clusterTag: "mainnet-beta",
    payer: payer.address, payee: payee.address, mint: USDC,
    amount: 10_000_000n, expiry: BigInt(now + 72 * 3600),
    termsHash: sha256hex("test terms"),
    conditions: [{ kind: 1, party: arbiter.address, value: 0n, index: 0, k: 0, voters: [] }],
    nonce: 7n, feeLamports: 1000n, quoteExpiry: now + 600,
    ...over,
  };
}
export function streamQuote(over = {}) {
  const now = Math.floor(Date.now() / 1000);
  return {
    programId: PROGRAMS.stream, clusterTag: "mainnet-beta", kind: 0,
    payer: payer.address, payee: payee.address, arbiter: SYS, mint: USDC,
    amount: 10_000_000n, start: 0n, duration: 86400n, cliffSecs: 0n, stepSecs: 0n,
    nonce: 7n, feeLamports: 1000n, quoteExpiry: now + 600,
    ...over,
  };
}
export function signAgreementQuote(q) {
  return feeSigner.sign(sdk.messageHash(sdk.agreementQuoteMessage(q)));
}
export function signStreamQuote(q) {
  return feeSigner.sign(sdk.messageHash(sdk.streamQuoteMessage(q)));
}
export function buildAgreementTx(q) {
  return sdk.buildAgreementCreateTx({ quote: q, feeSigner: feeSigner.address, signature: signAgreementQuote(q), treasury: TREASURY });
}
export function buildStreamTx(q) {
  return sdk.buildStreamCreateTx({ quote: q, feeSigner: feeSigner.address, signature: signStreamQuote(q), treasury: TREASURY });
}

// ---- server-step format conversion ----
export function toServerIx(ix) {
  return { name: ix.name, programId: ix.programId, accounts: ix.accounts, dataBase64: Buffer.from(ix.data).toString("base64") };
}
export function toServerTx(tx) {
  return { instructions: tx.instructions.map(toServerIx), cluster: "mainnet-beta", feePayer: tx.feePayer };
}

// ---- mocked client ----
export function mockFetch(routes) {
  // routes: map of "METHOD path" -> (url, body) => response object
  return async (url, opts = {}) => {
    const u = new URL(url);
    const key = `${(opts.method || "GET").toUpperCase()} ${u.pathname}`;
    let body = undefined;
    try { body = opts.body ? JSON.parse(opts.body) : undefined; } catch { /* ignore */ }
    const hit = routes[key] || routes["*"];
    if (!hit) throw new Error(`mockFetch: no route for ${key}`);
    const resp = await hit(url, body, opts);
    return { ok: true, status: 200, json: async () => resp };
  };
}

export function makeClient(fetchImpl) {
  const sent = [];
  const wallet = {
    address: payer.address,
    sign: async (msg) => new Uint8Array(payer.sign(msg)),
    sendTransaction: async (tx) => { sent.push(tx); return fakeSig(); },
  };
  const client = new sdk.BullSolana({ fetch: fetchImpl, pins: PINS, wallet });
  return { client, wallet, sent };
}

// Pretty-print a captured tx's instructions (names + key accounts + decoded create data)
export function summarizeTx(tx) {
  return tx.instructions.map((ix) => {
    const extra = {};
    if (ix.name === "create_agreement") {
      try { const d = sdk.decodeCreateAgreementIx(ix); extra.payee = d.payee; extra.amount = String(d.amount); extra.feeLamports = String(d.feeLamports); extra.expiry = String(d.expiry); extra.nonce = String(d.nonce); } catch (e) { extra.decodeError = e.message; }
    }
    if (ix.name === "create_stream") {
      try { const d = sdk.decodeCreateStreamIx(ix); extra.payee = d.payee; extra.amount = String(d.amount); extra.feeLamports = String(d.feeLamports); extra.durationSecs = String(d.durationSecs); extra.cliffSecs = String(d.cliffSecs); extra.stepSecs = String(d.stepSecs); extra.nonce = String(d.nonce); } catch (e) { extra.decodeError = e.message; }
    }
    if (ix.name === "create_deal") {
      try { const d = sdk.decodeCreateDealIx(ix); extra.payAmount = String(d.payAmount); extra.sellAmount = String(d.sellAmount); } catch (e) { extra.decodeError = e.message; }
    }
    if (ix.name === "set_compute_unit_price" || ix.name === "set_compute_unit_limit") {
      const raw = Buffer.from(ix.dataBase64 || "", "base64");
      extra.dataHex = raw.toString("hex");
      if (raw.length >= 9) extra.u64arg = raw.readBigUInt64LE(1).toString();
    }
    if (ix.name === "release" || ix.name === "refund" || ix.name === "withdraw") {
      extra.accounts = Object.fromEntries(ix.accounts.map((a) => [a.name, a.pubkey]));
    }
    return { name: ix.name, programId: ix.programId, ...extra };
  });
}
