// SPDX-License-Identifier: Apache-2.0
/**
 * @solguard/verify (v1.3.0) -- Zero-Dependency TypeScript/ESM On-Chain Attestation Verifier.
 *
 * Bit-exact codec & cryptographic verifier for SolGuard's 140-byte `SGATTEST` Solana SBF
 * PDA state layout (`crates/solguard-attest/src/lib.rs`):
 *   0..8     (8 B)  discriminator  ("SGATTEST")
 *   8..40    (32 B) authority      (CI/publisher signer pubkey)
 *   40..72   (32 B) target_program (audited Solana program ID)
 *   72..92   (20 B) commit_sha     (Git commit SHA-1)
 *   92..124  (32 B) sarif_sha256   (SHA-256 of deterministic OASIS SARIF v2.1.0 report)
 *   124..126 (2 B)  rule_count     (u16 LE, > 0)
 *   126..128 (2 B)  critical_count (u16 LE)
 *   128..130 (2 B)  high_count     (u16 LE)
 *   130..131 (1 B)  bump           (u8 canonical PDA bump)
 *   131..132 (1 B)  flags          (u8: bit 0 = clean_critical_gate_passed, bit 1 = revoked)
 *   132..140 (8 B)  slot           (u64 LE)
 *
 * Zero npm runtime dependencies; supports both synchronous FIPS 180-4 SHA-256 and
 * standard WebCrypto (`globalThis.crypto.subtle`) async verification across Node.js v22+
 * and modern browsers/edge workers.
 */

export const ATTESTATION_SEED_PREFIX = "solguard-attest";
export const ATTESTATION_DISCRIMINATOR = "SGATTEST";
export const ATTESTATION_ACCOUNT_LEN = 140;

export const FLAG_CLEAN_CRITICAL_GATE_PASSED = 1 << 0;
export const FLAG_REVOKED = 1 << 1;
export const VALID_FLAGS_MASK = FLAG_CLEAN_CRITICAL_GATE_PASSED | FLAG_REVOKED;

export const IX_TAG_RECORD_ATTESTATION = 0;
export const IX_TAG_REVOKE_ATTESTATION = 1;
export const IX_RECORD_LEN = 91;
export const IX_REVOKE_LEN = 1;

const DISCRIMINATOR_BYTES = new Uint8Array([0x53, 0x47, 0x41, 0x54, 0x54, 0x45, 0x53, 0x54]);

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export class SolguardAttestError extends Error {
  /**
   * @param {string} code
   * @param {string} message
   */
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = "SolguardAttestError";
    this.code = code;
  }
}

/**
 * Pure-JS FIPS 180-4 SHA-256 returning a 32-byte Uint8Array.
 * @param {Uint8Array} data
 * @returns {Uint8Array}
 */
export function sha256Bytes(data) {
  if (!(data instanceof Uint8Array)) {
    throw new SolguardAttestError("InvalidAccountDataLen", "Input must be a Uint8Array");
  }
  const bitLen = BigInt(data.length) * 8n;
  const padLen = ((55 - (data.length % 64)) + 64) % 64;
  const totalLen = data.length + 1 + padLen + 8;
  const padded = new Uint8Array(totalLen);
  padded.set(data, 0);
  padded[data.length] = 0x80;
  const dvLen = new DataView(padded.buffer);
  dvLen.setUint32(totalLen - 8, Number((bitLen >> 32n) & 0xffffffffn), false);
  dvLen.setUint32(totalLen - 4, Number(bitLen & 0xffffffffn), false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let off = 0; off < totalLen; off += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = dvLen.getUint32(off + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
      const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i += 1) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const dvOut = new DataView(out.buffer);
  dvOut.setUint32(0, h0, false);
  dvOut.setUint32(4, h1, false);
  dvOut.setUint32(8, h2, false);
  dvOut.setUint32(12, h3, false);
  dvOut.setUint32(16, h4, false);
  dvOut.setUint32(20, h5, false);
  dvOut.setUint32(24, h6, false);
  dvOut.setUint32(28, h7, false);
  return out;
}

/**
 * Converts bytes to lowercase hex string.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

/**
 * Strictly parses fixed-length hex into Uint8Array.
 * @param {string} hex
 * @param {number} [expectedByteLen]
 * @returns {Uint8Array}
 */
export function hexToBytes(hex, expectedByteLen) {
  if (typeof hex !== "string") {
    throw new SolguardAttestError("InvalidHexChar", "Hex value must be a string");
  }
  const clean = hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0) {
    throw new SolguardAttestError("InvalidHexLength", `Odd hex length ${clean.length}`);
  }
  const byteLen = clean.length / 2;
  if (expectedByteLen !== undefined && byteLen !== expectedByteLen) {
    throw new SolguardAttestError(
      "InvalidHexLength",
      `Expected ${expectedByteLen} bytes (${expectedByteLen * 2} hex chars), got ${byteLen} bytes`
    );
  }
  const out = new Uint8Array(byteLen);
  for (let i = 0; i < byteLen; i += 1) {
    const hi = hexNibble(clean.charCodeAt(i * 2));
    const lo = hexNibble(clean.charCodeAt(i * 2 + 1));
    if (hi < 0 || lo < 0) {
      throw new SolguardAttestError("InvalidHexChar", `Non-hex character at byte index ${i}`);
    }
    out[i] = (hi << 4) | lo;
  }
  return out;
}

function hexNibble(code) {
  if (code >= 48 && code <= 57) return code - 48;
  if (code >= 65 && code <= 70) return code - 55;
  if (code >= 97 && code <= 102) return code - 87;
  return -1;
}

/**
 * Synchronous lowercase SHA-256 hex digest.
 * @param {Uint8Array | string} input
 * @returns {string}
 */
export function sha256Hex(input) {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  return bytesToHex(sha256Bytes(bytes));
}

/**
 * Standard WebCrypto async SHA-256 hex digest (cross-checked in Node v22+ / browsers).
 * @param {Uint8Array | string} input
 * @returns {Promise<string>}
 */
export async function sha256HexAsync(input) {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  if (globalThis.crypto && globalThis.crypto.subtle) {
    const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
    return bytesToHex(new Uint8Array(digest));
  }
  return sha256Hex(bytes);
}

function normalizeRaw140(input) {
  if (typeof input === "string") {
    const raw = hexToBytes(input);
    if (raw.length !== ATTESTATION_ACCOUNT_LEN) {
      throw new SolguardAttestError(
        "InvalidAccountDataLen",
        `Expected ${ATTESTATION_ACCOUNT_LEN} bytes, got ${raw.length}`
      );
    }
    return raw;
  }
  if (input instanceof Uint8Array) {
    if (input.length !== ATTESTATION_ACCOUNT_LEN) {
      throw new SolguardAttestError(
        "InvalidAccountDataLen",
        `Expected ${ATTESTATION_ACCOUNT_LEN} bytes, got ${input.length}`
      );
    }
    return input;
  }
  throw new SolguardAttestError("InvalidAccountDataLen", "Input must be a 140-byte Uint8Array or 280-char hex string");
}

function assertU16(name, val) {
  if (!Number.isInteger(val) || val < 0 || val > 0xffff) {
    throw new SolguardAttestError("InvalidFieldRange", `${name} must be an integer in 0..65535`);
  }
}

function assertU8(name, val) {
  if (!Number.isInteger(val) || val < 0 || val > 0xff) {
    throw new SolguardAttestError("InvalidFieldRange", `${name} must be an integer in 0..255`);
  }
}

function normalizeU64(slot) {
  const big = typeof slot === "bigint" ? slot : BigInt(slot);
  if (big < 0n || big > 0xffffffffffffffffn) {
    throw new SolguardAttestError("InvalidFieldRange", "slot must fit in unsigned 64-bit integer");
  }
  return big;
}

/**
 * Strictly decodes a 140-byte `SGATTEST` account payload, enforcing discriminator,
 * rule_count > 0, valid flag bits, and `clean_critical_gate_passed == (critical_count == 0)`.
 * @param {Uint8Array | string} input
 */
export function decodeAttestation(input) {
  const data = normalizeRaw140(input);
  for (let i = 0; i < 8; i += 1) {
    if (data[i] !== DISCRIMINATOR_BYTES[i]) {
      throw new SolguardAttestError("InvalidDiscriminator", "Account prefix does not match 'SGATTEST'");
    }
  }

  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const authority = bytesToHex(data.subarray(8, 40));
  const targetProgram = bytesToHex(data.subarray(40, 72));
  const commitSha = bytesToHex(data.subarray(72, 92));
  const sarifSha256 = bytesToHex(data.subarray(92, 124));
  const ruleCount = dv.getUint16(124, true);
  const criticalCount = dv.getUint16(126, true);
  const highCount = dv.getUint16(128, true);
  const bump = data[130];
  const flags = data[131];
  const slot = dv.getBigUint64(132, true);

  if (ruleCount === 0) {
    throw new SolguardAttestError("InvalidRuleCount", "rule_count must be greater than zero");
  }
  if ((flags & ~VALID_FLAGS_MASK) !== 0) {
    throw new SolguardAttestError("InvalidFlags", `Reserved flag bits set: 0x${flags.toString(16)}`);
  }
  const expectedClean = criticalCount === 0;
  const actualClean = (flags & FLAG_CLEAN_CRITICAL_GATE_PASSED) !== 0;
  if (expectedClean !== actualClean) {
    throw new SolguardAttestError(
      "InvalidFlags",
      `clean_critical_gate_passed (${actualClean}) disagrees with critical_count (${criticalCount})`
    );
  }

  return {
    layoutBytes: ATTESTATION_ACCOUNT_LEN,
    discriminator: ATTESTATION_DISCRIMINATOR,
    authority,
    targetProgram,
    commitSha,
    sarifSha256,
    ruleCount,
    criticalCount,
    highCount,
    bump,
    flags,
    cleanCriticalGatePassed: actualClean,
    revoked: (flags & FLAG_REVOKED) !== 0,
    slot,
    raw140bHex: bytesToHex(data),
    stateSha256: sha256Hex(data),
  };
}

/**
 * Encodes an attestation record into an exact 140-byte little-endian Uint8Array.
 * @param {object} rec
 * @returns {Uint8Array}
 */
export function encodeAttestation(rec) {
  assertU16("ruleCount", rec.ruleCount);
  assertU16("criticalCount", rec.criticalCount);
  assertU16("highCount", rec.highCount);
  assertU8("bump", rec.bump);
  if (rec.ruleCount === 0) {
    throw new SolguardAttestError("InvalidRuleCount", "ruleCount must be greater than zero");
  }
  const slot = normalizeU64(rec.slot);
  const flags =
    rec.flags !== undefined
      ? rec.flags
      : (rec.criticalCount === 0 ? FLAG_CLEAN_CRITICAL_GATE_PASSED : 0) | (rec.revoked ? FLAG_REVOKED : 0);
  assertU8("flags", flags);
  if ((flags & ~VALID_FLAGS_MASK) !== 0) {
    throw new SolguardAttestError("InvalidFlags", `Reserved flag bits set: 0x${flags.toString(16)}`);
  }
  if ((rec.criticalCount === 0) !== ((flags & FLAG_CLEAN_CRITICAL_GATE_PASSED) !== 0)) {
    throw new SolguardAttestError("InvalidFlags", "flags clean-gate bit mismatches criticalCount");
  }

  const out = new Uint8Array(ATTESTATION_ACCOUNT_LEN);
  out.set(DISCRIMINATOR_BYTES, 0);
  out.set(hexToBytes(rec.authority, 32), 8);
  out.set(hexToBytes(rec.targetProgram, 32), 40);
  out.set(hexToBytes(rec.commitSha, 20), 72);
  out.set(hexToBytes(rec.sarifSha256, 32), 92);

  const dv = new DataView(out.buffer);
  dv.setUint16(124, rec.ruleCount, true);
  dv.setUint16(126, rec.criticalCount, true);
  dv.setUint16(128, rec.highCount, true);
  out[130] = rec.bump;
  out[131] = flags;
  dv.setBigUint64(132, slot, true);
  return out;
}

function checkExpectations(record, expected = {}, computedStateSha256 = record.stateSha256) {
  if (expected.expectedStateSha256 !== undefined) {
    const exp = typeof expected.expectedStateSha256 === "string" ? expected.expectedStateSha256.toLowerCase() : "";
    if (!exp || computedStateSha256 !== exp) {
      throw new SolguardAttestError(
        "StateSHA256Mismatch",
        `Expected state_sha256 '${exp}', computed '${computedStateSha256}'`
      );
    }
  }
  if (expected.expectedSarifSha256 !== undefined) {
    const exp = typeof expected.expectedSarifSha256 === "string" ? expected.expectedSarifSha256.toLowerCase() : "";
    if (!exp || record.sarifSha256 !== exp) {
      throw new SolguardAttestError(
        "SarifSHA256Mismatch",
        `Expected sarif_sha256 '${exp}', decoded '${record.sarifSha256}'`
      );
    }
  }
  if (expected.sarifBytes !== undefined) {
    const actualSarif = sha256Hex(expected.sarifBytes);
    if (actualSarif !== record.sarifSha256) {
      throw new SolguardAttestError(
        "SarifSHA256Mismatch",
        `Provided SARIF digest ${actualSarif} does not match attested ${record.sarifSha256}`
      );
    }
  }
  if (expected.expectedTargetProgram !== undefined) {
    const exp = typeof expected.expectedTargetProgram === "string" ? expected.expectedTargetProgram.toLowerCase() : "";
    if (!exp || record.targetProgram !== exp) {
      throw new SolguardAttestError(
        "TargetProgramMismatch",
        `Expected target_program '${exp}', decoded '${record.targetProgram}'`
      );
    }
  }
  if (expected.expectedCommitSha !== undefined) {
    const exp = typeof expected.expectedCommitSha === "string" ? expected.expectedCommitSha.toLowerCase() : "";
    if (!exp || record.commitSha !== exp) {
      throw new SolguardAttestError(
        "CommitShaMismatch",
        `Expected commit_sha '${exp}', decoded '${record.commitSha}'`
      );
    }
  }
  if (expected.minRuleCount !== undefined && record.ruleCount < expected.minRuleCount) {
    throw new SolguardAttestError(
      "InsufficientRuleCount",
      `Expected at least ${expected.minRuleCount} rules, decoded ${record.ruleCount}`
    );
  }
  if (expected.requireCleanGate && !record.cleanCriticalGatePassed) {
    throw new SolguardAttestError(
      "CleanCriticalGateFailed",
      `Attestation recorded ${record.criticalCount} critical finding(s)`
    );
  }
  if (expected.rejectRevoked !== false && record.revoked) {
    throw new SolguardAttestError("AttestationRevoked", "Attestation carries FLAG_REVOKED");
  }
}

/**
 * Synchronously decodes and verifies a 140-byte `SGATTEST` payload.
 * @param {Uint8Array | string} input
 * @param {object} [expected]
 */
export function verifyAttestation(input, expected = {}) {
  const record = decodeAttestation(input);
  checkExpectations(record, expected, record.stateSha256);
  return { ok: true, record };
}

/**
 * Asynchronously decodes and verifies a 140-byte `SGATTEST` payload using WebCrypto SHA-256,
 * cross-checking WebCrypto output bit-for-bit against pure-JS FIPS 180-4 SHA-256.
 * @param {Uint8Array | string} input
 * @param {object} [expected]
 */
export async function verifyAttestationAsync(input, expected = {}) {
  const raw = normalizeRaw140(input);
  const record = decodeAttestation(raw);
  const webCryptoStateSha = await sha256HexAsync(raw);
  if (webCryptoStateSha !== record.stateSha256) {
    throw new SolguardAttestError(
      "StateSHA256Mismatch",
      `WebCrypto digest ${webCryptoStateSha} disagreed with pure-JS digest ${record.stateSha256}`
    );
  }
  if (expected.sarifBytes !== undefined) {
    const webCryptoSarifSha = await sha256HexAsync(expected.sarifBytes);
    if (webCryptoSarifSha !== record.sarifSha256) {
      throw new SolguardAttestError(
        "SarifSHA256Mismatch",
        `WebCrypto SARIF digest ${webCryptoSarifSha} does not match attested ${record.sarifSha256}`
      );
    }
  }
  checkExpectations(record, expected, webCryptoStateSha);
  return { ok: true, webCryptoVerified: Boolean(globalThis.crypto && globalThis.crypto.subtle), record };
}

/**
 * Verifies a JSON receipt emitted by `solguard-v13-cli --attest-out` or benchmark telemetry,
 * ensuring every JSON field agrees bit-for-bit with the embedded 140-byte `raw_140b_hex`.
 * @param {object} receipt
 * @param {object} [expected]
 */
export async function verifyAttestationReceiptJson(receipt, expected = {}) {
  if (!receipt || typeof receipt !== "object" || typeof receipt.raw_140b_hex !== "string") {
    throw new SolguardAttestError("InvalidAccountDataLen", "Receipt object missing raw_140b_hex");
  }
  const merged = {
    expectedStateSha256: receipt.state_sha256,
    expectedSarifSha256: receipt.sarif_sha256,
    expectedTargetProgram: receipt.target_program,
    expectedCommitSha: receipt.commit_sha,
    ...expected,
  };
  const res = await verifyAttestationAsync(receipt.raw_140b_hex, merged);
  const rec = res.record;
  if (receipt.authority !== undefined && rec.authority !== receipt.authority.toLowerCase()) {
    throw new SolguardAttestError("AuthorityMismatch", "JSON authority differs from 140B binary");
  }
  if (receipt.rule_count !== undefined && rec.ruleCount !== receipt.rule_count) {
    throw new SolguardAttestError("InvalidRuleCount", "JSON rule_count differs from 140B binary");
  }
  if (receipt.critical_count !== undefined && rec.criticalCount !== receipt.critical_count) {
    throw new SolguardAttestError("InvalidFieldRange", "JSON critical_count differs from 140B binary");
  }
  if (receipt.high_count !== undefined && rec.highCount !== receipt.high_count) {
    throw new SolguardAttestError("InvalidFieldRange", "JSON high_count differs from 140B binary");
  }
  if (receipt.bump !== undefined && rec.bump !== receipt.bump) {
    throw new SolguardAttestError("InvalidFieldRange", "JSON bump differs from 140B binary");
  }
  if (receipt.flags !== undefined && rec.flags !== receipt.flags) {
    throw new SolguardAttestError("InvalidFlags", "JSON flags differs from 140B binary");
  }
  if (
    receipt.clean_critical_gate_passed !== undefined &&
    rec.cleanCriticalGatePassed !== receipt.clean_critical_gate_passed
  ) {
    throw new SolguardAttestError("InvalidFlags", "JSON clean_critical_gate_passed differs from 140B binary");
  }
  if (receipt.slot !== undefined && rec.slot !== BigInt(receipt.slot)) {
    throw new SolguardAttestError("InvalidFieldRange", "JSON slot differs from 140B binary");
  }
  return res;
}

/**
 * Encodes the 91-byte `RecordAttestation` SBF instruction matching `solguard-attest`.
 * @param {object} ix
 * @returns {Uint8Array}
 */
export function encodeRecordInstruction(ix) {
  assertU16("ruleCount", ix.ruleCount);
  assertU16("criticalCount", ix.criticalCount);
  assertU16("highCount", ix.highCount);
  if (ix.ruleCount === 0) {
    throw new SolguardAttestError("InvalidRuleCount", "ruleCount must be greater than zero");
  }
  const out = new Uint8Array(IX_RECORD_LEN);
  out[0] = IX_TAG_RECORD_ATTESTATION;
  out.set(hexToBytes(ix.targetProgram, 32), 1);
  out.set(hexToBytes(ix.commitSha, 20), 33);
  out.set(hexToBytes(ix.sarifSha256, 32), 53);
  const dv = new DataView(out.buffer);
  dv.setUint16(85, ix.ruleCount, true);
  dv.setUint16(87, ix.criticalCount, true);
  dv.setUint16(89, ix.highCount, true);
  return out;
}

/**
 * Decodes the 91-byte `RecordAttestation` SBF instruction.
 * @param {Uint8Array} data
 */
export function decodeRecordInstruction(data) {
  if (!(data instanceof Uint8Array) || data.length !== IX_RECORD_LEN) {
    throw new SolguardAttestError("InvalidInstructionData", `Expected ${IX_RECORD_LEN} bytes`);
  }
  if (data[0] !== IX_TAG_RECORD_ATTESTATION) {
    throw new SolguardAttestError("UnknownInstructionTag", `Unexpected tag ${data[0]}`);
  }
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const ruleCount = dv.getUint16(85, true);
  if (ruleCount === 0) {
    throw new SolguardAttestError("InvalidRuleCount", "ruleCount must be greater than zero");
  }
  return {
    tag: IX_TAG_RECORD_ATTESTATION,
    targetProgram: bytesToHex(data.subarray(1, 33)),
    commitSha: bytesToHex(data.subarray(33, 53)),
    sarifSha256: bytesToHex(data.subarray(53, 85)),
    ruleCount,
    criticalCount: dv.getUint16(87, true),
    highCount: dv.getUint16(89, true),
  };
}

export const WEEK2_ARTIFACT_SCHEMA = "SGATTEST-W2-V60";
export const WEEK2_ARTIFACT_VERSION = "6.0.0";
export const WEEK2_RULE_COUNT = 252;
export const WEEK2_ANALYZER_SUITES = 52;
export const WEEK2_REGISTRY_DOMAIN_LABEL = "solguard-attest-v60-week2-offline-registry-domain";

export const WEEK2_V70_ARTIFACT_SCHEMA = "SGATTEST-W2-V70";
export const WEEK2_V70_ARTIFACT_VERSION = "7.0.0";
export const WEEK2_V70_RULE_COUNT = 277;
export const WEEK2_V70_ANALYZER_SUITES = 57;
export const WEEK2_V70_REGISTRY_DOMAIN_LABEL = "solguard-attest-v70-week2-offline-registry-domain";

export const WEEK2_V80_ARTIFACT_SCHEMA = "SGATTEST-W2-V80";
export const WEEK2_V80_ARTIFACT_VERSION = "8.0.0";
export const WEEK2_V80_RULE_COUNT = 302;
export const WEEK2_V80_ANALYZER_SUITES = 62;
export const WEEK2_V80_REGISTRY_DOMAIN_LABEL = "solguard-attest-v80-week2-offline-registry-domain";

export const WEEK2_V90_ARTIFACT_SCHEMA = "SGATTEST-W2-V90";
export const WEEK2_V90_ARTIFACT_VERSION = "9.0.0";
export const WEEK2_V90_RULE_COUNT = 327;
export const WEEK2_V90_ANALYZER_SUITES = 67;
export const WEEK2_V90_REGISTRY_DOMAIN_LABEL = "solguard-attest-v90-week2-offline-registry-domain";

export const WEEK2_V100_ARTIFACT_SCHEMA = "SGATTEST-W2-V100";
export const WEEK2_V100_ARTIFACT_VERSION = "10.0.0";
export const WEEK2_V100_RULE_COUNT = 352;
export const WEEK2_V100_ANALYZER_SUITES = 72;
export const WEEK2_V100_REGISTRY_DOMAIN_LABEL = "solguard-attest-v100-week2-offline-registry-domain";

function concatBytes(chunks) {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

function asciiBytes(str) {
  const out = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code > 0x7f) {
      throw new SolguardAttestError("InvalidInstructionData", "Non-ASCII string in Week-2 preimage");
    }
    out[i] = code;
  }
  return out;
}

/**
 * Computes deterministic offline PDA seed hash matching `solguard_attest::compute_pda_seed_hash`:
 * SHA-256(b"solguard-attest" || targetProgram || commitSha || bump || registryProgramId || b"ProgramDerivedAddress").
 * @param {string} registryProgramIdHex
 * @param {string} targetProgramHex
 * @param {string} commitShaHex
 * @param {number} bump
 * @returns {string}
 */
export function computePdaSeedHash(registryProgramIdHex, targetProgramHex, commitShaHex, bump) {
  if (!Number.isInteger(bump) || bump < 0 || bump > 255) {
    throw new SolguardAttestError("InvalidFieldRange", `Invalid bump ${bump}`);
  }
  const preimage = concatBytes([
    asciiBytes(ATTESTATION_SEED_PREFIX),
    hexToBytes(targetProgramHex, 32),
    hexToBytes(commitShaHex, 20),
    new Uint8Array([bump]),
    hexToBytes(registryProgramIdHex, 32),
    asciiBytes("ProgramDerivedAddress"),
  ]);
  return bytesToHex(sha256Bytes(preimage));
}

function buildWeek2BundlePreimageForSchema(artifact, schemaHeader) {
  if (!artifact || typeof artifact !== "object" || !Array.isArray(artifact.entries)) {
    throw new SolguardAttestError("InvalidInstructionData", "Week-2 artifact missing entries array");
  }
  const sorted = [...artifact.entries].sort((a, b) => {
    const la = String(a.label || "");
    const lb = String(b.label || "");
    return la < lb ? -1 : la > lb ? 1 : 0;
  });
  const countBuf = new Uint8Array(4);
  new DataView(countBuf.buffer).setUint32(0, sorted.length, true);
  const chunks = [
    asciiBytes(`${schemaHeader}\n`),
    hexToBytes(artifact.registry_program_id, 32),
    hexToBytes(artifact.self_test_sarif_sha256, 32),
    hexToBytes(artifact.self_test_corpus_sha256, 32),
    countBuf,
  ];
  for (const e of sorted) {
    const labelBytes = asciiBytes(String(e.label || ""));
    const lenBuf = new Uint8Array(2);
    new DataView(lenBuf.buffer).setUint16(0, labelBytes.length, true);
    chunks.push(
      lenBuf,
      labelBytes,
      hexToBytes(e.raw_140b_hex, ATTESTATION_ACCOUNT_LEN),
      hexToBytes(e.state_sha256, 32),
      hexToBytes(e.record_ix_91b_hex, IX_RECORD_LEN),
      hexToBytes(e.pda_seed_hash, 32)
    );
  }
  return concatBytes(chunks);
}

function buildWeek2BundlePreimage(artifact) {
  let schemaHeader = WEEK2_ARTIFACT_SCHEMA;
  if (artifact && artifact.schema === WEEK2_V100_ARTIFACT_SCHEMA) {
    schemaHeader = WEEK2_V100_ARTIFACT_SCHEMA;
  } else if (artifact && artifact.schema === WEEK2_V90_ARTIFACT_SCHEMA) {
    schemaHeader = WEEK2_V90_ARTIFACT_SCHEMA;
  } else if (artifact && artifact.schema === WEEK2_V80_ARTIFACT_SCHEMA) {
    schemaHeader = WEEK2_V80_ARTIFACT_SCHEMA;
  } else if (artifact && artifact.schema === WEEK2_V70_ARTIFACT_SCHEMA) {
    schemaHeader = WEEK2_V70_ARTIFACT_SCHEMA;
  }
  return buildWeek2BundlePreimageForSchema(artifact, schemaHeader);
}

/**
 * Computes canonical binary Week-2 artifact bundle SHA-256 matching Rust `compute_week2_bundle_sha256`
 * (`SGATTEST-W2-V60`) or `compute_week2_v70_bundle_sha256` (`SGATTEST-W2-V70`).
 * @param {object} artifact
 * @returns {string}
 */
export function computeWeek2BundleSha256(artifact) {
  return bytesToHex(sha256Bytes(buildWeek2BundlePreimage(artifact)));
}

/**
 * Computes canonical binary Week-2 V7.0 artifact bundle SHA-256 (`SGATTEST-W2-V70`).
 * @param {object} artifact
 * @returns {string}
 */
export function computeWeek2V70BundleSha256(artifact) {
  return bytesToHex(sha256Bytes(buildWeek2BundlePreimageForSchema(artifact, WEEK2_V70_ARTIFACT_SCHEMA)));
}

/**
 * Computes canonical binary Week-2 V8.0 artifact bundle SHA-256 (`SGATTEST-W2-V80`).
 * @param {object} artifact
 * @returns {string}
 */
export function computeWeek2V80BundleSha256(artifact) {
  return bytesToHex(sha256Bytes(buildWeek2BundlePreimageForSchema(artifact, WEEK2_V80_ARTIFACT_SCHEMA)));
}

/**
 * Computes canonical binary Week-2 V9.0 artifact bundle SHA-256 (`SGATTEST-W2-V90`).
 * @param {object} artifact
 * @returns {string}
 */
export function computeWeek2V90BundleSha256(artifact) {
  return bytesToHex(sha256Bytes(buildWeek2BundlePreimageForSchema(artifact, WEEK2_V90_ARTIFACT_SCHEMA)));
}

/**
 * Computes canonical binary Week-2 V10.0 artifact bundle SHA-256 (`SGATTEST-W2-V100`).
 * @param {object} artifact
 * @returns {string}
 */
export function computeWeek2V100BundleSha256(artifact) {
  return bytesToHex(sha256Bytes(buildWeek2BundlePreimageForSchema(artifact, WEEK2_V100_ARTIFACT_SCHEMA)));
}

async function verifyWeek2ArtifactWithSpec(artifact, spec) {
  if (!artifact || typeof artifact !== "object") {
    throw new SolguardAttestError("InvalidInstructionData", "Artifact must be an object");
  }
  if (artifact.schema !== spec.schema || artifact.version !== spec.version) {
    throw new SolguardAttestError("InvalidDiscriminator", "Unsupported Week-2 artifact schema/version");
  }
  if (artifact.rule_count !== spec.ruleCount || artifact.analyzer_suites !== spec.suites) {
    throw new SolguardAttestError("InvalidRuleCount", "Week-2 artifact rule_count/suites mismatch");
  }
  if (
    artifact.devnet_program_deployed !== false ||
    artifact.live_mainnet_program_deployed !== false ||
    artifact.claimed_zero_days !== 0 ||
    artifact.fabricated_tx_hashes !== 0
  ) {
    throw new SolguardAttestError("InvalidFlags", "Honest disclosure invariant violated in Week-2 artifact");
  }
  if (!Array.isArray(artifact.entries) || artifact.entries.length === 0 || artifact.entry_count !== artifact.entries.length) {
    throw new SolguardAttestError("InvalidInstructionData", "Week-2 artifact entries/entry_count invalid");
  }

  let prevLabel = null;
  let cleanGateEntries = 0;
  for (const e of artifact.entries) {
    if (typeof e.label !== "string" || e.label.length === 0) {
      throw new SolguardAttestError("InvalidInstructionData", "Entry label must be non-empty string");
    }
    if (prevLabel !== null && !(prevLabel < e.label)) {
      throw new SolguardAttestError("InvalidInstructionData", "Entries must be strictly sorted with unique labels");
    }
    prevLabel = e.label;

    if (e.rule_count !== spec.ruleCount) {
      throw new SolguardAttestError("InvalidRuleCount", `Entry ${e.label} rule_count != ${spec.ruleCount}`);
    }
    if (e.lifecycle_invariants_verified !== true) {
      throw new SolguardAttestError("InvalidFlags", `Entry ${e.label} lifecycle_invariants_verified must be true`);
    }

    const res = await verifyAttestationReceiptJson(e, { minRuleCount: spec.ruleCount });
    const rec = res.record;
    if (rec.revoked !== Boolean(e.revoked)) {
      throw new SolguardAttestError("InvalidFlags", `Entry ${e.label} revoked flag mismatch`);
    }

    const ixBytes = hexToBytes(e.record_ix_91b_hex, IX_RECORD_LEN);
    const ixDec = decodeRecordInstruction(ixBytes);
    if (
      ixDec.targetProgram !== rec.targetProgram ||
      ixDec.commitSha !== rec.commitSha ||
      ixDec.sarifSha256 !== rec.sarifSha256 ||
      ixDec.ruleCount !== rec.ruleCount ||
      ixDec.criticalCount !== rec.criticalCount ||
      ixDec.highCount !== rec.highCount
    ) {
      throw new SolguardAttestError("InvalidInstructionData", `Entry ${e.label} 91B RecordAttestation disagrees with 140B record`);
    }
    if (String(e.revoke_ix_1b_hex || "").toLowerCase() !== "01") {
      throw new SolguardAttestError("InvalidInstructionData", `Entry ${e.label} revoke_ix_1b_hex must be '01'`);
    }

    const expectedPda = computePdaSeedHash(
      artifact.registry_program_id,
      rec.targetProgram,
      rec.commitSha,
      rec.bump
    );
    if (expectedPda !== String(e.pda_seed_hash || "").toLowerCase()) {
      throw new SolguardAttestError("TargetProgramMismatch", `Entry ${e.label} pda_seed_hash mismatch`);
    }
    if (rec.criticalCount === 0 && rec.highCount === 0 && rec.flags === FLAG_CLEAN_CRITICAL_GATE_PASSED && !rec.revoked) {
      cleanGateEntries += 1;
    }
  }

  if (cleanGateEntries < 1) {
    throw new SolguardAttestError("CleanCriticalGateFailed", "Week-2 artifact must include at least one clean dogfood entry");
  }

  const preimage = buildWeek2BundlePreimageForSchema(artifact, spec.schema);
  const syncBundle = bytesToHex(sha256Bytes(preimage));
  const asyncBundle = await sha256HexAsync(preimage);
  const declared = String(artifact.artifact_bundle_sha256 || "").toLowerCase();
  if (syncBundle !== asyncBundle || syncBundle !== declared) {
    throw new SolguardAttestError("StateSHA256Mismatch", "Week-2 artifact_bundle_sha256 mismatch");
  }

  return {
    ok: true,
    webCryptoVerified: Boolean(globalThis.crypto && globalThis.crypto.subtle),
    schema: artifact.schema,
    version: artifact.version,
    ruleCount: artifact.rule_count,
    entriesVerified: artifact.entries.length,
    cleanGateEntries,
    artifactBundleSha256: syncBundle,
  };
}

/**
 * Cryptographically verifies a deterministic Week-2 `solguard-attest` verification artifact
 * (`SGATTEST-W2-V60`) using both pure-JS FIPS 180-4 SHA-256 and WebCrypto `crypto.subtle`.
 * @param {object} artifact
 */
export async function verifyWeek2AttestationArtifactAsync(artifact) {
  return verifyWeek2ArtifactWithSpec(artifact, {
    schema: WEEK2_ARTIFACT_SCHEMA,
    version: WEEK2_ARTIFACT_VERSION,
    ruleCount: WEEK2_RULE_COUNT,
    suites: WEEK2_ANALYZER_SUITES,
  });
}

/**
 * Cryptographically verifies a deterministic Week-2 V7.0 `solguard-attest` verification artifact
 * (`SGATTEST-W2-V70`, 277 rules / 57 suites) using both pure-JS FIPS 180-4 SHA-256 and WebCrypto.
 * @param {object} artifact
 */
export async function verifyWeek2V70AttestationArtifactAsync(artifact) {
  return verifyWeek2ArtifactWithSpec(artifact, {
    schema: WEEK2_V70_ARTIFACT_SCHEMA,
    version: WEEK2_V70_ARTIFACT_VERSION,
    ruleCount: WEEK2_V70_RULE_COUNT,
    suites: WEEK2_V70_ANALYZER_SUITES,
  });
}

/**
 * Cryptographically verifies a deterministic Week-2 V8.0 `solguard-attest` verification artifact
 * (`SGATTEST-W2-V80`, 302 rules / 62 suites) using both pure-JS FIPS 180-4 SHA-256 and WebCrypto.
 * @param {object} artifact
 */
export async function verifyWeek2V80AttestationArtifactAsync(artifact) {
  return verifyWeek2ArtifactWithSpec(artifact, {
    schema: WEEK2_V80_ARTIFACT_SCHEMA,
    version: WEEK2_V80_ARTIFACT_VERSION,
    ruleCount: WEEK2_V80_RULE_COUNT,
    suites: WEEK2_V80_ANALYZER_SUITES,
  });
}

/**
 * Cryptographically verifies a deterministic Week-2 V9.0 `solguard-attest` verification artifact
 * (`SGATTEST-W2-V90`, 327 rules / 67 suites) using both pure-JS FIPS 180-4 SHA-256 and WebCrypto.
 * @param {object} artifact
 */
export async function verifyWeek2V90AttestationArtifactAsync(artifact) {
  return verifyWeek2ArtifactWithSpec(artifact, {
    schema: WEEK2_V90_ARTIFACT_SCHEMA,
    version: WEEK2_V90_ARTIFACT_VERSION,
    ruleCount: WEEK2_V90_RULE_COUNT,
    suites: WEEK2_V90_ANALYZER_SUITES,
  });
}

/**
 * Cryptographically verifies a deterministic Week-2 V10.0 `solguard-attest` verification artifact
 * (`SGATTEST-W2-V100`, 352 rules / 72 suites) using both pure-JS FIPS 180-4 SHA-256 and WebCrypto.
 * @param {object} artifact
 */
export async function verifyWeek2V100AttestationArtifactAsync(artifact) {
  return verifyWeek2ArtifactWithSpec(artifact, {
    schema: WEEK2_V100_ARTIFACT_SCHEMA,
    version: WEEK2_V100_ARTIFACT_VERSION,
    ruleCount: WEEK2_V100_RULE_COUNT,
    suites: WEEK2_V100_ANALYZER_SUITES,
  });
}
