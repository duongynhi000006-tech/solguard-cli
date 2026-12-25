// SPDX-License-Identifier: Apache-2.0
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  ATTESTATION_ACCOUNT_LEN,
  ATTESTATION_DISCRIMINATOR,
  FLAG_CLEAN_CRITICAL_GATE_PASSED,
  FLAG_REVOKED,
  IX_RECORD_LEN,
  SolguardAttestError,
  bytesToHex,
  decodeAttestation,
  decodeRecordInstruction,
  encodeAttestation,
  encodeRecordInstruction,
  hexToBytes,
  sha256Hex,
  sha256HexAsync,
  verifyAttestation,
  verifyAttestationAsync,
  verifyAttestationReceiptJson,
} from "../src/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..", "..", "..");
const V12_BENCH_PATH = path.join(REPO_ROOT, "benchmarks", "real_oss_5repo_benchmark_v12.json");
const V13_BENCH_PATH = path.join(REPO_ROOT, "benchmarks", "real_oss_6repo_benchmark_v13.json");

const v12Bench = JSON.parse(fs.readFileSync(V12_BENCH_PATH, "utf8"));
const v13Bench = JSON.parse(fs.readFileSync(V13_BENCH_PATH, "utf8"));

test("FIPS 180-4 pure-JS SHA-256 matches WebCrypto across standard vectors", async () => {
  const vectors = [
    ["", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
    ["abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"],
    ["SGATTEST", "a1c68463dec832c3375d488e8074a2bea6c50fabe67770512187926fc01be9cd"],
  ];
  for (const [msg, expected] of vectors) {
    const syncHex = sha256Hex(msg);
    const asyncHex = await sha256HexAsync(msg);
    assert.equal(syncHex, expected);
    assert.equal(asyncHex, expected);
  }
});

test("100% bit-exact parity across all 5/5 sealed v1.2 benchmark SGATTEST vectors (rule_count=48)", async () => {
  const vectors = [
    ["sealevel_attacks", v12Bench.baseline_week2_repos.sealevel_attacks.attestation_140b],
    ["orca_whirlpools", v12Bench.baseline_week2_repos.orca_whirlpools.exclude_tests_scan.attestation_140b],
    ["drift_protocol_v2", v12Bench.expanded_flagship_repos.drift_protocol_v2.exclude_tests_scan.attestation_140b],
    ["kamino_klend", v12Bench.expanded_flagship_repos.kamino_klend.exclude_tests_scan.attestation_140b],
    ["marinade_liquid_staking", v12Bench.expanded_flagship_repos.marinade_liquid_staking.exclude_tests_scan.attestation_140b],
  ];
  assert.equal(vectors.length, 5);

  for (const [label, receipt] of vectors) {
    const res = await verifyAttestationReceiptJson(receipt, { minRuleCount: 48 });
    assert.equal(res.ok, true, `${label} failed verification`);
    assert.equal(res.webCryptoVerified, true, `${label} must verify via WebCrypto`);
    assert.equal(res.record.layoutBytes, ATTESTATION_ACCOUNT_LEN);
    assert.equal(res.record.discriminator, ATTESTATION_DISCRIMINATOR);
    assert.equal(res.record.ruleCount, 48);
    assert.equal(res.record.stateSha256, receipt.state_sha256);
    assert.equal(res.record.sarifSha256, receipt.sarif_sha256);

    // Byte-for-byte re-encoding roundtrip
    const reencoded = encodeAttestation(res.record);
    assert.equal(bytesToHex(reencoded), receipt.raw_140b_hex, `${label} re-encode drifted`);
  }
});

test("100% bit-exact parity across all 6/6 live v1.3 benchmark SGATTEST vectors (rule_count=56) + clean dogfood gate", async () => {
  const repos = v13Bench.repositories;
  const v13Vectors = [
    ["sealevel_attacks", repos.sealevel_attacks.attestation_140b],
    ["orca_whirlpools", repos.orca_whirlpools.exclude_tests_scan.attestation_140b],
    ["token_2022", repos.token_2022.exclude_tests_scan.attestation_140b],
    ["drift_protocol_v2", repos.drift_protocol_v2.exclude_tests_scan.attestation_140b],
    ["kamino_klend", repos.kamino_klend.exclude_tests_scan.attestation_140b],
    ["marinade_liquid_staking", repos.marinade_liquid_staking.exclude_tests_scan.attestation_140b],
  ];
  assert.equal(v13Vectors.length, 6);

  for (const [label, receipt] of v13Vectors) {
    const res = await verifyAttestationReceiptJson(receipt, { minRuleCount: 56 });
    assert.equal(res.ok, true, `${label} v1.3 verification failed`);
    assert.equal(res.webCryptoVerified, true);
    assert.equal(res.record.ruleCount, 56);
    assert.equal(bytesToHex(encodeAttestation(res.record)), receipt.raw_140b_hex);
  }

  // Clean critical gate dogfood vector on crates/solguard-attest (flags=0x01, 0 findings)
  const dogReceipt = v13Bench.solguard_attest_dogfood_scan.attestation_140b;
  const dogRes = await verifyAttestationReceiptJson(dogReceipt, {
    minRuleCount: 56,
    requireCleanGate: true,
  });
  assert.equal(dogRes.record.criticalCount, 0);
  assert.equal(dogRes.record.highCount, 0);
  assert.equal(dogRes.record.flags, FLAG_CLEAN_CRITICAL_GATE_PASSED);
  assert.equal(dogRes.record.cleanCriticalGatePassed, true);
  assert.equal(dogRes.record.revoked, false);
});

test("Negative tamper & structural corruption vectors are deterministically rejected", async () => {
  const baseReceipt = v12Bench.baseline_week2_repos.sealevel_attacks.attestation_140b;
  const validBytes = hexToBytes(baseReceipt.raw_140b_hex, ATTESTATION_ACCOUNT_LEN);

  // 1. Truncated (139 B) & oversized (141 B)
  assert.throws(
    () => decodeAttestation(validBytes.subarray(0, 139)),
    (err) => err instanceof SolguardAttestError && err.code === "InvalidAccountDataLen"
  );
  const oversized = new Uint8Array(141);
  oversized.set(validBytes, 0);
  assert.throws(
    () => decodeAttestation(oversized),
    (err) => err instanceof SolguardAttestError && err.code === "InvalidAccountDataLen"
  );

  // 2. InvalidDiscriminator (flip byte 0)
  const badDisc = new Uint8Array(validBytes);
  badDisc[0] ^= 0x01;
  assert.throws(
    () => decodeAttestation(badDisc),
    (err) => err instanceof SolguardAttestError && err.code === "InvalidDiscriminator"
  );

  // 3. InvalidRuleCount (set rule_count = 0 at bytes 124..126)
  const zeroRules = new Uint8Array(validBytes);
  zeroRules[124] = 0;
  zeroRules[125] = 0;
  assert.throws(
    () => decodeAttestation(zeroRules),
    (err) => err instanceof SolguardAttestError && err.code === "InvalidRuleCount"
  );

  // 4. InvalidFlags: reserved bit 0x04
  const badReservedFlag = new Uint8Array(validBytes);
  badReservedFlag[131] = 0x04;
  assert.throws(
    () => decodeAttestation(badReservedFlag),
    (err) => err instanceof SolguardAttestError && err.code === "InvalidFlags"
  );

  // 5. InvalidFlags: clean-gate lie (critical_count > 0 but clean bit set)
  const lieCleanFlag = new Uint8Array(validBytes);
  lieCleanFlag[131] = FLAG_CLEAN_CRITICAL_GATE_PASSED;
  assert.throws(
    () => decodeAttestation(lieCleanFlag),
    (err) => err instanceof SolguardAttestError && err.code === "InvalidFlags"
  );

  // 6. StateSHA256Mismatch (flip 1 bit in slot byte 132)
  const flippedSlot = new Uint8Array(validBytes);
  flippedSlot[132] ^= 0x01;
  await assert.rejects(
    () => verifyAttestationAsync(flippedSlot, { expectedStateSha256: baseReceipt.state_sha256 }),
    (err) => err instanceof SolguardAttestError && err.code === "StateSHA256Mismatch"
  );

  // 7. SarifSHA256Mismatch on mismatched SARIF body
  await assert.rejects(
    () => verifyAttestationAsync(validBytes, { sarifBytes: "{\"tampered\":true}" }),
    (err) => err instanceof SolguardAttestError && err.code === "SarifSHA256Mismatch"
  );

  // 8. CleanCriticalGateFailed when requireCleanGate=true on non-clean receipt
  assert.throws(
    () => verifyAttestation(validBytes, { requireCleanGate: true }),
    (err) => err instanceof SolguardAttestError && err.code === "CleanCriticalGateFailed"
  );

  // 9. AttestationRevoked rejected by default, allowed when rejectRevoked=false
  const revokedBytes = new Uint8Array(validBytes);
  revokedBytes[131] = FLAG_REVOKED;
  assert.throws(
    () => verifyAttestation(revokedBytes),
    (err) => err instanceof SolguardAttestError && err.code === "AttestationRevoked"
  );
  const allowedRev = verifyAttestation(revokedBytes, { rejectRevoked: false });
  assert.equal(allowedRev.record.revoked, true);

  // 10. InvalidHexChar & InvalidHexLength
  assert.throws(
    () => hexToBytes("zz".repeat(140)),
    (err) => err instanceof SolguardAttestError && err.code === "InvalidHexChar"
  );
  assert.throws(
    () => hexToBytes("abc"),
    (err) => err instanceof SolguardAttestError && err.code === "InvalidHexLength"
  );

  // 11. Empty-string expectations must be rejected fail-closed (not silently skipped)
  assert.throws(
    () => verifyAttestation(validBytes, { expectedStateSha256: "" }),
    (err) => err instanceof SolguardAttestError && err.code === "StateSHA256Mismatch"
  );
  assert.throws(
    () => verifyAttestation(validBytes, { expectedSarifSha256: "" }),
    (err) => err instanceof SolguardAttestError && err.code === "SarifSHA256Mismatch"
  );
  await assert.rejects(
    () => verifyAttestationReceiptJson({ ...baseReceipt, state_sha256: "" }),
    (err) => err instanceof SolguardAttestError && err.code === "StateSHA256Mismatch"
  );
});

test("91-byte RecordAttestation SBF instruction codec roundtrip & negative guards", () => {
  const ix = {
    targetProgram: "11".repeat(32),
    commitSha: "24555d044802db4022112a94d6d70e74291a4b6d",
    sarifSha256: "42a310f1079382574435d9df5e8c62e7f7b278ee9c64116339644a54357e8550",
    ruleCount: 56,
    criticalCount: 0,
    highCount: 2,
  };
  const encoded = encodeRecordInstruction(ix);
  assert.equal(encoded.length, IX_RECORD_LEN);
  const decoded = decodeRecordInstruction(encoded);
  assert.equal(decoded.tag, 0);
  assert.equal(decoded.targetProgram, ix.targetProgram);
  assert.equal(decoded.commitSha, ix.commitSha);
  assert.equal(decoded.sarifSha256, ix.sarifSha256);
  assert.equal(decoded.ruleCount, 56);
  assert.equal(decoded.criticalCount, 0);
  assert.equal(decoded.highCount, 2);

  const badTag = new Uint8Array(encoded);
  badTag[0] = 9;
  assert.throws(
    () => decodeRecordInstruction(badTag),
    (err) => err instanceof SolguardAttestError && err.code === "UnknownInstructionTag"
  );
  assert.throws(
    () => decodeRecordInstruction(encoded.subarray(0, 90)),
    (err) => err instanceof SolguardAttestError && err.code === "InvalidInstructionData"
  );
});
