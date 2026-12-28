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
  WEEK2_ARTIFACT_SCHEMA,
  WEEK2_ARTIFACT_VERSION,
  WEEK2_RULE_COUNT,
  WEEK2_V70_ARTIFACT_SCHEMA,
  WEEK2_V70_ARTIFACT_VERSION,
  WEEK2_V70_RULE_COUNT,
  WEEK2_V80_ARTIFACT_SCHEMA,
  WEEK2_V80_ARTIFACT_VERSION,
  WEEK2_V80_RULE_COUNT,
  WEEK2_V90_ARTIFACT_SCHEMA,
  WEEK2_V90_ARTIFACT_VERSION,
  WEEK2_V90_RULE_COUNT,
  WEEK2_V100_ARTIFACT_SCHEMA,
  WEEK2_V100_ARTIFACT_VERSION,
  WEEK2_V100_RULE_COUNT,
  computePdaSeedHash,
  computeWeek2BundleSha256,
  computeWeek2V70BundleSha256,
  computeWeek2V80BundleSha256,
  computeWeek2V90BundleSha256,
  computeWeek2V100BundleSha256,
  verifyWeek2AttestationArtifactAsync,
  verifyWeek2V70AttestationArtifactAsync,
  verifyWeek2V80AttestationArtifactAsync,
  verifyWeek2V90AttestationArtifactAsync,
  verifyWeek2V100AttestationArtifactAsync,
} from "../src/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..", "..", "..");
const V60_BENCH_PATH = path.join(REPO_ROOT, "benchmarks", "real_oss_6repo_benchmark_v60.json");
const V70_BENCH_PATH = path.join(REPO_ROOT, "benchmarks", "real_oss_6repo_benchmark_v70.json");
const V80_BENCH_PATH = path.join(REPO_ROOT, "benchmarks", "real_oss_6repo_benchmark_v80.json");
const V90_BENCH_PATH = path.join(REPO_ROOT, "benchmarks", "real_oss_6repo_benchmark_v90.json");
const V100_BENCH_PATH = path.join(REPO_ROOT, "benchmarks", "real_oss_6repo_benchmark_v100.json");
const WEEK2_ARTIFACT_PATH = path.join(REPO_ROOT, "benchmarks", "solguard_v60_week2_attestation_artifact.json");
const WEEK2_V70_ARTIFACT_PATH = path.join(REPO_ROOT, "benchmarks", "solguard_v70_week2_attestation_artifact.json");
const WEEK2_V80_ARTIFACT_PATH = path.join(REPO_ROOT, "benchmarks", "solguard_v80_week2_attestation_artifact.json");
const WEEK2_V90_ARTIFACT_PATH = path.join(REPO_ROOT, "benchmarks", "solguard_v90_week2_attestation_artifact.json");
const WEEK2_V100_ARTIFACT_PATH = path.join(REPO_ROOT, "benchmarks", "solguard_v100_week2_attestation_artifact.json");

const v60Bench = JSON.parse(fs.readFileSync(V60_BENCH_PATH, "utf8"));
const v70Bench = JSON.parse(fs.readFileSync(V70_BENCH_PATH, "utf8"));
const v80Bench = JSON.parse(fs.readFileSync(V80_BENCH_PATH, "utf8"));
const v90Bench = JSON.parse(fs.readFileSync(V90_BENCH_PATH, "utf8"));
const v100Bench = JSON.parse(fs.readFileSync(V100_BENCH_PATH, "utf8"));
const week2Artifact = JSON.parse(fs.readFileSync(WEEK2_ARTIFACT_PATH, "utf8"));
const week2V70Artifact = JSON.parse(fs.readFileSync(WEEK2_V70_ARTIFACT_PATH, "utf8"));
const week2V80Artifact = JSON.parse(fs.readFileSync(WEEK2_V80_ARTIFACT_PATH, "utf8"));
const week2V90Artifact = JSON.parse(fs.readFileSync(WEEK2_V90_ARTIFACT_PATH, "utf8"));
const week2V100Artifact = JSON.parse(fs.readFileSync(WEEK2_V100_ARTIFACT_PATH, "utf8"));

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

test("100% bit-exact parity across all 222/222 historical v1.2 (48) through v9.0 (327) SGATTEST vectors", async () => {
  const hist = v100Bench.historical_sgattest_reference_vectors;

  const v12Entries = Object.entries(hist.v12_rule_count_48);
  assert.equal(v12Entries.length, 5);
  for (const [label, receipt] of v12Entries) {
    const res = await verifyAttestationReceiptJson(receipt, { minRuleCount: 48 });
    assert.equal(res.ok, true, `v1.2 ${label} failed verification`);
    assert.equal(res.webCryptoVerified, true);
    assert.equal(res.record.layoutBytes, ATTESTATION_ACCOUNT_LEN);
    assert.equal(res.record.discriminator, ATTESTATION_DISCRIMINATOR);
    assert.equal(res.record.ruleCount, 48);
    assert.equal(res.record.stateSha256, receipt.state_sha256);
    assert.equal(res.record.sarifSha256, receipt.sarif_sha256);
    assert.equal(bytesToHex(encodeAttestation(res.record)), receipt.raw_140b_hex);
  }

  const v13Entries = Object.entries(hist.v13_rule_count_56);
  assert.equal(v13Entries.length, 7);
  for (const [label, receipt] of v13Entries) {
    const res = await verifyAttestationReceiptJson(receipt, {
      minRuleCount: 56,
      requireCleanGate: label === "solguard_attest_dogfood",
    });
    assert.equal(res.ok, true, `v1.3 ${label} failed verification`);
    assert.equal(res.webCryptoVerified, true);
    assert.equal(res.record.ruleCount, 56);
    assert.equal(bytesToHex(encodeAttestation(res.record)), receipt.raw_140b_hex);
  }

  const v14Entries = Object.entries(hist.v14_rule_count_62);
  assert.equal(v14Entries.length, 7);
  for (const [label, receipt] of v14Entries) {
    const res = await verifyAttestationReceiptJson(receipt, {
      minRuleCount: 62,
      requireCleanGate: label === "solguard_attest_dogfood",
    });
    assert.equal(res.ok, true, `v1.4 ${label} failed verification`);
    assert.equal(res.webCryptoVerified, true);
    assert.equal(res.record.ruleCount, 62);
    assert.equal(bytesToHex(encodeAttestation(res.record)), receipt.raw_140b_hex);
  }

  const v15Entries = Object.entries(hist.v15_rule_count_67);
  assert.equal(v15Entries.length, 7);
  for (const [label, receipt] of v15Entries) {
    const res = await verifyAttestationReceiptJson(receipt, {
      minRuleCount: 67,
      requireCleanGate: label === "solguard_attest_dogfood",
    });
    assert.equal(res.ok, true, `v1.5 ${label} failed verification`);
    assert.equal(res.webCryptoVerified, true);
    assert.equal(res.record.ruleCount, 67);
    assert.equal(bytesToHex(encodeAttestation(res.record)), receipt.raw_140b_hex);
  }

  const v16Entries = Object.entries(hist.v16_rule_count_72);
  assert.equal(v16Entries.length, 7);
  for (const [label, receipt] of v16Entries) {
    const res = await verifyAttestationReceiptJson(receipt, {
      minRuleCount: 72,
      requireCleanGate: label === "solguard_attest_dogfood",
    });
    assert.equal(res.ok, true, `v1.6 ${label} failed verification`);
    assert.equal(res.webCryptoVerified, true);
    assert.equal(res.record.ruleCount, 72);
    assert.equal(bytesToHex(encodeAttestation(res.record)), receipt.raw_140b_hex);
  }

  const v17Entries = Object.entries(hist.v17_rule_count_77);
  assert.equal(v17Entries.length, 7);
  for (const [label, receipt] of v17Entries) {
    const res = await verifyAttestationReceiptJson(receipt, {
      minRuleCount: 77,
      requireCleanGate: label === "solguard_attest_dogfood",
    });
    assert.equal(res.ok, true, `v1.7 ${label} failed verification`);
    assert.equal(res.webCryptoVerified, true);
    assert.equal(res.record.ruleCount, 77);
    assert.equal(bytesToHex(encodeAttestation(res.record)), receipt.raw_140b_hex);
  }

  const v18Entries = Object.entries(hist.v18_rule_count_82);
  assert.equal(v18Entries.length, 7);
  for (const [label, receipt] of v18Entries) {
    const res = await verifyAttestationReceiptJson(receipt, {
      minRuleCount: 82,
      requireCleanGate: label === "solguard_attest_dogfood",
    });
    assert.equal(res.ok, true, `v1.8 ${label} failed verification`);
    assert.equal(res.webCryptoVerified, true);
    assert.equal(res.record.ruleCount, 82);
    assert.equal(bytesToHex(encodeAttestation(res.record)), receipt.raw_140b_hex);
  }

  const v19Entries = Object.entries(hist.v19_rule_count_87);
  assert.equal(v19Entries.length, 7);
  for (const [label, receipt] of v19Entries) {
    const res = await verifyAttestationReceiptJson(receipt, {
      minRuleCount: 87,
      requireCleanGate: label === "solguard_attest_dogfood",
    });
    assert.equal(res.ok, true, `v1.9 ${label} failed verification`);
    assert.equal(res.webCryptoVerified, true);
    assert.equal(res.record.ruleCount, 87);
    assert.equal(bytesToHex(encodeAttestation(res.record)), receipt.raw_140b_hex);
  }

  const v20Entries = Object.entries(hist.v20_rule_count_92);
  assert.equal(v20Entries.length, 7);
  for (const [label, receipt] of v20Entries) {
    const res = await verifyAttestationReceiptJson(receipt, {
      minRuleCount: 92,
      requireCleanGate: label === "solguard_attest_dogfood",
    });
    assert.equal(res.ok, true, `v2.0 ${label} failed verification`);
    assert.equal(res.webCryptoVerified, true);
    assert.equal(res.record.ruleCount, 92);
    assert.equal(bytesToHex(encodeAttestation(res.record)), receipt.raw_140b_hex);
  }

  const v21Entries = Object.entries(hist.v21_rule_count_97);
  assert.equal(v21Entries.length, 7);
  for (const [label, receipt] of v21Entries) {
    const res = await verifyAttestationReceiptJson(receipt, {
      minRuleCount: 97,
      requireCleanGate: label === "solguard_attest_dogfood",
    });
    assert.equal(res.ok, true, `v2.1 ${label} failed verification`);
    assert.equal(res.webCryptoVerified, true);
    assert.equal(res.record.ruleCount, 97);
    assert.equal(bytesToHex(encodeAttestation(res.record)), receipt.raw_140b_hex);
  }

  const v22Entries = Object.entries(hist.v22_rule_count_102);
  assert.equal(v22Entries.length, 7);
  for (const [label, receipt] of v22Entries) {
    const res = await verifyAttestationReceiptJson(receipt, {
      minRuleCount: 102,
      requireCleanGate: label === "solguard_attest_dogfood",
    });
    assert.equal(res.ok, true, `v2.2 ${label} failed verification`);
    assert.equal(res.webCryptoVerified, true);
    assert.equal(res.record.ruleCount, 102);
    assert.equal(bytesToHex(encodeAttestation(res.record)), receipt.raw_140b_hex);
  }

  const v23Entries = Object.entries(hist.v23_rule_count_107);
  assert.equal(v23Entries.length, 7);
  for (const [label, receipt] of v23Entries) {
    const res = await verifyAttestationReceiptJson(receipt, {
      minRuleCount: 107,
      requireCleanGate: label === "solguard_attest_dogfood",
    });
    assert.equal(res.ok, true, `v2.3 ${label} failed verification`);
    assert.equal(res.webCryptoVerified, true);
    assert.equal(res.record.ruleCount, 107);
    assert.equal(bytesToHex(encodeAttestation(res.record)), receipt.raw_140b_hex);
  }

  const v24Entries = Object.entries(hist.v24_rule_count_112);
  assert.equal(v24Entries.length, 7);
  for (const [label, receipt] of v24Entries) {
    const res = await verifyAttestationReceiptJson(receipt, {
      minRuleCount: 112,
      requireCleanGate: label === "solguard_attest_dogfood",
    });
    assert.equal(res.ok, true, `v2.4 ${label} failed verification`);
    assert.equal(res.webCryptoVerified, true);
    assert.equal(res.record.ruleCount, 112);
    assert.equal(bytesToHex(encodeAttestation(res.record)), receipt.raw_140b_hex);
  }

  const v25Entries = Object.entries(hist.v25_rule_count_117);
  assert.equal(v25Entries.length, 7);
  for (const [label, receipt] of v25Entries) {
    const res = await verifyAttestationReceiptJson(receipt, {
      minRuleCount: 117,
      requireCleanGate: label === "solguard_attest_dogfood",
    });
    assert.equal(res.ok, true, `v2.5 ${label} failed verification`);
    assert.equal(res.webCryptoVerified, true);
    assert.equal(res.record.ruleCount, 117);
    assert.equal(bytesToHex(encodeAttestation(res.record)), receipt.raw_140b_hex);
  }

  const v26Entries = Object.entries(hist.v26_rule_count_122);
  assert.equal(v26Entries.length, 7);
  for (const [label, receipt] of v26Entries) {
    const res = await verifyAttestationReceiptJson(receipt, {
      minRuleCount: 122,
      requireCleanGate: label === "solguard_attest_dogfood",
    });
    assert.equal(res.ok, true, `v2.6 ${label} failed verification`);
    assert.equal(res.webCryptoVerified, true);
    assert.equal(res.record.ruleCount, 122);
    assert.equal(bytesToHex(encodeAttestation(res.record)), receipt.raw_140b_hex);
  }

  const v27Entries = Object.entries(hist.v27_rule_count_127);
  assert.equal(v27Entries.length, 7);
  for (const [label, receipt] of v27Entries) {
    const res = await verifyAttestationReceiptJson(receipt, {
      minRuleCount: 127,
      requireCleanGate: label === "solguard_attest_dogfood",
    });
    assert.equal(res.ok, true, `v2.7 ${label} failed verification`);
    assert.equal(res.webCryptoVerified, true);
    assert.equal(res.record.ruleCount, 127);
    assert.equal(bytesToHex(encodeAttestation(res.record)), receipt.raw_140b_hex);
  }

  const v28Entries = Object.entries(hist.v28_rule_count_132);
  assert.equal(v28Entries.length, 7);
  for (const [label, receipt] of v28Entries) {
    const res = await verifyAttestationReceiptJson(receipt, {
      minRuleCount: 132,
      requireCleanGate: label === "solguard_attest_dogfood",
    });
    assert.equal(res.ok, true, `v2.8 ${label} failed verification`);
    assert.equal(res.webCryptoVerified, true);
    assert.equal(res.record.ruleCount, 132);
    assert.equal(bytesToHex(encodeAttestation(res.record)), receipt.raw_140b_hex);
  }

  const v29Entries = Object.entries(hist.v29_rule_count_137);
  assert.equal(v29Entries.length, 7);
  for (const [label, receipt] of v29Entries) {
    const res = await verifyAttestationReceiptJson(receipt, {
      minRuleCount: 137,
      requireCleanGate: label === "solguard_attest_dogfood",
    });
    assert.equal(res.ok, true, `v2.9 ${label} failed verification`);
    assert.equal(res.webCryptoVerified, true);
    assert.equal(res.record.ruleCount, 137);
    assert.equal(bytesToHex(encodeAttestation(res.record)), receipt.raw_140b_hex);
  }

  const v30Entries = Object.entries(hist.v30_rule_count_142);
  assert.equal(v30Entries.length, 7);
  for (const [label, receipt] of v30Entries) {
    const res = await verifyAttestationReceiptJson(receipt, {
      minRuleCount: 142,
      requireCleanGate: label === "solguard_attest_dogfood",
    });
    assert.equal(res.ok, true, `v3.0 ${label} failed verification`);
    assert.equal(res.webCryptoVerified, true);
    assert.equal(res.record.ruleCount, 142);
    assert.equal(bytesToHex(encodeAttestation(res.record)), receipt.raw_140b_hex);
  }

  const v31Entries = Object.entries(hist.v31_rule_count_147);
  assert.equal(v31Entries.length, 7);
  for (const [label, receipt] of v31Entries) {
    const res = await verifyAttestationReceiptJson(receipt, {
      minRuleCount: 147,
      requireCleanGate: label === "solguard_attest_dogfood",
    });
    assert.equal(res.ok, true, `v3.1 ${label} failed verification`);
    assert.equal(res.webCryptoVerified, true);
    assert.equal(res.record.ruleCount, 147);
    assert.equal(bytesToHex(encodeAttestation(res.record)), receipt.raw_140b_hex);
  }

  const v32Entries = Object.entries(hist.v32_rule_count_152);
  assert.equal(v32Entries.length, 7);
  for (const [label, receipt] of v32Entries) {
    const res = await verifyAttestationReceiptJson(receipt, {
      minRuleCount: 152,
      requireCleanGate: label === "solguard_attest_dogfood",
    });
    assert.equal(res.ok, true, `v3.2 ${label} failed verification`);
    assert.equal(res.webCryptoVerified, true);
    assert.equal(res.record.ruleCount, 152);
    assert.equal(bytesToHex(encodeAttestation(res.record)), receipt.raw_140b_hex);
  }

  const v33Entries = Object.entries(hist.v33_rule_count_157);
  assert.equal(v33Entries.length, 7);
  for (const [label, receipt] of v33Entries) {
    const res = await verifyAttestationReceiptJson(receipt, {
      minRuleCount: 157,
      requireCleanGate: label === "solguard_attest_dogfood",
    });
    assert.equal(res.ok, true, `v3.3 ${label} failed verification`);
    assert.equal(res.webCryptoVerified, true);
    assert.equal(res.record.ruleCount, 157);
    assert.equal(bytesToHex(encodeAttestation(res.record)), receipt.raw_140b_hex);
  }

  const v34Entries = Object.entries(hist.v34_rule_count_162);
  assert.equal(v34Entries.length, 7);
  for (const [label, receipt] of v34Entries) {
    const res = await verifyAttestationReceiptJson(receipt, {
      minRuleCount: 162,
      requireCleanGate: label === "solguard_attest_dogfood",
    });
    assert.equal(res.ok, true, `v3.4 ${label} failed verification`);
    assert.equal(res.webCryptoVerified, true);
    assert.equal(res.record.ruleCount, 162);
    assert.equal(bytesToHex(encodeAttestation(res.record)), receipt.raw_140b_hex);
  }

  const v35Entries = Object.entries(hist.v35_rule_count_167);
  assert.equal(v35Entries.length, 7);
  for (const [label, receipt] of v35Entries) {
    const res = await verifyAttestationReceiptJson(receipt, {
      minRuleCount: 167,
      requireCleanGate: label === "solguard_attest_dogfood",
    });
    assert.equal(res.ok, true, `v3.5 ${label} failed verification`);
    assert.equal(res.webCryptoVerified, true);
    assert.equal(res.record.ruleCount, 167);
    assert.equal(bytesToHex(encodeAttestation(res.record)), receipt.raw_140b_hex);
  }

  const v36Entries = Object.entries(hist.v36_rule_count_172);
  assert.equal(v36Entries.length, 7);
  for (const [label, receipt] of v36Entries) {
    const res = await verifyAttestationReceiptJson(receipt, {
      minRuleCount: 172,
      requireCleanGate: label === "solguard_attest_dogfood",
    });
    assert.equal(res.ok, true, `v3.6 ${label} failed verification`);
    assert.equal(res.webCryptoVerified, true);
    assert.equal(res.record.ruleCount, 172);
    assert.equal(bytesToHex(encodeAttestation(res.record)), receipt.raw_140b_hex);
  }

  const v37Entries = Object.entries(hist.v37_rule_count_177);
  assert.equal(v37Entries.length, 7);
  for (const [label, receipt] of v37Entries) {
    const res = await verifyAttestationReceiptJson(receipt, {
      minRuleCount: 177,
      requireCleanGate: label === "solguard_attest_dogfood",
    });
    assert.equal(res.ok, true, `v3.7 ${label} failed verification`);
    assert.equal(res.webCryptoVerified, true);
    assert.equal(res.record.ruleCount, 177);
    assert.equal(bytesToHex(encodeAttestation(res.record)), receipt.raw_140b_hex);
  }

  const v40Entries = Object.entries(hist.v40_rule_count_202);
  assert.equal(v40Entries.length, 7);
  for (const [label, receipt] of v40Entries) {
    const res = await verifyAttestationReceiptJson(receipt, {
      minRuleCount: 202,
      requireCleanGate: label === "solguard_attest_dogfood",
    });
    assert.equal(res.ok, true, `v4.0 ${label} failed verification`);
    assert.equal(res.webCryptoVerified, true);
    assert.equal(res.record.ruleCount, 202);
    assert.equal(bytesToHex(encodeAttestation(res.record)), receipt.raw_140b_hex);
  }

  const v50Entries = Object.entries(hist.v50_rule_count_227);
  assert.equal(v50Entries.length, 7);
  for (const [label, receipt] of v50Entries) {
    const res = await verifyAttestationReceiptJson(receipt, {
      minRuleCount: 227,
      requireCleanGate: label === "solguard_attest_dogfood",
    });
    assert.equal(res.ok, true, `v5.0 ${label} failed verification`);
    assert.equal(res.webCryptoVerified, true);
    assert.equal(res.record.ruleCount, 227);
    assert.equal(bytesToHex(encodeAttestation(res.record)), receipt.raw_140b_hex);
  }

  const v60Entries = Object.entries(hist.v60_rule_count_252);
  assert.equal(v60Entries.length, 7);
  for (const [label, receipt] of v60Entries) {
    const res = await verifyAttestationReceiptJson(receipt, {
      minRuleCount: 252,
      requireCleanGate: label === "solguard_attest_dogfood",
    });
    assert.equal(res.ok, true, `v6.0 ${label} failed verification`);
    assert.equal(res.webCryptoVerified, true);
    assert.equal(res.record.ruleCount, 252);
    assert.equal(bytesToHex(encodeAttestation(res.record)), receipt.raw_140b_hex);
  }

  const v70Entries = Object.entries(hist.v70_rule_count_277);
  assert.equal(v70Entries.length, 7);
  for (const [label, receipt] of v70Entries) {
    const res = await verifyAttestationReceiptJson(receipt, {
      minRuleCount: 277,
      requireCleanGate: label === "solguard_attest_dogfood",
    });
    assert.equal(res.ok, true, `v7.0 ${label} failed verification`);
    assert.equal(res.webCryptoVerified, true);
    assert.equal(res.record.ruleCount, 277);
    assert.equal(bytesToHex(encodeAttestation(res.record)), receipt.raw_140b_hex);
  }

  const v80Entries = Object.entries(hist.v80_rule_count_302);
  assert.equal(v80Entries.length, 7);
  for (const [label, receipt] of v80Entries) {
    const res = await verifyAttestationReceiptJson(receipt, {
      minRuleCount: 302,
      requireCleanGate: label === "solguard_attest_dogfood",
    });
    assert.equal(res.ok, true, `v8.0 ${label} failed verification`);
    assert.equal(res.webCryptoVerified, true);
    assert.equal(res.record.ruleCount, 302);
    assert.equal(bytesToHex(encodeAttestation(res.record)), receipt.raw_140b_hex);
  }

  const v90Entries = Object.entries(hist.v90_rule_count_327);
  assert.equal(v90Entries.length, 7);
  for (const [label, receipt] of v90Entries) {
    const res = await verifyAttestationReceiptJson(receipt, {
      minRuleCount: 327,
      requireCleanGate: label === "solguard_attest_dogfood",
    });
    assert.equal(res.ok, true, `v9.0 ${label} failed verification`);
    assert.equal(res.webCryptoVerified, true);
    assert.equal(res.record.ruleCount, 327);
    assert.equal(bytesToHex(encodeAttestation(res.record)), receipt.raw_140b_hex);
  }
});

test("100% bit-exact parity across all 7/7 live v10.0 benchmark SGATTEST vectors (rule_count=352) + clean dogfood gate (229/229 total)", async () => {
  const repos = v100Bench.repositories;
  const v100Vectors = [
    ["sealevel_attacks", repos.sealevel_attacks.attestation_140b],
    ["orca_whirlpools", repos.orca_whirlpools.exclude_tests_scan.attestation_140b],
    ["token_2022", repos.token_2022.exclude_tests_scan.attestation_140b],
    ["drift_protocol_v2", repos.drift_protocol_v2.exclude_tests_scan.attestation_140b],
    ["kamino_klend", repos.kamino_klend.exclude_tests_scan.attestation_140b],
    ["marinade_liquid_staking", repos.marinade_liquid_staking.exclude_tests_scan.attestation_140b],
  ];
  assert.equal(v100Vectors.length, 6);

  for (const [label, receipt] of v100Vectors) {
    const res = await verifyAttestationReceiptJson(receipt, { minRuleCount: 352 });
    assert.equal(res.ok, true, `${label} v10.0 verification failed`);
    assert.equal(res.webCryptoVerified, true);
    assert.equal(res.record.ruleCount, 352);
    assert.equal(bytesToHex(encodeAttestation(res.record)), receipt.raw_140b_hex);
  }

  // Clean critical gate dogfood vector on crates/solguard-attest (flags=0x01, 0 findings, 352 rules)
  const dogReceipt = v100Bench.solguard_attest_dogfood_scan.attestation_140b;
  const dogRes = await verifyAttestationReceiptJson(dogReceipt, {
    minRuleCount: 352,
    requireCleanGate: true,
  });
  assert.equal(dogRes.record.criticalCount, 0);
  assert.equal(dogRes.record.highCount, 0);
  assert.equal(dogRes.record.flags, FLAG_CLEAN_CRITICAL_GATE_PASSED);
  assert.equal(dogRes.record.cleanCriticalGatePassed, true);
  assert.equal(dogRes.record.revoked, false);
});

test("Negative tamper & structural corruption vectors are deterministically rejected", async () => {
  const baseReceipt = v60Bench.repositories.sealevel_attacks.attestation_140b;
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

test("91-byte RecordAttestation SBF instruction codec roundtrip & negative guards (ruleCount=352)", () => {
  const ix = {
    targetProgram: "11".repeat(32),
    commitSha: "24555d044802db4022112a94d6d70e74291a4b6d",
    sarifSha256: "e2d89f32d2e626cb26c89c9455079430f229498233088c8b68c0142a4068cb90",
    ruleCount: 352,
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
  assert.equal(decoded.ruleCount, 352);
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

test("Deterministic Week-2 solguard-attest verification artifact (SGATTEST-W2-V60) bit-exact Rust<->JS/WebCrypto parity", async () => {
  const res = await verifyWeek2AttestationArtifactAsync(week2Artifact);
  assert.equal(res.ok, true);
  assert.equal(res.webCryptoVerified, true);
  assert.equal(res.schema, WEEK2_ARTIFACT_SCHEMA);
  assert.equal(res.version, WEEK2_ARTIFACT_VERSION);
  assert.equal(res.ruleCount, WEEK2_RULE_COUNT);
  assert.equal(res.entriesVerified, 7);
  assert.equal(res.cleanGateEntries, 1);
  assert.equal(res.artifactBundleSha256, week2Artifact.artifact_bundle_sha256);
  assert.equal(res.artifactBundleSha256, computeWeek2BundleSha256(week2Artifact));
  assert.equal(res.artifactBundleSha256, v60Bench.week2_attestation_artifact.artifact_bundle_sha256);

  // Verify individual PDA seed derivation matches Rust compute_pda_seed_hash
  for (const e of week2Artifact.entries) {
    const pda = computePdaSeedHash(
      week2Artifact.registry_program_id,
      e.target_program,
      e.commit_sha,
      e.bump
    );
    assert.equal(pda, e.pda_seed_hash);
  }
});

test("Adversarial Week-2 solguard-attest artifact tampers are deterministically rejected", async () => {
  const clone = () => JSON.parse(JSON.stringify(week2Artifact));

  // 1. Tampered bundle SHA-256
  const badBundle = clone();
  badBundle.artifact_bundle_sha256 = "00".repeat(32);
  await assert.rejects(
    () => verifyWeek2AttestationArtifactAsync(badBundle),
    (err) => err instanceof SolguardAttestError && err.code === "StateSHA256Mismatch"
  );

  // 2. Tampered PDA seed hash
  const badPda = clone();
  badPda.entries[0].pda_seed_hash = "ff".repeat(32);
  await assert.rejects(
    () => verifyWeek2AttestationArtifactAsync(badPda),
    (err) => err instanceof SolguardAttestError && err.code === "TargetProgramMismatch"
  );

  // 3. Dishonest devnet_program_deployed = true
  const badDevnet = clone();
  badDevnet.devnet_program_deployed = true;
  await assert.rejects(
    () => verifyWeek2AttestationArtifactAsync(badDevnet),
    (err) => err instanceof SolguardAttestError && err.code === "InvalidFlags"
  );

  // 4. Dishonest claimed_zero_days = 1
  const badZd = clone();
  badZd.claimed_zero_days = 1;
  await assert.rejects(
    () => verifyWeek2AttestationArtifactAsync(badZd),
    (err) => err instanceof SolguardAttestError && err.code === "InvalidFlags"
  );

  // 5. Tampered 91B RecordAttestation payload
  const badIx = clone();
  badIx.entries[0].record_ix_91b_hex = "00" + badIx.entries[0].record_ix_91b_hex.slice(2, 170) + "ff00" + badIx.entries[0].record_ix_91b_hex.slice(174);
  await assert.rejects(
    () => verifyWeek2AttestationArtifactAsync(badIx),
    (err) => err instanceof SolguardAttestError && err.code === "InvalidInstructionData"
  );

  // 6. Unsorted entries rejected
  const badOrder = clone();
  badOrder.entries.reverse();
  await assert.rejects(
    () => verifyWeek2AttestationArtifactAsync(badOrder),
    (err) => err instanceof SolguardAttestError && err.code === "InvalidInstructionData"
  );
});

test("Deterministic Week-2 V7.0 solguard-attest verification artifact (SGATTEST-W2-V70) bit-exact Rust<->JS/WebCrypto parity", async () => {
  const res = await verifyWeek2V70AttestationArtifactAsync(week2V70Artifact);
  assert.equal(res.ok, true);
  assert.equal(res.webCryptoVerified, true);
  assert.equal(res.schema, WEEK2_V70_ARTIFACT_SCHEMA);
  assert.equal(res.version, WEEK2_V70_ARTIFACT_VERSION);
  assert.equal(res.ruleCount, WEEK2_V70_RULE_COUNT);
  assert.equal(res.entriesVerified, 7);
  assert.equal(res.cleanGateEntries, 1);
  assert.equal(res.artifactBundleSha256, week2V70Artifact.artifact_bundle_sha256);
  assert.equal(res.artifactBundleSha256, computeWeek2V70BundleSha256(week2V70Artifact));
  assert.equal(res.artifactBundleSha256, v70Bench.week2_attestation_artifact.artifact_bundle_sha256);

  for (const e of week2V70Artifact.entries) {
    const pda = computePdaSeedHash(
      week2V70Artifact.registry_program_id,
      e.target_program,
      e.commit_sha,
      e.bump
    );
    assert.equal(pda, e.pda_seed_hash);
  }
});

test("Adversarial Week-2 V7.0 solguard-attest artifact tampers are deterministically rejected", async () => {
  const clone = () => JSON.parse(JSON.stringify(week2V70Artifact));

  const badBundle = clone();
  badBundle.artifact_bundle_sha256 = "00".repeat(32);
  await assert.rejects(
    () => verifyWeek2V70AttestationArtifactAsync(badBundle),
    (err) => err instanceof SolguardAttestError && err.code === "StateSHA256Mismatch"
  );

  const badPda = clone();
  badPda.entries[0].pda_seed_hash = "ff".repeat(32);
  await assert.rejects(
    () => verifyWeek2V70AttestationArtifactAsync(badPda),
    (err) => err instanceof SolguardAttestError && err.code === "TargetProgramMismatch"
  );

  const badDevnet = clone();
  badDevnet.devnet_program_deployed = true;
  await assert.rejects(
    () => verifyWeek2V70AttestationArtifactAsync(badDevnet),
    (err) => err instanceof SolguardAttestError && err.code === "InvalidFlags"
  );

  const badZd = clone();
  badZd.claimed_zero_days = 1;
  await assert.rejects(
    () => verifyWeek2V70AttestationArtifactAsync(badZd),
    (err) => err instanceof SolguardAttestError && err.code === "InvalidFlags"
  );

  const badIx = clone();
  badIx.entries[0].record_ix_91b_hex = "00" + badIx.entries[0].record_ix_91b_hex.slice(2, 170) + "ff00" + badIx.entries[0].record_ix_91b_hex.slice(174);
  await assert.rejects(
    () => verifyWeek2V70AttestationArtifactAsync(badIx),
    (err) => err instanceof SolguardAttestError && err.code === "InvalidInstructionData"
  );

  const badOrder = clone();
  badOrder.entries.reverse();
  await assert.rejects(
    () => verifyWeek2V70AttestationArtifactAsync(badOrder),
    (err) => err instanceof SolguardAttestError && err.code === "InvalidInstructionData"
  );
});

test("Deterministic Week-2 V8.0 solguard-attest verification artifact (SGATTEST-W2-V80) bit-exact Rust<->JS/WebCrypto parity", async () => {
  const res = await verifyWeek2V80AttestationArtifactAsync(week2V80Artifact);
  assert.equal(res.ok, true);
  assert.equal(res.webCryptoVerified, true);
  assert.equal(res.schema, WEEK2_V80_ARTIFACT_SCHEMA);
  assert.equal(res.version, WEEK2_V80_ARTIFACT_VERSION);
  assert.equal(res.ruleCount, WEEK2_V80_RULE_COUNT);
  assert.equal(res.entriesVerified, 7);
  assert.equal(res.cleanGateEntries, 1);
  assert.equal(res.artifactBundleSha256, week2V80Artifact.artifact_bundle_sha256);
  assert.equal(res.artifactBundleSha256, computeWeek2V80BundleSha256(week2V80Artifact));
  assert.equal(res.artifactBundleSha256, v80Bench.week2_attestation_artifact.artifact_bundle_sha256);

  for (const e of week2V80Artifact.entries) {
    const pda = computePdaSeedHash(
      week2V80Artifact.registry_program_id,
      e.target_program,
      e.commit_sha,
      e.bump
    );
    assert.equal(pda, e.pda_seed_hash);
  }
});

test("Adversarial Week-2 V8.0 solguard-attest artifact tampers are deterministically rejected", async () => {
  const clone = () => JSON.parse(JSON.stringify(week2V80Artifact));

  const badBundle = clone();
  badBundle.artifact_bundle_sha256 = "00".repeat(32);
  await assert.rejects(
    () => verifyWeek2V80AttestationArtifactAsync(badBundle),
    (err) => err instanceof SolguardAttestError && err.code === "StateSHA256Mismatch"
  );

  const badPda = clone();
  badPda.entries[0].pda_seed_hash = "ff".repeat(32);
  await assert.rejects(
    () => verifyWeek2V80AttestationArtifactAsync(badPda),
    (err) => err instanceof SolguardAttestError && err.code === "TargetProgramMismatch"
  );

  const badDevnet = clone();
  badDevnet.devnet_program_deployed = true;
  await assert.rejects(
    () => verifyWeek2V80AttestationArtifactAsync(badDevnet),
    (err) => err instanceof SolguardAttestError && err.code === "InvalidFlags"
  );

  const badZd = clone();
  badZd.claimed_zero_days = 1;
  await assert.rejects(
    () => verifyWeek2V80AttestationArtifactAsync(badZd),
    (err) => err instanceof SolguardAttestError && err.code === "InvalidFlags"
  );

  const badIx = clone();
  badIx.entries[0].record_ix_91b_hex = "00" + badIx.entries[0].record_ix_91b_hex.slice(2, 170) + "ff00" + badIx.entries[0].record_ix_91b_hex.slice(174);
  await assert.rejects(
    () => verifyWeek2V80AttestationArtifactAsync(badIx),
    (err) => err instanceof SolguardAttestError && err.code === "InvalidInstructionData"
  );

  const badOrder = clone();
  badOrder.entries.reverse();
  await assert.rejects(
    () => verifyWeek2V80AttestationArtifactAsync(badOrder),
    (err) => err instanceof SolguardAttestError && err.code === "InvalidInstructionData"
  );
});

test("Deterministic Week-2 V9.0 solguard-attest verification artifact (SGATTEST-W2-V90) bit-exact Rust<->JS/WebCrypto parity", async () => {
  const res = await verifyWeek2V90AttestationArtifactAsync(week2V90Artifact);
  assert.equal(res.ok, true);
  assert.equal(res.webCryptoVerified, true);
  assert.equal(res.schema, WEEK2_V90_ARTIFACT_SCHEMA);
  assert.equal(res.version, WEEK2_V90_ARTIFACT_VERSION);
  assert.equal(res.ruleCount, WEEK2_V90_RULE_COUNT);
  assert.equal(res.entriesVerified, 7);
  assert.equal(res.cleanGateEntries, 1);
  assert.equal(res.artifactBundleSha256, week2V90Artifact.artifact_bundle_sha256);
  assert.equal(res.artifactBundleSha256, computeWeek2V90BundleSha256(week2V90Artifact));
  assert.equal(res.artifactBundleSha256, v90Bench.week2_attestation_artifact.artifact_bundle_sha256);

  for (const e of week2V90Artifact.entries) {
    const pda = computePdaSeedHash(
      week2V90Artifact.registry_program_id,
      e.target_program,
      e.commit_sha,
      e.bump
    );
    assert.equal(pda, e.pda_seed_hash);
  }
});

test("Adversarial Week-2 V9.0 solguard-attest artifact tampers are deterministically rejected", async () => {
  const clone = () => JSON.parse(JSON.stringify(week2V90Artifact));

  const badBundle = clone();
  badBundle.artifact_bundle_sha256 = "00".repeat(32);
  await assert.rejects(
    () => verifyWeek2V90AttestationArtifactAsync(badBundle),
    (err) => err instanceof SolguardAttestError && err.code === "StateSHA256Mismatch"
  );

  const badPda = clone();
  badPda.entries[0].pda_seed_hash = "ff".repeat(32);
  await assert.rejects(
    () => verifyWeek2V90AttestationArtifactAsync(badPda),
    (err) => err instanceof SolguardAttestError && err.code === "TargetProgramMismatch"
  );

  const badDevnet = clone();
  badDevnet.devnet_program_deployed = true;
  await assert.rejects(
    () => verifyWeek2V90AttestationArtifactAsync(badDevnet),
    (err) => err instanceof SolguardAttestError && err.code === "InvalidFlags"
  );

  const badZd = clone();
  badZd.claimed_zero_days = 1;
  await assert.rejects(
    () => verifyWeek2V90AttestationArtifactAsync(badZd),
    (err) => err instanceof SolguardAttestError && err.code === "InvalidFlags"
  );

  const badIx = clone();
  badIx.entries[0].record_ix_91b_hex = "00" + badIx.entries[0].record_ix_91b_hex.slice(2, 170) + "ff00" + badIx.entries[0].record_ix_91b_hex.slice(174);
  await assert.rejects(
    () => verifyWeek2V90AttestationArtifactAsync(badIx),
    (err) => err instanceof SolguardAttestError && err.code === "InvalidInstructionData"
  );

  const badOrder = clone();
  badOrder.entries.reverse();
  await assert.rejects(
    () => verifyWeek2V90AttestationArtifactAsync(badOrder),
    (err) => err instanceof SolguardAttestError && err.code === "InvalidInstructionData"
  );
});

test("Deterministic Week-2 V10.0 solguard-attest verification artifact (SGATTEST-W2-V100) bit-exact Rust<->JS/WebCrypto parity", async () => {
  const res = await verifyWeek2V100AttestationArtifactAsync(week2V100Artifact);
  assert.equal(res.ok, true);
  assert.equal(res.webCryptoVerified, true);
  assert.equal(res.schema, WEEK2_V100_ARTIFACT_SCHEMA);
  assert.equal(res.version, WEEK2_V100_ARTIFACT_VERSION);
  assert.equal(res.ruleCount, WEEK2_V100_RULE_COUNT);
  assert.equal(res.entriesVerified, 7);
  assert.equal(res.cleanGateEntries, 1);
  assert.equal(res.artifactBundleSha256, week2V100Artifact.artifact_bundle_sha256);
  assert.equal(res.artifactBundleSha256, computeWeek2V100BundleSha256(week2V100Artifact));
  assert.equal(res.artifactBundleSha256, v100Bench.week2_attestation_artifact.artifact_bundle_sha256);

  for (const e of week2V100Artifact.entries) {
    const pda = computePdaSeedHash(
      week2V100Artifact.registry_program_id,
      e.target_program,
      e.commit_sha,
      e.bump
    );
    assert.equal(pda, e.pda_seed_hash);
  }
});

test("Adversarial Week-2 V10.0 solguard-attest artifact tampers are deterministically rejected", async () => {
  const clone = () => JSON.parse(JSON.stringify(week2V100Artifact));

  const badBundle = clone();
  badBundle.artifact_bundle_sha256 = "00".repeat(32);
  await assert.rejects(
    () => verifyWeek2V100AttestationArtifactAsync(badBundle),
    (err) => err instanceof SolguardAttestError && err.code === "StateSHA256Mismatch"
  );

  const badPda = clone();
  badPda.entries[0].pda_seed_hash = "ff".repeat(32);
  await assert.rejects(
    () => verifyWeek2V100AttestationArtifactAsync(badPda),
    (err) => err instanceof SolguardAttestError && err.code === "TargetProgramMismatch"
  );

  const badDevnet = clone();
  badDevnet.devnet_program_deployed = true;
  await assert.rejects(
    () => verifyWeek2V100AttestationArtifactAsync(badDevnet),
    (err) => err instanceof SolguardAttestError && err.code === "InvalidFlags"
  );

  const badZd = clone();
  badZd.claimed_zero_days = 1;
  await assert.rejects(
    () => verifyWeek2V100AttestationArtifactAsync(badZd),
    (err) => err instanceof SolguardAttestError && err.code === "InvalidFlags"
  );

  const badIx = clone();
  badIx.entries[0].record_ix_91b_hex = "00" + badIx.entries[0].record_ix_91b_hex.slice(2, 170) + "ff00" + badIx.entries[0].record_ix_91b_hex.slice(174);
  await assert.rejects(
    () => verifyWeek2V100AttestationArtifactAsync(badIx),
    (err) => err instanceof SolguardAttestError && err.code === "InvalidInstructionData"
  );

  const badOrder = clone();
  badOrder.entries.reverse();
  await assert.rejects(
    () => verifyWeek2V100AttestationArtifactAsync(badOrder),
    (err) => err instanceof SolguardAttestError && err.code === "InvalidInstructionData"
  );
});
