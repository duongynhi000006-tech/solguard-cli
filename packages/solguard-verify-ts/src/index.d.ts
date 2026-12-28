// SPDX-License-Identifier: Apache-2.0

export declare const ATTESTATION_SEED_PREFIX: "solguard-attest";
export declare const ATTESTATION_DISCRIMINATOR: "SGATTEST";
export declare const ATTESTATION_ACCOUNT_LEN: 140;

export declare const FLAG_CLEAN_CRITICAL_GATE_PASSED: 1;
export declare const FLAG_REVOKED: 2;
export declare const VALID_FLAGS_MASK: 3;

export declare const IX_TAG_RECORD_ATTESTATION: 0;
export declare const IX_TAG_REVOKE_ATTESTATION: 1;
export declare const IX_RECORD_LEN: 91;
export declare const IX_REVOKE_LEN: 1;

export type SolguardAttestErrorCode =
  | "InvalidAccountDataLen"
  | "InvalidDiscriminator"
  | "InvalidRuleCount"
  | "InvalidFlags"
  | "StateSHA256Mismatch"
  | "SarifSHA256Mismatch"
  | "TargetProgramMismatch"
  | "CommitShaMismatch"
  | "AuthorityMismatch"
  | "InsufficientRuleCount"
  | "CleanCriticalGateFailed"
  | "AttestationRevoked"
  | "InvalidHexLength"
  | "InvalidHexChar"
  | "InvalidFieldRange"
  | "InvalidInstructionData"
  | "UnknownInstructionTag";

export declare class SolguardAttestError extends Error {
  readonly code: SolguardAttestErrorCode;
  constructor(code: SolguardAttestErrorCode, message: string);
}

export interface SolguardAttestationRecord {
  layoutBytes: 140;
  discriminator: "SGATTEST";
  authority: string;
  targetProgram: string;
  commitSha: string;
  sarifSha256: string;
  ruleCount: number;
  criticalCount: number;
  highCount: number;
  bump: number;
  flags: number;
  cleanCriticalGatePassed: boolean;
  revoked: boolean;
  slot: bigint;
  raw140bHex: string;
  stateSha256: string;
}

export interface EncodeAttestationInput {
  authority: string;
  targetProgram: string;
  commitSha: string;
  sarifSha256: string;
  ruleCount: number;
  criticalCount: number;
  highCount: number;
  bump: number;
  flags?: number;
  revoked?: boolean;
  slot: bigint | number;
}

export interface AttestationVerifyExpectations {
  expectedStateSha256?: string;
  expectedSarifSha256?: string;
  sarifBytes?: Uint8Array | string;
  expectedTargetProgram?: string;
  expectedCommitSha?: string;
  minRuleCount?: number;
  requireCleanGate?: boolean;
  rejectRevoked?: boolean;
}

export interface AttestationVerificationResult {
  ok: true;
  webCryptoVerified?: boolean;
  record: SolguardAttestationRecord;
}

export interface AttestationReceiptJson {
  layout_bytes?: number;
  discriminator?: string;
  authority?: string;
  target_program?: string;
  commit_sha?: string;
  sarif_sha256?: string;
  rule_count?: number;
  critical_count?: number;
  high_count?: number;
  bump?: number;
  flags?: number;
  clean_critical_gate_passed?: boolean;
  slot?: number | bigint;
  raw_140b_hex: string;
  state_sha256?: string;
}

export interface RecordAttestationInstruction {
  tag?: 0;
  targetProgram: string;
  commitSha: string;
  sarifSha256: string;
  ruleCount: number;
  criticalCount: number;
  highCount: number;
}

export declare function sha256Bytes(data: Uint8Array): Uint8Array;
export declare function bytesToHex(bytes: Uint8Array): string;
export declare function hexToBytes(hex: string, expectedByteLen?: number): Uint8Array;
export declare function sha256Hex(input: Uint8Array | string): string;
export declare function sha256HexAsync(input: Uint8Array | string): Promise<string>;

export declare function decodeAttestation(input: Uint8Array | string): SolguardAttestationRecord;
export declare function encodeAttestation(rec: EncodeAttestationInput): Uint8Array;
export declare function verifyAttestation(
  input: Uint8Array | string,
  expected?: AttestationVerifyExpectations
): AttestationVerificationResult;
export declare function verifyAttestationAsync(
  input: Uint8Array | string,
  expected?: AttestationVerifyExpectations
): Promise<AttestationVerificationResult>;
export declare function verifyAttestationReceiptJson(
  receipt: AttestationReceiptJson,
  expected?: AttestationVerifyExpectations
): Promise<AttestationVerificationResult>;

export declare function encodeRecordInstruction(ix: RecordAttestationInstruction): Uint8Array;
export declare function decodeRecordInstruction(data: Uint8Array): Required<RecordAttestationInstruction>;

export declare const WEEK2_ARTIFACT_SCHEMA: "SGATTEST-W2-V60";
export declare const WEEK2_ARTIFACT_VERSION: "6.0.0";
export declare const WEEK2_RULE_COUNT: 252;
export declare const WEEK2_ANALYZER_SUITES: 52;
export declare const WEEK2_REGISTRY_DOMAIN_LABEL: string;

export declare const WEEK2_V70_ARTIFACT_SCHEMA: "SGATTEST-W2-V70";
export declare const WEEK2_V70_ARTIFACT_VERSION: "7.0.0";
export declare const WEEK2_V70_RULE_COUNT: 277;
export declare const WEEK2_V70_ANALYZER_SUITES: 57;
export declare const WEEK2_V70_REGISTRY_DOMAIN_LABEL: string;

export declare const WEEK2_V80_ARTIFACT_SCHEMA: "SGATTEST-W2-V80";
export declare const WEEK2_V80_ARTIFACT_VERSION: "8.0.0";
export declare const WEEK2_V80_RULE_COUNT: 302;
export declare const WEEK2_V80_ANALYZER_SUITES: 62;
export declare const WEEK2_V80_REGISTRY_DOMAIN_LABEL: string;

export declare const WEEK2_V90_ARTIFACT_SCHEMA: "SGATTEST-W2-V90";
export declare const WEEK2_V90_ARTIFACT_VERSION: "9.0.0";
export declare const WEEK2_V90_RULE_COUNT: 327;
export declare const WEEK2_V90_ANALYZER_SUITES: 67;
export declare const WEEK2_V90_REGISTRY_DOMAIN_LABEL: string;

export declare const WEEK2_V100_ARTIFACT_SCHEMA: "SGATTEST-W2-V100";
export declare const WEEK2_V100_ARTIFACT_VERSION: "10.0.0";
export declare const WEEK2_V100_RULE_COUNT: 352;
export declare const WEEK2_V100_ANALYZER_SUITES: 72;
export declare const WEEK2_V100_REGISTRY_DOMAIN_LABEL: string;

export interface Week2AttestEntryJson extends AttestationReceiptJson {
  label: string;
  revoked: boolean;
  record_ix_91b_hex: string;
  revoke_ix_1b_hex: string;
  pda_seed_hash: string;
  lifecycle_invariants_verified: boolean;
}

export interface Week2VerificationArtifactJson {
  schema: "SGATTEST-W2-V60" | "SGATTEST-W2-V70" | "SGATTEST-W2-V80" | "SGATTEST-W2-V90" | "SGATTEST-W2-V100";
  version: "6.0.0" | "7.0.0" | "8.0.0" | "9.0.0" | "10.0.0";
  rule_count: number;
  analyzer_suites: number;
  registry_program_id: string;
  self_test_sarif_sha256: string;
  self_test_corpus_sha256: string;
  devnet_program_deployed: boolean;
  live_mainnet_program_deployed: boolean;
  claimed_zero_days: number;
  fabricated_tx_hashes: number;
  entry_count: number;
  artifact_bundle_sha256: string;
  entries: Week2AttestEntryJson[];
}

export interface Week2ArtifactVerificationResult {
  ok: true;
  webCryptoVerified: boolean;
  schema: string;
  version: string;
  ruleCount: number;
  entriesVerified: number;
  cleanGateEntries: number;
  artifactBundleSha256: string;
}

export declare function computePdaSeedHash(
  registryProgramIdHex: string,
  targetProgramHex: string,
  commitShaHex: string,
  bump: number
): string;
export declare function computeWeek2BundleSha256(artifact: Week2VerificationArtifactJson): string;
export declare function computeWeek2V70BundleSha256(artifact: Week2VerificationArtifactJson): string;
export declare function computeWeek2V80BundleSha256(artifact: Week2VerificationArtifactJson): string;
export declare function computeWeek2V90BundleSha256(artifact: Week2VerificationArtifactJson): string;
export declare function computeWeek2V100BundleSha256(artifact: Week2VerificationArtifactJson): string;
export declare function verifyWeek2AttestationArtifactAsync(
  artifact: Week2VerificationArtifactJson
): Promise<Week2ArtifactVerificationResult>;
export declare function verifyWeek2V70AttestationArtifactAsync(
  artifact: Week2VerificationArtifactJson
): Promise<Week2ArtifactVerificationResult>;
export declare function verifyWeek2V80AttestationArtifactAsync(
  artifact: Week2VerificationArtifactJson
): Promise<Week2ArtifactVerificationResult>;
export declare function verifyWeek2V90AttestationArtifactAsync(
  artifact: Week2VerificationArtifactJson
): Promise<Week2ArtifactVerificationResult>;
export declare function verifyWeek2V100AttestationArtifactAsync(
  artifact: Week2VerificationArtifactJson
): Promise<Week2ArtifactVerificationResult>;
