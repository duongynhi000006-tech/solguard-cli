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
