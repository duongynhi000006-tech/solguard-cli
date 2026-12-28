// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Native GitHub Code Scanning OASIS SARIF v2.1.0 & LSP 3.17 IDE Diagnostic Exporter,
//! plus Strict Pure-Rust Structural JSON Schema Validators (`0` external crates, `0` unsafe).

use crate::sarif_benchmark::{json_escape, SARIF_SCHEMA_URI, SARIF_VERSION};
use crate::solana_ir::{AnalyzerCategory, Finding, RuleDescriptor};
use crate::v15_idl_token2022_analyzer::{parse_json, JsonValue};
use crate::v18_sarif_fixes_and_patch::SarifFix;
use std::collections::{BTreeMap, BTreeSet};

pub const SOLGUARD_V100_TOOL_NAME: &str = "SolGuard-CLI";
pub const SOLGUARD_V100_SEMVER: &str = "10.0.0";
pub const SOLGUARD_V90_TOOL_NAME: &str = SOLGUARD_V100_TOOL_NAME;
pub const SOLGUARD_V90_SEMVER: &str = SOLGUARD_V100_SEMVER;
pub const SOLGUARD_V80_TOOL_NAME: &str = SOLGUARD_V90_TOOL_NAME;
pub const SOLGUARD_V80_SEMVER: &str = SOLGUARD_V90_SEMVER;
pub const SOLGUARD_V70_TOOL_NAME: &str = SOLGUARD_V80_TOOL_NAME;
pub const SOLGUARD_V70_SEMVER: &str = SOLGUARD_V80_SEMVER;
pub const SOLGUARD_V60_TOOL_NAME: &str = SOLGUARD_V70_TOOL_NAME;
pub const SOLGUARD_V60_SEMVER: &str = SOLGUARD_V70_SEMVER;
pub const SOLGUARD_V50_TOOL_NAME: &str = SOLGUARD_V60_TOOL_NAME;
pub const SOLGUARD_V50_SEMVER: &str = SOLGUARD_V60_SEMVER;
pub const SOLGUARD_V40_TOOL_NAME: &str = SOLGUARD_V50_TOOL_NAME;
pub const SOLGUARD_V40_SEMVER: &str = SOLGUARD_V50_SEMVER;
pub const SOLGUARD_V37_TOOL_NAME: &str = SOLGUARD_V40_TOOL_NAME;
pub const SOLGUARD_V37_SEMVER: &str = SOLGUARD_V40_SEMVER;
pub const SOLGUARD_V36_TOOL_NAME: &str = SOLGUARD_V37_TOOL_NAME;
pub const SOLGUARD_V36_SEMVER: &str = SOLGUARD_V37_SEMVER;
pub const SOLGUARD_V35_TOOL_NAME: &str = SOLGUARD_V36_TOOL_NAME;
pub const SOLGUARD_V35_SEMVER: &str = SOLGUARD_V36_SEMVER;
pub const SOLGUARD_V34_TOOL_NAME: &str = SOLGUARD_V35_TOOL_NAME;
pub const SOLGUARD_V34_SEMVER: &str = SOLGUARD_V35_SEMVER;
pub const SOLGUARD_V33_TOOL_NAME: &str = SOLGUARD_V34_TOOL_NAME;
pub const SOLGUARD_V33_SEMVER: &str = SOLGUARD_V34_SEMVER;
pub const SOLGUARD_V32_TOOL_NAME: &str = SOLGUARD_V33_TOOL_NAME;
pub const SOLGUARD_V32_SEMVER: &str = SOLGUARD_V33_SEMVER;
pub const SOLGUARD_V31_TOOL_NAME: &str = SOLGUARD_V32_TOOL_NAME;
pub const SOLGUARD_V31_SEMVER: &str = SOLGUARD_V32_SEMVER;
pub const SOLGUARD_V30_TOOL_NAME: &str = SOLGUARD_V31_TOOL_NAME;
pub const SOLGUARD_V30_SEMVER: &str = SOLGUARD_V31_SEMVER;
pub const SOLGUARD_V29_TOOL_NAME: &str = SOLGUARD_V30_TOOL_NAME;
pub const SOLGUARD_V29_SEMVER: &str = SOLGUARD_V30_SEMVER;
pub const SOLGUARD_V28_TOOL_NAME: &str = SOLGUARD_V29_TOOL_NAME;
pub const SOLGUARD_V28_SEMVER: &str = SOLGUARD_V29_SEMVER;
pub const SOLGUARD_V27_TOOL_NAME: &str = SOLGUARD_V28_TOOL_NAME;
pub const SOLGUARD_V27_SEMVER: &str = SOLGUARD_V28_SEMVER;
pub const SOLGUARD_V26_TOOL_NAME: &str = SOLGUARD_V27_TOOL_NAME;
pub const SOLGUARD_V26_SEMVER: &str = SOLGUARD_V27_SEMVER;
pub const SOLGUARD_V25_TOOL_NAME: &str = SOLGUARD_V26_TOOL_NAME;
pub const SOLGUARD_V25_SEMVER: &str = SOLGUARD_V26_SEMVER;
pub const SOLGUARD_V24_TOOL_NAME: &str = SOLGUARD_V25_TOOL_NAME;
pub const SOLGUARD_V24_SEMVER: &str = SOLGUARD_V25_SEMVER;
pub const SOLGUARD_V23_TOOL_NAME: &str = SOLGUARD_V24_TOOL_NAME;
pub const SOLGUARD_V23_SEMVER: &str = SOLGUARD_V24_SEMVER;
pub const SOLGUARD_V22_TOOL_NAME: &str = SOLGUARD_V23_TOOL_NAME;
pub const SOLGUARD_V22_SEMVER: &str = SOLGUARD_V23_SEMVER;
pub const SOLGUARD_V21_TOOL_NAME: &str = SOLGUARD_V22_TOOL_NAME;
pub const SOLGUARD_V21_SEMVER: &str = SOLGUARD_V22_SEMVER;
pub const SOLGUARD_V20_TOOL_NAME: &str = SOLGUARD_V21_TOOL_NAME;
pub const SOLGUARD_V20_SEMVER: &str = SOLGUARD_V21_SEMVER;
pub const SOLGUARD_V19_TOOL_NAME: &str = SOLGUARD_V20_TOOL_NAME;
pub const SOLGUARD_V19_SEMVER: &str = SOLGUARD_V20_SEMVER;
pub const SOLGUARD_V18_TOOL_NAME: &str = SOLGUARD_V19_TOOL_NAME;
pub const SOLGUARD_V18_SEMVER: &str = SOLGUARD_V19_SEMVER;
pub const SOLGUARD_V17_TOOL_NAME: &str = SOLGUARD_V19_TOOL_NAME;
pub const SOLGUARD_V17_SEMVER: &str = SOLGUARD_V19_SEMVER;
pub const SOLGUARD_V16_TOOL_NAME: &str = SOLGUARD_V19_TOOL_NAME;
pub const SOLGUARD_V16_SEMVER: &str = SOLGUARD_V19_SEMVER;
pub const SOLGUARD_V15_TOOL_NAME: &str = SOLGUARD_V19_TOOL_NAME;
pub const SOLGUARD_V15_SEMVER: &str = SOLGUARD_V19_SEMVER;
pub const SOLGUARD_INFO_URI: &str = "https://duongynhi000006-tech.github.io/solguard-cli/";
pub const LSP_PROTOCOL_VERSION: &str = "lsp-3.17";

/// Maps each `AnalyzerCategory` to its canonical SolGuard suite identifier (`Suite-01`..`Suite-19`).
pub fn suite_label(cat: AnalyzerCategory) -> &'static str {
    match cat {
        AnalyzerCategory::CpiPrivilege => "Suite-01:CPI-Privilege",
        AnalyzerCategory::Token2022 => "Suite-02:Token-2022",
        AnalyzerCategory::PdaSafety => "Suite-03:PDA-Safety",
        AnalyzerCategory::OracleGuard => "Suite-04:Oracle-Guard",
        AnalyzerCategory::FlashLoanIntrospection => "Suite-05:Flash-Loan",
        AnalyzerCategory::VaultShareRounding => "Suite-06:Vault-Rounding",
        AnalyzerCategory::AccountLifecycle => "Suite-07:Account-Lifecycle",
        AnalyzerCategory::AnchorAltAndInit => "Suite-08:Anchor-ALT-Init",
        AnalyzerCategory::PerpClmmGovernance => "Suite-09:Perp-CLMM-Gov",
        AnalyzerCategory::RewardCallbackBridge => "Suite-10:Reward-Callback-Bridge",
        AnalyzerCategory::ModernSolanaExploit2026 => "Suite-11:Modern-Solana-2026",
        AnalyzerCategory::SealevelAccountSafety => "Suite-12:Sealevel-Attacks",
        AnalyzerCategory::PinocchioAndEcosystem2026 => "Suite-13:Pinocchio-Ecosystem",
        AnalyzerCategory::InterproceduralCpiTaint => "Suite-14:Interprocedural-Taint",
        AnalyzerCategory::AnchorIdlAndToken2022Hardening => "Suite-15:Anchor-IDL-Token2022",
        AnalyzerCategory::DefiOracleFlashLoanReentrancy => "Suite-16:DeFi-Oracle-FlashLoan-Reentrancy",
        AnalyzerCategory::RemainingAccountsAndCpiGraph => "Suite-17:Remaining-Accounts-CPI-Graph",
        AnalyzerCategory::Token2022ExtensionsAndRealloc => "Suite-18:Token2022-Extensions-Realloc",
        AnalyzerCategory::CrossProgramCpiTaintAndAnchorV031 => "Suite-19:CrossProgram-CPI-Taint-Anchor-v031",
        AnalyzerCategory::Token2022TransferHookAndPdaCollision => "Suite-20:Token2022-TransferHook-PDA-ALT-Sysvar",
        AnalyzerCategory::PostCpiReloadPermDelegateAndRemainingAccounts => "Suite-21:PostCPI-Reload-PermDelegate-Remaining-Closure-Oracle",
        AnalyzerCategory::FlashLoanIxIntrospectionAndRealloc => "Suite-22:FlashLoan-IxIntrospection-LamportRent-Realloc-Clock",
        AnalyzerCategory::AltReturnDataNonceAndTransferHook => "Suite-23:ALT-ReturnData-Nonce-TransferHook-InitIfNeeded",
        AnalyzerCategory::Token2022DeepTriage => "Suite-24:Token2022-Deep-Real-OSS-Triage",
        AnalyzerCategory::BpfAltOracleAndMev => "Suite-25:BPF-ALT-Oracle-JitoMEV-Bytemuck",
        AnalyzerCategory::HooksCnftNonceAndPool => "Suite-26:Hooks-cNFT-Nonce-Remaining-StakePool",
        AnalyzerCategory::T22GuardsLendingGovClmmPnft => "Suite-27:T22Guards-Lending-Gov-CLMM-pNFT",
        AnalyzerCategory::PasskeyMultisigAirdropCurveZk => "Suite-28:Passkey-Multisig-Airdrop-Curve-ZK",
        AnalyzerCategory::VrfSessionDlmmStakeCrank => "Suite-29:VRF-Session-DLMM-Stake-Crank",
        AnalyzerCategory::RestakingCctpWsolAclFutarchy => "Suite-30:Restaking-CCTP-WSOL-ACL-Futarchy",
        AnalyzerCategory::EphemeralPaymasterClobVestingAuction => "Suite-31:Ephemeral-Paymaster-CLOB-Vesting-Auction",
        AnalyzerCategory::SanctumMplCorePerpGroupLoaderV4 => "Suite-32:Sanctum-MplCore-PerpADL-T22Group-LoaderV4",
        AnalyzerCategory::SurgeKvaultDcaDlnEmode => "Suite-33:SwitchboardSurge-KaminoKVault-JupiterDCA-DebridgeDLN-EMode",
        AnalyzerCategory::RaydiumCpmmMeteoraDbcMarginfiPhoenixFragmetric => "Suite-34:RaydiumCpmm-MeteoraDbc-MarginfiBank-PhoenixClob-FragmetricRestake",
        AnalyzerCategory::JitoTipJupPerpsWormholeNttPumpAmmDriftVault => "Suite-35:JitoTipRouter-JupPerpsJlp-WormholeNtt-PumpAmm-DriftVault",
        AnalyzerCategory::KaminoMultMeteoraDammSolayerSusdExponentPtYtSquadsSmart => "Suite-36:KaminoMultiply-MeteoraDammV2-SolayerSusd-ExponentPtYt-SquadsSmartAcct",
        AnalyzerCategory::PerenaLoopscaleLaunchLabTensorSwapHelium => "Suite-37:PerenaNumeraire-Loopscale-RaydiumLaunchLab-TensorSwap-HeliumSubDao",
        AnalyzerCategory::PythPullSwitchboardOnDemand => "Suite-38:PythPullV2-WormholeVaa-SwitchboardOnDemand-SbVrf-DualOracle",
        AnalyzerCategory::Token2022ConfidentialCpiGuardMemo => "Suite-39:T22ConfidentialTransfer-T22ConfMintBurn-T22CpiGuard-T22MemoScaledUi-T22DefaultFrozenGroup",
        AnalyzerCategory::CnftBubblegumV2ZkCompression => "Suite-40:BubblegumV2Leaf-BubblegumV2Collection-LightZkV2Proof-LightCompressedPool-CnftEscrowNonce",
        AnalyzerCategory::BlinksActionsAnchorV031Cpi => "Suite-41:SolanaBlinkDomain-BlinkDurableNonce-AnchorInitSpace-AnchorEventCpi-AnchorRemainingCosplay",
        AnalyzerCategory::SvmAgaveV2AlutPriorityFeeBpf => "Suite-42:AgaveV2AlutFreeze-ComputeBudgetPriorityFee-BpfUpgradeBuffer-StakeV4Lockup-SvmLoadedDataCpi",
        AnalyzerCategory::InterprocCpiSignerTaint => "Suite-43:InterprocCpi-PdaSigner-RemAccounts-PostCpiReload-ReturnData",
        AnalyzerCategory::InterprocPdaLifecycleAliasing => "Suite-44:InterprocPdaSeed-CloseRevival-DupAlias-ReallocResize-LazyInit",
        AnalyzerCategory::InterprocT22HookOracleTaint => "Suite-45:InterprocT22Hook-FeeTransfer-PermDelegate-OracleConf-OracleExpo",
        AnalyzerCategory::InterprocFlashloanVaultAmmTaint => "Suite-46:InterprocFlashLoan-VaultRounding-AmmSlippage-PerpMargin-LendingLiq",
        AnalyzerCategory::InterprocGovBridgeZkSvmTaint => "Suite-47:InterprocGovTimelock-BridgeVaa-ZkNullifier-BlinksPaymaster-AgaveAlut",
        AnalyzerCategory::AnchorCpiAccountInvariantsV60 => "Suite-48:V60AnchorUncheckedCpi-CloseDust-HasOnePda-MutDupAlias-RemPrivRelay",
        AnalyzerCategory::Token2022DeepExtensionsV60 => "Suite-49:V60T22HookExtraMeta-TransferFeeDelta-PermDelMintClose-ConfApplyZero-ScaledUiQuote",
        AnalyzerCategory::ClmmTickAmmInvariantsV60 => "Suite-50:V60ClmmTickCross-FeeGrowthUnderflow-ZeroLiqPoke-AmmMultiHopK-VaultDeadShares",
        AnalyzerCategory::MevJitoOracleFlashloanV60 => "Suite-51:V60JitoTipSandwich-OracleConfExpo-FlashLoanSysvar-PerpFundingLiq-NonceAltSwap",
        AnalyzerCategory::AttestationGovSvmV60 => "Suite-52:V60SolguardAttestPda-CpiReturnData-GovTimelock-ZkNullifier-BpfLoaderV4",
        AnalyzerCategory::PinocchioZeroCopyLayoutV70 => "Suite-53:V70ZeroCopyLoadInit-BytemuckPod-PinocchioRawCpi-ReallocRent-PdaCreateBump",
        AnalyzerCategory::Token2022ExtensionCompositionV70 => "Suite-54:V70T22DefaultState-CpiGuardMemo-NonTransferGroup-MetadataWithheld-ConfMintBurn",
        AnalyzerCategory::LendingLstVaultConservationV70 => "Suite-55:V70LendingAccrual-LiquidationHealth-LstExchangeRate-VaultRounding-MarginIsolation",
        AnalyzerCategory::PerpClmmTwapRoutingV70 => "Suite-56:V70PerpOracleTwap-SettlePnl-ClmmTickSeq-RewardEmission-CrossDexRoute",
        AnalyzerCategory::SvmRuntimeVaaMultisigV70 => "Suite-57:V70ComputeBudgetFee-SysvarUncheckedLoad-BridgeVaaNonce-MultisigStaleBatch-PrecompileSigOffset",
        AnalyzerCategory::CpiGuardReloadAndCeiV80 => "Suite-58:V80T22TransferReload-CpiSignerSeeds-CloseRevoke-EmitCpiReturn-BurnSyncNative",
        AnalyzerCategory::Token2022InitAndPauseV80 => "Suite-59:V80T22InitFeeBps-InterestScaledAuth-ImmutableMemo-HookInitPin-PausableFreeze",
        AnalyzerCategory::ClockVestingTimelockV80 => "Suite-60:V80ClockNegCast-VestingCliffDiv-TimelockGrace-EpochSchedule-AuctionExpirySlot",
        AnalyzerCategory::PdaSeedAtaSystemV80 => "Suite-61:V80PdaTryFindCollision-AtaIdempotentTakeover-AtaMintSpoof-SystemCreateDust-PdaPoolReuse",
        AnalyzerCategory::OracleStakeJitoAlutAttestV80 => "Suite-62:V80PythFeedFresh-StakeDelegateLockup-JitoTipMev-AlutFreezeClose-SgattestGate",
        AnalyzerCategory::Token2022HookPermDelegateCtV90 => "Suite-63:V90T22HookExecCei-PermDelegateVault-ConfTransferZk-WithheldHarvest-DefaultFrozenClose",
        AnalyzerCategory::AmmClmmTickRoundingPoolV90 => "Suite-64:V90ClmmTickCross-SqrtPriceRounding-AmmKInvariant-FeeGrowthQ6464-FirstDepositorLp",
        AnalyzerCategory::OracleFlashLoanDrainV90 => "Suite-65:V90SpotVsTwapBreaker-FlashLoanRepayStack-OracleNegExpo-VaultDonation-LiquidationBadDebt",
        AnalyzerCategory::AnchorPinocchioReallocCloseV90 => "Suite-66:V90ReallocZeroRent-CloseRevivalDisc-PinocchioBorrowMut-InitIfNeededDust-RemAccountsCosplay",
        AnalyzerCategory::CpiReentrancyCeiCrossProgramV90 => "Suite-67:V90CpiReentrancyCei-CrossProgPrivLeak-CpiReturnOrigin-PostCpiLamport-SgattestV90Gate",
        AnalyzerCategory::LutV0TxSysvarCpiSignerV100 => "Suite-68:V100LutAuthority-SysvarV0Introspect-DynamicCpiPin-PdaUserBump-RemAccountsScrub",
        AnalyzerCategory::JitoMevBundleTipPriorityFeeV100 => "Suite-69:V100JitoTipAllowlist-PriorityFeeCap-MevRoutedSwap-KeeperAuctionDecay-BackrunRebateCei",
        AnalyzerCategory::Token2022CpiGuardTransferHookExtV100 => "Suite-70:V100T22CpiGuard-ScaledUiRawUnits-InterestBearingApr-MetadataGroup-ExtraAccountMetaPda",
        AnalyzerCategory::AnchorPinocchioZeroCopyCloseReallocV100 => "Suite-71:V100ZeroCopyPod-PinocchioAliasRealloc-BorshTrailing-PostCpiCloseRevival-InitSpaceCap",
        AnalyzerCategory::PerpLendingLstGovAttestV100 => "Suite-72:V100PerpFundingClamp-LendingEmodeHealth-LstEpochCooldown-GovTimelockCei-SgattestV100Gate",
    }
}

fn cwe_tag(cwe: &str) -> String {
    format!("external/cwe/{}", cwe.to_ascii_lowercase())
}

fn rule_help_uri(rule_id: &str) -> String {
    format!("{}#rule-{}", SOLGUARD_INFO_URI, rule_id.to_ascii_lowercase())
}

/// Deterministic end-column (1-based inclusive-exclusive span) derived from finding column & snippet.
pub fn compute_end_column(start_col: usize, snippet: &str) -> usize {
    let sc = if start_col == 0 { 1 } else { start_col };
    let span = snippet.chars().count().clamp(1, 140);
    sc.saturating_add(span)
}

/// Emits a deterministic, Pure-ASCII, GitHub Code Scanning compliant OASIS SARIF v2.1.0 JSON document.
pub fn render_sarif_v2_1_0_with_rules(rules: &[RuleDescriptor], findings: &[Finding]) -> String {
    let empty_fixes: BTreeMap<String, Vec<SarifFix>> = BTreeMap::new();
    render_sarif_v2_1_0_with_fixes(rules, findings, &empty_fixes)
}

/// Emits a deterministic, Pure-ASCII, GitHub Code Scanning & VS Code SARIF Viewer compliant
/// OASIS SARIF v2.1.0 JSON document including machine-applicable `results[].fixes[]` when available.
pub fn render_sarif_v2_1_0_with_fixes(
    rules: &[RuleDescriptor],
    findings: &[Finding],
    fixes_by_fp: &BTreeMap<String, Vec<SarifFix>>,
) -> String {
    let mut rule_index_map: BTreeMap<&'static str, (usize, &RuleDescriptor)> = BTreeMap::new();
    for (idx, r) in rules.iter().enumerate() {
        rule_index_map.insert(r.id, (idx, r));
    }

    let mut s = String::with_capacity(65_536);
    s.push_str("{\n");
    s.push_str(&format!("  \"$schema\": \"{}\",\n", SARIF_SCHEMA_URI));
    s.push_str(&format!("  \"version\": \"{}\",\n", SARIF_VERSION));
    s.push_str("  \"runs\": [\n");
    s.push_str("    {\n");
    s.push_str("      \"tool\": {\n");
    s.push_str("        \"driver\": {\n");
    s.push_str(&format!("          \"name\": \"{}\",\n", SOLGUARD_V15_TOOL_NAME));
    s.push_str(&format!("          \"version\": \"{}\",\n", SOLGUARD_V15_SEMVER));
    s.push_str(&format!(
        "          \"semanticVersion\": \"{}\",\n",
        SOLGUARD_V15_SEMVER
    ));
    s.push_str(&format!(
        "          \"informationUri\": \"{}\",\n",
        SOLGUARD_INFO_URI
    ));
    s.push_str("          \"rules\": [\n");
    for (idx, r) in rules.iter().enumerate() {
        let comma = if idx + 1 < rules.len() { "," } else { "" };
        let h_uri = rule_help_uri(r.id);
        let c_tag = cwe_tag(r.cwe);
        s.push_str("            {\n");
        s.push_str(&format!("              \"id\": \"{}\",\n", json_escape(r.id)));
        s.push_str(&format!("              \"name\": \"{}\",\n", json_escape(r.name)));
        s.push_str(&format!(
            "              \"shortDescription\": {{ \"text\": \"{}\" }},\n",
            json_escape(r.short_description)
        ));
        s.push_str(&format!(
            "              \"fullDescription\": {{ \"text\": \"{}\" }},\n",
            json_escape(r.short_description)
        ));
        s.push_str(&format!(
            "              \"help\": {{ \"text\": \"{}\" }},\n",
            json_escape(r.remediation)
        ));
        s.push_str(&format!("              \"helpUri\": \"{}\",\n", json_escape(&h_uri)));
        s.push_str(&format!(
            "              \"defaultConfiguration\": {{ \"level\": \"{}\" }},\n",
            r.default_severity.sarif_level()
        ));
        s.push_str(&format!(
            "              \"properties\": {{ \"category\": \"{}\", \"suite\": \"{}\", \"cwe\": \"{}\", \"severity\": \"{}\", \"security-severity\": \"{}\", \"tags\": [\"security\", \"solana\", \"{}\"] }}\n",
            r.category.as_str(),
            suite_label(r.category),
            r.cwe,
            r.default_severity.as_str(),
            r.default_severity.github_security_severity(),
            json_escape(&c_tag)
        ));
        s.push_str(&format!("            }}{}\n", comma));
    }
    s.push_str("          ]\n");
    s.push_str("        }\n");
    s.push_str("      },\n");
    s.push_str("      \"results\": [\n");
    for (idx, f) in findings.iter().enumerate() {
        let comma = if idx + 1 < findings.len() { "," } else { "" };
        let (rule_idx, cwe_str) = rule_index_map
            .get(f.rule_id)
            .map(|(i, r)| (*i, r.cwe))
            .unwrap_or((0, "CWE-693"));
        let start_line = if f.line == 0 { 1 } else { f.line };
        let start_col = if f.column == 0 { 1 } else { f.column };
        let end_line = start_line;
        let end_col = compute_end_column(start_col, &f.snippet);

        s.push_str("        {\n");
        s.push_str(&format!(
            "          \"ruleId\": \"{}\",\n",
            json_escape(f.rule_id)
        ));
        s.push_str(&format!("          \"ruleIndex\": {},\n", rule_idx));
        s.push_str(&format!(
            "          \"level\": \"{}\",\n",
            f.severity.sarif_level()
        ));
        s.push_str(&format!(
            "          \"message\": {{ \"text\": \"{}\" }},\n",
            json_escape(&f.message)
        ));
        s.push_str("          \"locations\": [\n");
        s.push_str("            {\n");
        s.push_str("              \"physicalLocation\": {\n");
        s.push_str(&format!(
            "                \"artifactLocation\": {{ \"uri\": \"{}\" }},\n",
            json_escape(&f.file_uri)
        ));
        s.push_str(&format!(
            "                \"region\": {{ \"startLine\": {}, \"startColumn\": {}, \"endLine\": {}, \"endColumn\": {}, \"snippet\": {{ \"text\": \"{}\" }} }}\n",
            start_line,
            start_col,
            end_line,
            end_col,
            json_escape(&f.snippet)
        ));
        s.push_str("              }\n");
        s.push_str("            }\n");
        s.push_str("          ],\n");
        s.push_str(&format!(
            "          \"partialFingerprints\": {{ \"primaryLocationLineHash\": \"{}\" }},\n",
            f.fingerprint_sha256
        ));
        if let Some(result_fixes) = fixes_by_fp.get(&f.fingerprint_sha256) {
            if !result_fixes.is_empty() {
                s.push_str("          \"fixes\": [\n");
                for (fix_idx, fix) in result_fixes.iter().enumerate() {
                    let fix_comma = if fix_idx + 1 < result_fixes.len() { "," } else { "" };
                    s.push_str("            {\n");
                    s.push_str(&format!(
                        "              \"description\": {{ \"text\": \"{}\" }},\n",
                        json_escape(&fix.description)
                    ));
                    s.push_str("              \"artifactChanges\": [\n");
                    for (ac_idx, ac) in fix.artifact_changes.iter().enumerate() {
                        let ac_comma = if ac_idx + 1 < fix.artifact_changes.len() { "," } else { "" };
                        s.push_str("                {\n");
                        s.push_str(&format!(
                            "                  \"artifactLocation\": {{ \"uri\": \"{}\" }},\n",
                            json_escape(&ac.artifact_uri)
                        ));
                        s.push_str("                  \"replacements\": [\n");
                        for (rep_idx, rep) in ac.replacements.iter().enumerate() {
                            let rep_comma = if rep_idx + 1 < ac.replacements.len() { "," } else { "" };
                            s.push_str("                    {\n");
                            s.push_str(&format!(
                                "                      \"deletedRegion\": {{ \"startLine\": {}, \"startColumn\": {}, \"endLine\": {}, \"endColumn\": {} }},\n",
                                rep.deleted_region.start_line,
                                rep.deleted_region.start_column,
                                rep.deleted_region.end_line,
                                rep.deleted_region.end_column
                            ));
                            s.push_str(&format!(
                                "                      \"insertedContent\": {{ \"text\": \"{}\" }}\n",
                                json_escape(&rep.inserted_text)
                            ));
                            s.push_str(&format!("                    }}{}\n", rep_comma));
                        }
                        s.push_str("                  ]\n");
                        s.push_str(&format!("                }}{}\n", ac_comma));
                    }
                    s.push_str("              ]\n");
                    s.push_str(&format!("            }}{}\n", fix_comma));
                }
                s.push_str("          ],\n");
            }
        }
        s.push_str(&format!(
            "          \"properties\": {{ \"category\": \"{}\", \"suite\": \"{}\", \"cwe\": \"{}\", \"severity\": \"{}\", \"symbol\": \"{}\" }}\n",
            f.category.as_str(),
            suite_label(f.category),
            cwe_str,
            f.severity.as_str(),
            json_escape(&f.symbol)
        ));
        s.push_str(&format!("        }}{}\n", comma));
    }
    s.push_str("      ]\n");
    s.push_str("    }\n");
    s.push_str("  ]\n");
    s.push_str("}\n");
    s
}

/// Emits a deterministic, Pure-ASCII LSP 3.17 PublishDiagnostics JSON bundle for IDEs
/// (VS Code / Neovim / rust-analyzer companion overlays).
pub fn render_lsp_diagnostics_json(rules: &[RuleDescriptor], findings: &[Finding]) -> String {
    let mut rule_map: BTreeMap<&'static str, &RuleDescriptor> = BTreeMap::new();
    for r in rules {
        rule_map.insert(r.id, r);
    }

    let mut by_doc: BTreeMap<&str, Vec<&Finding>> = BTreeMap::new();
    for f in findings {
        by_doc.entry(f.file_uri.as_str()).or_default().push(f);
    }

    let mut s = String::with_capacity(8192);
    s.push_str("{\n");
    s.push_str(&format!("  \"protocol\": \"{}\",\n", LSP_PROTOCOL_VERSION));
    s.push_str(&format!("  \"tool\": \"{}\",\n", SOLGUARD_V15_TOOL_NAME));
    s.push_str(&format!("  \"version\": \"{}\",\n", SOLGUARD_V15_SEMVER));
    s.push_str(&format!("  \"rule_count\": {},\n", rules.len()));
    s.push_str(&format!("  \"diagnostics_count\": {},\n", findings.len()));
    s.push_str("  \"documents\": [\n");

    let doc_count = by_doc.len();
    for (doc_idx, (uri, doc_findings)) in by_doc.into_iter().enumerate() {
        let doc_comma = if doc_idx + 1 < doc_count { "," } else { "" };
        s.push_str("    {\n");
        s.push_str(&format!("      \"uri\": \"{}\",\n", json_escape(uri)));
        s.push_str("      \"diagnostics\": [\n");
        for (f_idx, f) in doc_findings.iter().enumerate() {
            let f_comma = if f_idx + 1 < doc_findings.len() { "," } else { "" };
            let cwe_str = rule_map.get(f.rule_id).map(|r| r.cwe).unwrap_or("CWE-693");
            let href = rule_help_uri(f.rule_id);
            let start_line_0 = f.line.saturating_sub(1);
            let start_char_0 = f.column.saturating_sub(1);
            let end_col_1 = compute_end_column(f.column, &f.snippet);
            let end_char_0 = end_col_1.saturating_sub(1).max(start_char_0 + 1);

            s.push_str("        {\n");
            s.push_str(&format!(
                "          \"range\": {{ \"start\": {{ \"line\": {}, \"character\": {} }}, \"end\": {{ \"line\": {}, \"character\": {} }} }},\n",
                start_line_0, start_char_0, start_line_0, end_char_0
            ));
            s.push_str(&format!("          \"severity\": {},\n", f.severity.lsp_severity()));
            s.push_str(&format!("          \"code\": \"{}\",\n", json_escape(f.rule_id)));
            s.push_str(&format!(
                "          \"codeDescription\": {{ \"href\": \"{}\" }},\n",
                json_escape(&href)
            ));
            s.push_str("          \"source\": \"solguard\",\n");
            s.push_str(&format!(
                "          \"message\": \"{}\",\n",
                json_escape(&f.message)
            ));
            s.push_str(&format!(
                "          \"data\": {{ \"cwe\": \"{}\", \"category\": \"{}\", \"suite\": \"{}\", \"severity\": \"{}\", \"symbol\": \"{}\", \"fingerprint_sha256\": \"{}\", \"remediation\": \"{}\" }}\n",
                cwe_str,
                f.category.as_str(),
                suite_label(f.category),
                f.severity.as_str(),
                json_escape(&f.symbol),
                f.fingerprint_sha256,
                json_escape(f.remediation)
            ));
            s.push_str(&format!("        }}{}\n", f_comma));
        }
        s.push_str("      ]\n");
        s.push_str(&format!("    }}{}\n", doc_comma));
    }

    s.push_str("  ]\n");
    s.push_str("}\n");
    s
}

// ============================================================================
// Strict Pure-Rust Structural JSON Schema Validators (SARIF 2.1.0 & LSP 3.17)
// ============================================================================

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_cwe_id(s: &str) -> bool {
    let Some(num) = s.strip_prefix("CWE-") else {
        return false;
    };
    !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit())
}

fn is_valid_security_severity_str(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 2 {
        return false;
    }
    let Ok(whole) = parts[0].parse::<u32>() else {
        return false;
    };
    let Ok(frac) = parts[1].parse::<u32>() else {
        return false;
    };
    (whole < 10 && frac <= 9) || (whole == 10 && frac == 0)
}

/// Strictly parses and validates an OASIS SARIF v2.1.0 JSON string against GitHub Code Scanning
/// requirements (exact rule count, unique rule IDs, valid CWEs/tags/security-severity, exact
/// `ruleIndex` bindings, 1-based line/column spans, and 64-hex `primaryLocationLineHash`).
pub fn validate_sarif_v2_1_0_json(
    sarif_str: &str,
    expected_rule_count: usize,
) -> Result<(usize, usize), String> {
    if !sarif_str.is_ascii() || sarif_str.contains('\r') {
        return Err("SARIF must be Pure-ASCII LF".to_string());
    }
    let root = parse_json(sarif_str).map_err(|e| format!("SARIF JSON parse error: {:?}", e))?;
    if root.get("$schema").and_then(JsonValue::as_str) != Some(SARIF_SCHEMA_URI) {
        return Err("Invalid or missing SARIF $schema URI".to_string());
    }
    if root.get("version").and_then(JsonValue::as_str) != Some("2.1.0") {
        return Err("Invalid or missing SARIF version 2.1.0".to_string());
    }
    let runs = root
        .get("runs")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| "Missing runs array".to_string())?;
    if runs.len() != 1 {
        return Err(format!("Expected exactly 1 SARIF run, got {}", runs.len()));
    }
    let run = &runs[0];
    let driver = run
        .get("tool")
        .and_then(|t| t.get("driver"))
        .ok_or_else(|| "Missing tool.driver".to_string())?;
    if driver.get("name").and_then(JsonValue::as_str) != Some(SOLGUARD_V15_TOOL_NAME) {
        return Err("Unexpected tool.driver.name".to_string());
    }
    if driver.get("version").and_then(JsonValue::as_str) != Some(SOLGUARD_V15_SEMVER) {
        return Err("Unexpected tool.driver.version".to_string());
    }
    let rules = driver
        .get("rules")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| "Missing tool.driver.rules".to_string())?;
    if rules.len() != expected_rule_count {
        return Err(format!(
            "Expected {} SARIF rules, got {}",
            expected_rule_count,
            rules.len()
        ));
    }

    let mut rule_ids: Vec<String> = Vec::with_capacity(rules.len());
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    for (idx, r) in rules.iter().enumerate() {
        let id = r
            .get("id")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("Rule {} missing id", idx))?;
        if !seen_ids.insert(id.to_string()) {
            return Err(format!("Duplicate SARIF rule id: {}", id));
        }
        let level = r
            .get("defaultConfiguration")
            .and_then(|c| c.get("level"))
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("Rule {} missing defaultConfiguration.level", id))?;
        if !matches!(level, "error" | "warning" | "note") {
            return Err(format!("Rule {} invalid SARIF level: {}", id, level));
        }
        let props = r
            .get("properties")
            .ok_or_else(|| format!("Rule {} missing properties", id))?;
        let cwe = props
            .get("cwe")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("Rule {} missing properties.cwe", id))?;
        if !is_valid_cwe_id(cwe) {
            return Err(format!("Rule {} invalid CWE: {}", id, cwe));
        }
        let sec_sev = props
            .get("security-severity")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("Rule {} missing properties.security-severity", id))?;
        if !is_valid_security_severity_str(sec_sev) {
            return Err(format!("Rule {} invalid security-severity: {}", id, sec_sev));
        }
        let tags = props
            .get("tags")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| format!("Rule {} missing properties.tags", id))?;
        let expected_cwe_tag = cwe_tag(cwe);
        let has_cwe_tag = tags
            .iter()
            .any(|t| t.as_str() == Some(expected_cwe_tag.as_str()));
        if !has_cwe_tag {
            return Err(format!(
                "Rule {} missing expected tag {}",
                id, expected_cwe_tag
            ));
        }
        rule_ids.push(id.to_string());
    }

    let results = run
        .get("results")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| "Missing runs[0].results".to_string())?;
    for (idx, res) in results.iter().enumerate() {
        let rid = res
            .get("ruleId")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("Result {} missing ruleId", idx))?;
        let ridx = res
            .get("ruleIndex")
            .and_then(JsonValue::as_i64)
            .ok_or_else(|| format!("Result {} missing integer ruleIndex", idx))?;
        if ridx < 0 || (ridx as usize) >= rule_ids.len() {
            return Err(format!("Result {} ruleIndex {} out of bounds", idx, ridx));
        }
        if rule_ids[ridx as usize] != rid {
            return Err(format!(
                "Result {} ruleIndex {} points to {}, expected {}",
                idx, ridx, rule_ids[ridx as usize], rid
            ));
        }
        let lvl = res
            .get("level")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("Result {} missing level", idx))?;
        if !matches!(lvl, "error" | "warning" | "note") {
            return Err(format!("Result {} invalid level {}", idx, lvl));
        }
        let locs = res
            .get("locations")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| format!("Result {} missing locations", idx))?;
        if locs.is_empty() {
            return Err(format!("Result {} locations array is empty", idx));
        }
        let phys = locs[0]
            .get("physicalLocation")
            .ok_or_else(|| format!("Result {} missing physicalLocation", idx))?;
        let uri = phys
            .get("artifactLocation")
            .and_then(|a| a.get("uri"))
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("Result {} missing artifactLocation.uri", idx))?;
        if uri.is_empty() {
            return Err(format!("Result {} empty artifactLocation.uri", idx));
        }
        let reg = phys
            .get("region")
            .ok_or_else(|| format!("Result {} missing region", idx))?;
        let sl = reg
            .get("startLine")
            .and_then(JsonValue::as_i64)
            .ok_or_else(|| format!("Result {} missing startLine", idx))?;
        let sc = reg
            .get("startColumn")
            .and_then(JsonValue::as_i64)
            .ok_or_else(|| format!("Result {} missing startColumn", idx))?;
        let el = reg
            .get("endLine")
            .and_then(JsonValue::as_i64)
            .ok_or_else(|| format!("Result {} missing endLine", idx))?;
        let ec = reg
            .get("endColumn")
            .and_then(JsonValue::as_i64)
            .ok_or_else(|| format!("Result {} missing endColumn", idx))?;
        if sl < 1 || sc < 1 || el < sl || (el == sl && ec <= sc) {
            return Err(format!(
                "Result {} invalid 1-based region ({}:{}..{}:{})",
                idx, sl, sc, el, ec
            ));
        }
        let fp = res
            .get("partialFingerprints")
            .and_then(|p| p.get("primaryLocationLineHash"))
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("Result {} missing primaryLocationLineHash", idx))?;
        if !is_lower_hex_64(fp) {
            return Err(format!("Result {} invalid 64-hex fingerprint: {}", idx, fp));
        }
        let r_cwe = res
            .get("properties")
            .and_then(|p| p.get("cwe"))
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("Result {} missing properties.cwe", idx))?;
        if !is_valid_cwe_id(r_cwe) {
            return Err(format!("Result {} invalid properties.cwe: {}", idx, r_cwe));
        }
        if let Some(fixes_val) = res.get("fixes") {
            let fixes = fixes_val
                .as_array()
                .ok_or_else(|| format!("Result {} fixes must be an array", idx))?;
            for (f_idx, fix) in fixes.iter().enumerate() {
                let desc = fix
                    .get("description")
                    .and_then(|d| d.get("text"))
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| format!("Result {} fix {} missing description.text", idx, f_idx))?;
                if desc.is_empty() {
                    return Err(format!("Result {} fix {} empty description.text", idx, f_idx));
                }
                let changes = fix
                    .get("artifactChanges")
                    .and_then(JsonValue::as_array)
                    .ok_or_else(|| format!("Result {} fix {} missing artifactChanges", idx, f_idx))?;
                if changes.is_empty() {
                    return Err(format!("Result {} fix {} empty artifactChanges", idx, f_idx));
                }
                for (c_idx, ch) in changes.iter().enumerate() {
                    let ch_uri = ch
                        .get("artifactLocation")
                        .and_then(|a| a.get("uri"))
                        .and_then(JsonValue::as_str)
                        .ok_or_else(|| {
                            format!(
                                "Result {} fix {} change {} missing artifactLocation.uri",
                                idx, f_idx, c_idx
                            )
                        })?;
                    if ch_uri.is_empty() {
                        return Err(format!(
                            "Result {} fix {} change {} empty artifactLocation.uri",
                            idx, f_idx, c_idx
                        ));
                    }
                    let reps = ch
                        .get("replacements")
                        .and_then(JsonValue::as_array)
                        .ok_or_else(|| {
                            format!(
                                "Result {} fix {} change {} missing replacements",
                                idx, f_idx, c_idx
                            )
                        })?;
                    if reps.is_empty() {
                        return Err(format!(
                            "Result {} fix {} change {} empty replacements",
                            idx, f_idx, c_idx
                        ));
                    }
                    for (r_idx, rep) in reps.iter().enumerate() {
                        let dreg = rep.get("deletedRegion").ok_or_else(|| {
                            format!(
                                "Result {} fix {} change {} rep {} missing deletedRegion",
                                idx, f_idx, c_idx, r_idx
                            )
                        })?;
                        let rsl = dreg
                            .get("startLine")
                            .and_then(JsonValue::as_i64)
                            .ok_or_else(|| format!("Result {} fix {} missing deletedRegion.startLine", idx, f_idx))?;
                        let rsc = dreg
                            .get("startColumn")
                            .and_then(JsonValue::as_i64)
                            .ok_or_else(|| format!("Result {} fix {} missing deletedRegion.startColumn", idx, f_idx))?;
                        let rel = dreg
                            .get("endLine")
                            .and_then(JsonValue::as_i64)
                            .ok_or_else(|| format!("Result {} fix {} missing deletedRegion.endLine", idx, f_idx))?;
                        let rec = dreg
                            .get("endColumn")
                            .and_then(JsonValue::as_i64)
                            .ok_or_else(|| format!("Result {} fix {} missing deletedRegion.endColumn", idx, f_idx))?;
                        if rsl < 1 || rsc < 1 || rel < rsl || (rel == rsl && rec < rsc) {
                            return Err(format!(
                                "Result {} fix {} invalid deletedRegion ({}:{}..{}:{})",
                                idx, f_idx, rsl, rsc, rel, rec
                            ));
                        }
                        if rep
                            .get("insertedContent")
                            .and_then(|ic| ic.get("text"))
                            .and_then(JsonValue::as_str)
                            .is_none()
                        {
                            return Err(format!(
                                "Result {} fix {} missing insertedContent.text",
                                idx, f_idx
                            ));
                        }
                    }
                }
            }
        }
    }

    Ok((rules.len(), results.len()))
}

/// Strictly parses and validates an LSP 3.17 JSON diagnostics bundle emitted by SolGuard.
pub fn validate_lsp_diagnostics_json(
    lsp_str: &str,
    expected_rule_count: usize,
) -> Result<(usize, usize), String> {
    if !lsp_str.is_ascii() || lsp_str.contains('\r') {
        return Err("LSP JSON must be Pure-ASCII LF".to_string());
    }
    let root = parse_json(lsp_str).map_err(|e| format!("LSP JSON parse error: {:?}", e))?;
    if root.get("protocol").and_then(JsonValue::as_str) != Some(LSP_PROTOCOL_VERSION) {
        return Err("Invalid or missing LSP protocol version".to_string());
    }
    if root.get("tool").and_then(JsonValue::as_str) != Some(SOLGUARD_V15_TOOL_NAME) {
        return Err("Unexpected LSP tool name".to_string());
    }
    if root.get("version").and_then(JsonValue::as_str) != Some(SOLGUARD_V15_SEMVER) {
        return Err("Unexpected LSP tool version".to_string());
    }
    let rc = root
        .get("rule_count")
        .and_then(JsonValue::as_i64)
        .ok_or_else(|| "Missing rule_count".to_string())?;
    if rc as usize != expected_rule_count {
        return Err(format!(
            "Expected LSP rule_count={}, got {}",
            expected_rule_count, rc
        ));
    }
    let declared_total = root
        .get("diagnostics_count")
        .and_then(JsonValue::as_i64)
        .ok_or_else(|| "Missing diagnostics_count".to_string())?;
    let docs = root
        .get("documents")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| "Missing documents array".to_string())?;

    let mut actual_total: i64 = 0;
    for (d_idx, doc) in docs.iter().enumerate() {
        let uri = doc
            .get("uri")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("Document {} missing uri", d_idx))?;
        if uri.is_empty() {
            return Err(format!("Document {} empty uri", d_idx));
        }
        let diags = doc
            .get("diagnostics")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| format!("Document {} missing diagnostics", d_idx))?;
        for (i, d) in diags.iter().enumerate() {
            actual_total += 1;
            let range = d
                .get("range")
                .ok_or_else(|| format!("Doc {} diag {} missing range", d_idx, i))?;
            let sl = range
                .get("start")
                .and_then(|p| p.get("line"))
                .and_then(JsonValue::as_i64)
                .ok_or_else(|| format!("Doc {} diag {} missing start.line", d_idx, i))?;
            let sc = range
                .get("start")
                .and_then(|p| p.get("character"))
                .and_then(JsonValue::as_i64)
                .ok_or_else(|| format!("Doc {} diag {} missing start.character", d_idx, i))?;
            let el = range
                .get("end")
                .and_then(|p| p.get("line"))
                .and_then(JsonValue::as_i64)
                .ok_or_else(|| format!("Doc {} diag {} missing end.line", d_idx, i))?;
            let ec = range
                .get("end")
                .and_then(|p| p.get("character"))
                .and_then(JsonValue::as_i64)
                .ok_or_else(|| format!("Doc {} diag {} missing end.character", d_idx, i))?;
            if sl < 0 || sc < 0 || el < sl || (el == sl && ec <= sc) {
                return Err(format!(
                    "Doc {} diag {} invalid 0-based LSP range ({}:{}..{}:{})",
                    d_idx, i, sl, sc, el, ec
                ));
            }
            let sev = d
                .get("severity")
                .and_then(JsonValue::as_i64)
                .ok_or_else(|| format!("Doc {} diag {} missing severity", d_idx, i))?;
            if !matches!(sev, 1..=4) {
                return Err(format!("Doc {} diag {} invalid LSP severity {}", d_idx, i, sev));
            }
            if d.get("source").and_then(JsonValue::as_str) != Some("solguard") {
                return Err(format!("Doc {} diag {} unexpected source", d_idx, i));
            }
            let data = d
                .get("data")
                .ok_or_else(|| format!("Doc {} diag {} missing data", d_idx, i))?;
            let cwe = data
                .get("cwe")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| format!("Doc {} diag {} missing data.cwe", d_idx, i))?;
            if !is_valid_cwe_id(cwe) {
                return Err(format!("Doc {} diag {} invalid data.cwe {}", d_idx, i, cwe));
            }
            let fp = data
                .get("fingerprint_sha256")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| format!("Doc {} diag {} missing data.fingerprint_sha256", d_idx, i))?;
            if !is_lower_hex_64(fp) {
                return Err(format!("Doc {} diag {} invalid fingerprint", d_idx, i));
            }
        }
    }

    if actual_total != declared_total {
        return Err(format!(
            "LSP diagnostics_count mismatch: declared {}, actual {}",
            declared_total, actual_total
        ));
    }

    Ok((docs.len(), actual_total as usize))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sarif_benchmark::{all_v100_rules, run_corpus_benchmark};

    #[test]
    fn test_v15_exporter_01_full_corpus_sarif_v2_1_0_strict_schema_valid() {
        let rep = run_corpus_benchmark();
        let rules = all_v100_rules();
        let sarif = render_sarif_v2_1_0_with_rules(&rules, &rep.all_findings);
        let (n_rules, n_results) =
            validate_sarif_v2_1_0_json(&sarif, 352).expect("SARIF must satisfy strict schema");
        assert_eq!(n_rules, 352);
        assert_eq!(n_results, rep.all_findings.len());
        assert!(n_results >= 344);
    }

    #[test]
    fn test_v15_exporter_02_full_corpus_lsp_317_strict_schema_valid() {
        let rep = run_corpus_benchmark();
        let rules = all_v100_rules();
        let lsp = render_lsp_diagnostics_json(&rules, &rep.all_findings);
        let (n_docs, n_diags) =
            validate_lsp_diagnostics_json(&lsp, 352).expect("LSP JSON must satisfy strict schema");
        assert!(n_docs >= 344);
        assert_eq!(n_diags, rep.all_findings.len());
    }

    #[test]
    fn test_v15_exporter_03_negative_schema_tamper_rejected() {
        let rep = run_corpus_benchmark();
        let rules = all_v100_rules();
        let sarif = render_sarif_v2_1_0_with_rules(&rules, &rep.all_findings);

        // Tamper 1: wrong ruleIndex binding
        let bad_idx = sarif.replacen("\"ruleIndex\": 0,", "\"ruleIndex\": 1,", 1);
        assert!(validate_sarif_v2_1_0_json(&bad_idx, 352).is_err());

        // Tamper 2: invalid SARIF version
        let bad_ver = sarif.replacen("\"version\": \"2.1.0\"", "\"version\": \"2.0.0\"", 1);
        assert!(validate_sarif_v2_1_0_json(&bad_ver, 352).is_err());

        // Tamper 3: invalid LSP severity
        let lsp = render_lsp_diagnostics_json(&rules, &rep.all_findings);
        let bad_sev = lsp.replacen("\"severity\": 1,", "\"severity\": 9,", 1);
        assert!(validate_lsp_diagnostics_json(&bad_sev, 352).is_err());

        // Tamper 4: mismatched LSP diagnostics_count
        let bad_cnt = lsp.replacen(
            &format!("\"diagnostics_count\": {},", rep.all_findings.len()),
            "\"diagnostics_count\": 999,",
            1,
        );
        assert!(validate_lsp_diagnostics_json(&bad_cnt, 352).is_err());
    }

    #[test]
    fn test_v15_exporter_04_empty_findings_sarif_and_lsp_valid() {
        let rules = all_v100_rules();
        let sarif = render_sarif_v2_1_0_with_rules(&rules, &[]);
        let (r_cnt, res_cnt) = validate_sarif_v2_1_0_json(&sarif, 352).expect("empty SARIF valid");
        assert_eq!(r_cnt, 352);
        assert_eq!(res_cnt, 0);

        let lsp = render_lsp_diagnostics_json(&rules, &[]);
        let (d_cnt, diag_cnt) = validate_lsp_diagnostics_json(&lsp, 352).expect("empty LSP valid");
        assert_eq!(d_cnt, 0);
        assert_eq!(diag_cnt, 0);
    }

    #[test]
    fn test_v15_exporter_05_all_352_rules_have_valid_cwe_and_security_severity_in_sarif() {
        let rules = all_v100_rules();
        assert_eq!(rules.len(), 352);
        let sarif = render_sarif_v2_1_0_with_rules(&rules, &[]);
        let root = parse_json(&sarif).expect("valid SARIF JSON");
        let sarif_rules = root
            .get("runs")
            .and_then(JsonValue::as_array)
            .and_then(|a| a.first())
            .and_then(|r| r.get("tool"))
            .and_then(|t| t.get("driver"))
            .and_then(|d| d.get("rules"))
            .and_then(JsonValue::as_array)
            .expect("rules array");
        assert_eq!(sarif_rules.len(), 352);
        for r in sarif_rules {
            let props = r.get("properties").expect("properties");
            let cwe = props.get("cwe").and_then(JsonValue::as_str).expect("cwe");
            assert!(cwe.starts_with("CWE-"), "bad CWE {}", cwe);
            let suite = props.get("suite").and_then(JsonValue::as_str).expect("suite");
            assert!(suite.starts_with("Suite-"), "bad suite {}", suite);
            let sec = props
                .get("security-severity")
                .and_then(JsonValue::as_str)
                .expect("security-severity");
            assert!(matches!(sec, "9.8" | "8.5" | "6.5" | "3.5"), "bad score {}", sec);
        }
    }

    #[test]
    fn test_v18_exporter_06_tampered_sarif_fixes_rejected_fail_closed() {
        let rules = all_v100_rules();
        let src = "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct GrowBad<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(mut, realloc = 1024, realloc::payer = payer, realloc::zero = false)]
    pub vault: Account<'info, VaultState>,
    pub system_program: Program<'info, System>,
}
";
        let findings = crate::sarif_benchmark::analyze_solana_source("grow.rs", src);
        let mut src_map = BTreeMap::new();
        src_map.insert("grow.rs".to_string(), src.to_string());
        let fixes = crate::v18_sarif_fixes_and_patch::build_sarif_fixes_map(&src_map, &findings);
        let sarif = render_sarif_v2_1_0_with_fixes(&rules, &findings, &fixes);
        validate_sarif_v2_1_0_json(&sarif, 352).expect("valid SARIF with fixes");

        // Tamper deletedRegion startLine to 0 -> must fail closed
        let bad_fix = sarif.replacen("\"deletedRegion\": { \"startLine\": 6,", "\"deletedRegion\": { \"startLine\": 0,", 1);
        assert!(validate_sarif_v2_1_0_json(&bad_fix, 352).is_err());
    }
}
