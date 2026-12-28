// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v6.0.0 -- Suite 48: Anchor Account Constraints & Cross-File CPI Invariants (SG-V48-001..SG-V48-005).
//!
//! Powered by `v60_symbolic_invariant_engine::evaluate_v60_symbolic_suite` atop `InterprocCallGraph`.
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::solana_ir::{AnalyzerCategory, Finding, ParsedSource, RuleDescriptor, Severity};
use crate::v50_interproc_callgraph_taint_engine::InterprocCallGraph;
use crate::v60_symbolic_invariant_engine::{evaluate_v60_symbolic_suite, V60SymbolicRuleSpec};

pub const V48_ANCHOR_CPI_ACCOUNT_INVARIANTS_V60_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V48-001",
        name: "V60AnchorUncheckedCpiProgramOwnerSpoof",
        category: AnalyzerCategory::AnchorCpiAccountInvariantsV60,
        default_severity: Severity::Critical,
        cwe: "CWE-284",
        short_description: "Cross-file Anchor UncheckedAccount/AccountInfo CPI dispatch lacks transitive program-ID pin, executable/owner check, checked transfer bound, or caller signer",
        remediation: "Use Anchor `Program<'info, ...>` / `Interface<'info, ...>` or enforce transitive `require_keys_eq!(*program_info.key, spl_token::ID)`, `executable`/owner verification, checked `u128` transfer cap, and `Signer<'info>` before `invoke` / `invoke_signed`.",
    },
    RuleDescriptor {
        id: "SG-V48-002",
        name: "V60AnchorCloseDustResurrectionAcrossCpi",
        category: AnalyzerCategory::AnchorCpiAccountInvariantsV60,
        default_severity: Severity::Critical,
        cwe: "CWE-672",
        short_description: "Cross-file raw lamport drain (`try_borrow_mut_lamports` / `lamports.borrow_mut`) lacks transitive system-program pin, `CLOSED_ACCOUNT_DISCRIMINATOR` / data zeroing, checked lamport bound, or admin signer",
        remediation: "Use Anchor `#[account(mut, close = destination)]` or enforce `CLOSED_ACCOUNT_DISCRIMINATOR`, `assign(&system_program::ID)`, `data.fill(0)`, checked lamport arithmetic, and authority `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V48-003",
        name: "V60AnchorHasOnePdaAuthorityDesync",
        category: AnalyzerCategory::AnchorCpiAccountInvariantsV60,
        default_severity: Severity::Critical,
        cwe: "CWE-863",
        short_description: "Cross-file Anchor authority rotation lacks transitive `has_one`/program pin, canonical PDA seeds/bump or two-step pending authority check, checked timelock window, or current-admin signer",
        remediation: "Enforce Anchor `has_one = authority` + canonical `seeds`/`bump` or two-step `pending_authority`, checked timelock delay via `Clock`, and `Signer<'info>` before mutating `.authority` / `.admin`.",
    },
    RuleDescriptor {
        id: "SG-V48-004",
        name: "V60AnchorMutDuplicateAccountSelfTransferInflation",
        category: AnalyzerCategory::AnchorCpiAccountInvariantsV60,
        default_severity: Severity::Critical,
        cwe: "CWE-362",
        short_description: "Cross-file dual mutable account mutation lacks transitive `a.key() != b.key()` distinctness constraint, checked balance conservation, or owner signer",
        remediation: "Enforce `#[account(constraint = source.key() != destination.key())]` (or `require_keys_neq!`), checked `u128` conservation arithmetic, and `Signer<'info>` before mutating paired accounts.",
    },
    RuleDescriptor {
        id: "SG-V48-005",
        name: "V60AnchorRemainingAccountsSignerPrivilegeRelay",
        category: AnalyzerCategory::AnchorCpiAccountInvariantsV60,
        default_severity: Severity::Critical,
        cwe: "CWE-269",
        short_description: "Cross-file `remaining_accounts` iteration lacks transitive program-owner whitelist, discriminator/typed deserialization & dedup check, checked slice/amount bound, or authority signer",
        remediation: "Validate every `remaining_accounts` entry with explicit `.owner` check, typed `Account::try_from` / `AccountLoader::try_from` discriminator + pubkey deduplication, checked slice/amount caps, and `Signer<'info>`.",
    },
];

#[derive(Clone, Debug, Default)]
pub struct V48AnchorCpiReport {
    pub unchecked_cpi_owner_sites: usize,
    pub close_dust_revival_sites: usize,
    pub has_one_pda_desync_sites: usize,
    pub mut_dup_self_transfer_sites: usize,
    pub rem_priv_relay_sites: usize,
    pub multi_hop_paths: usize,
    pub cross_file_paths: usize,
    pub provenance_verified_paths: usize,
    pub checked_u128_verified_paths: usize,
    pub findings: Vec<Finding>,
}

const SPECS: [V60SymbolicRuleSpec; 5] = [
    V60SymbolicRuleSpec {
        rule: &V48_ANCHOR_CPI_ACCOUNT_INVARIANTS_V60_RULES[0],
        sink_markers: &["invoke_signed(", "invoke_unchecked(", "invoke_signed_unchecked("],
        sink_context_markers: &["UncheckedAccount", "AccountInfo", "cpi_program", "target_program", "program_info"],
        skip_path_substrings: &[
            "token-2022/program/",
            "token-2022/interface/",
            "program/src/entrypoint.rs",
            "program/src/processor.rs",
            "program/src/extension/",
            "interface/src/",
        ],
        authority_pin_guards: &[
            "Program<",
            "Interface<",
            "require_keys_eq!",
            "check_program_account",
            "spl_token::ID",
            "spl_token_2022::ID",
            "token_2022::ID",
            "token::ID",
            "system_program::ID",
            "associated_token::ID",
            "program_id ==",
            ".key() ==",
            ".key ==",
            "address =",
            "crate::ID",
            "crate::id()",
        ],
        protocol_invariant_guards: &[
            "executable",
            "owner ==",
            ".owner",
            "CpiContext",
            "Account<",
            "AccountLoader<",
            "InterfaceAccount<",
            "has_one",
            "seeds =",
            "require!",
            "validate!",
            "check_",
        ],
        checked_u128_guards: &["amount", "lamports", "balance", "limit", "max_", "cap", "delta", "transfer", "fee", "u128", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "signer_seeds", "with_signer", "authority", "admin", "payer", "owner"],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[
            "Program<'info, Token>",
            "Program<'info, Token2022>",
            "Program<'info, System>",
            "Interface<'info, TokenInterface>",
        ],
        missing_authority_label: "Anchor CPI program-ID pin",
        missing_invariant_label: "executable & owner verification",
        missing_u128_label: "checked u128 transfer bound",
        missing_signer_label: "caller signer & authority lock",
    },
    V60SymbolicRuleSpec {
        rule: &V48_ANCHOR_CPI_ACCOUNT_INVARIANTS_V60_RULES[1],
        sink_markers: &["try_borrow_mut_lamports", "lamports.borrow_mut()", "sub_lamports("],
        sink_context_markers: &["= 0", "close", "drain", "sweep", "dest_starting_lamports"],
        skip_path_substrings: &[
            "token-2022/program/",
            "token-2022/interface/",
            "program/src/entrypoint.rs",
            "program/src/processor.rs",
            "program/src/extension/",
            "interface/src/",
        ],
        authority_pin_guards: &[
            "system_program::ID",
            "System>",
            "Program<",
            "assign(",
            "close =",
            "owner ==",
            "require_keys_eq!",
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "CLOSED_ACCOUNT_DISCRIMINATOR",
            "close =",
            "assign(&system_program::ID)",
            "assign(&solana_program::system_program::ID)",
            "data.fill(0)",
            "realloc(0",
            "resize(0",
            "zeroed",
        ],
        checked_u128_guards: &["lamports", "balance", "rent", "amount", "dest", "u128", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "has_one", "authority", "admin", "owner", "payer"],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &["close ="],
        missing_authority_label: "system-program pin",
        missing_invariant_label: "CLOSED_ACCOUNT_DISCRIMINATOR & data-zero guard",
        missing_u128_label: "checked u128 lamport drain bound",
        missing_signer_label: "admin signer & reentry lock",
    },
    V60SymbolicRuleSpec {
        rule: &V48_ANCHOR_CPI_ACCOUNT_INVARIANTS_V60_RULES[2],
        sink_markers: &[
            ".authority =",
            ".pending_authority =",
            ".fee_authority =",
            ".protocol_authority =",
            "rotate_authority_state(",
        ],
        sink_context_markers: &["authority", "admin", "Context<", "AccountInfo", "Account<", "config", "state"],
        skip_path_substrings: &[
            "token-2022/program/",
            "token-2022/interface/",
            "program/src/entrypoint.rs",
            "program/src/processor.rs",
            "program/src/extension/",
            "interface/src/",
        ],
        authority_pin_guards: &[
            "has_one",
            "require_keys_eq!",
            "Program<",
            "Account<",
            "AccountLoader<",
            "address =",
            "owner ==",
            "crate::ID",
            "authority.key()",
        ],
        protocol_invariant_guards: &[
            "seeds =",
            "bump",
            "find_program_address",
            "pending_authority",
            "timelock",
            "constraint =",
            "has_one",
            "require!",
            "validate!",
        ],
        checked_u128_guards: &["timestamp", "slot", "timelock", "delay", "epoch", "elapsed", "clock", "Clock", "authority", "u64", "i64", "u128"],
        signer_replay_guards: &["Signer<", "is_signer", "signer"],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        missing_authority_label: "authority program / has_one pin",
        missing_invariant_label: "canonical PDA bump or pending-authority check",
        missing_u128_label: "checked timelock elapsed bound",
        missing_signer_label: "current-admin signer & replay lock",
    },
    V60SymbolicRuleSpec {
        rule: &V48_ANCHOR_CPI_ACCOUNT_INVARIANTS_V60_RULES[3],
        sink_markers: &["user_b =", "dest_vault.", "dst_account.", "to_vault.", "settle_dual_vault_transfer("],
        sink_context_markers: &["user_a", "source_vault", "src_account", "from_vault", "&mut"],
        skip_path_substrings: &[
            "token-2022/program/",
            "token-2022/interface/",
            "program/src/entrypoint.rs",
            "program/src/processor.rs",
            "program/src/extension/",
            "interface/src/",
        ],
        authority_pin_guards: &[
            "spl_token::ID",
            "spl_token_2022::ID",
            "token::ID",
            "Program<",
            "Interface<",
            "require_keys_eq!",
            "owner ==",
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "key() !=",
            "require_keys_neq!",
            "!= dest",
            "!= dst",
            "!= to_vault",
            "!= user_b",
            "mint ==",
        ],
        checked_u128_guards: &["balance", "amount", "total", "vault", "u128", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "authority", "owner"],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &["user_a.key() != user_b.key()", "require_keys_neq!"],
        missing_authority_label: "token-program / owner pin",
        missing_invariant_label: "distinct source!=destination key & mint-match check",
        missing_u128_label: "checked u128 balance conservation",
        missing_signer_label: "owner signer & lock",
    },
    V60SymbolicRuleSpec {
        rule: &V48_ANCHOR_CPI_ACCOUNT_INVARIANTS_V60_RULES[4],
        sink_markers: &["remaining_accounts"],
        sink_context_markers: &[
            "try_borrow_mut",
            "try_deserialize",
            "Account::try_from",
            "AccountLoader::try_from",
            "unpack(",
            "invoke_signed(",
            "invoke(",
            "iter()",
            "split_first()",
            ".get(",
        ],
        skip_path_substrings: &[
            "token-2022/program/",
            "token-2022/interface/",
            "program/src/entrypoint.rs",
            "program/src/processor.rs",
            "program/src/extension/",
            "interface/src/",
        ],
        authority_pin_guards: &[
            "owner ==",
            ".owner",
            "require_keys_eq!",
            "Program<",
            "Interface<",
            "Account::try_from",
            "AccountLoader::try_from",
            "InterfaceAccount::try_from",
            "parse_remaining_accounts",
            "spl_token",
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "discriminator",
            "try_deserialize",
            "Account::try_from",
            "AccountLoader::try_from",
            "InterfaceAccount::try_from",
            "key() !=",
            "dedup",
            "BTreeSet",
            "HashSet",
            "AccountsType",
            "RemainingAccounts",
            "len()",
            "chunks",
            "require!",
            "validate!",
        ],
        checked_u128_guards: &["len", "count", "amount", "balance", "index", "offset", "total", "limit", "max", "u128", "u64", "usize"],
        signer_replay_guards: &["Signer<", "is_signer", "signer_seeds", "has_one", "authority", "owner", "payer", "Context<"],
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &["RemainingAccountsDuplicatedAccountsType", "parse_remaining_accounts"],
        missing_authority_label: "remaining-accounts owner pin",
        missing_invariant_label: "discriminator & key-dedup check",
        missing_u128_label: "checked u128 slice/amount bound",
        missing_signer_label: "authority signer & freeze lock",
    },
];

pub fn analyze_v48_with_graph(
    parsed_files: &[ParsedSource],
    graph: &InterprocCallGraph,
) -> V48AnchorCpiReport {
    let ev = evaluate_v60_symbolic_suite(parsed_files, graph, &SPECS);
    V48AnchorCpiReport {
        unchecked_cpi_owner_sites: ev.site_counts[0],
        close_dust_revival_sites: ev.site_counts[1],
        has_one_pda_desync_sites: ev.site_counts[2],
        mut_dup_self_transfer_sites: ev.site_counts[3],
        rem_priv_relay_sites: ev.site_counts[4],
        multi_hop_paths: ev.multi_hop_paths,
        cross_file_paths: ev.cross_file_paths,
        provenance_verified_paths: ev.provenance_verified_paths,
        checked_u128_verified_paths: ev.checked_u128_verified_paths,
        findings: ev.findings,
    }
}

pub fn analyze_v48_anchor_cpi_workspace(parsed_files: &[ParsedSource]) -> V48AnchorCpiReport {
    let graph = InterprocCallGraph::build(parsed_files);
    analyze_v48_with_graph(parsed_files, &graph)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_pair(
        idx: usize,
        sink_body: &str,
        guard_body: &str,
        expected_rule: &str,
    ) {
        let entry_v = ParsedSource::parse(
            "programs/vault/src/instructions/entry.rs",
            &format!("pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    relay::hop_{}(acct, amt, cap)\n}}\n", idx, idx),
        );
        let relay = ParsedSource::parse(
            "programs/vault/src/helpers/relay.rs",
            &format!("pub fn hop_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    sinks::sink_{}(acct, amt, cap)\n}}\n", idx, idx),
        );
        let sink = ParsedSource::parse(
            "programs/vault/src/sinks/sinks.rs",
            &format!("pub fn sink_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n", idx, sink_body),
        );
        let rep_v = analyze_v48_anchor_cpi_workspace(&[entry_v, relay.clone(), sink.clone()]);
        assert_eq!(rep_v.findings.len(), 1, "vuln mismatch: {:?}", rep_v.findings);
        assert_eq!(rep_v.findings[0].rule_id, expected_rule);
        assert!(rep_v.findings[0].message.contains("v60 symbolic depth=2, cross_file=true"));

        let entry_s = ParsedSource::parse(
            "programs/vault/src/instructions/entry.rs",
            &format!("pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    guards::guard_{}(acct, amt, cap)?;\n    relay::hop_{}(acct, amt, cap)\n}}\n", idx, idx, idx),
        );
        let guard = ParsedSource::parse(
            "programs/vault/src/guards/guards.rs",
            &format!("pub fn guard_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n", idx, guard_body),
        );
        let rep_s = analyze_v48_anchor_cpi_workspace(&[entry_s, guard, relay, sink]);
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP: {:?}", rep_s.findings);
        assert_eq!(rep_s.provenance_verified_paths, 1);
        assert_eq!(rep_s.checked_u128_verified_paths, 1);
    }

    #[test]
    fn test_v48_01_unchecked_cpi_owner_spoof_vuln_and_safe() {
        run_pair(
            0,
            "    let cpi_program = acct;\n    invoke_signed(&ix, &[cpi_program.clone()], &[])?;",
            "    require_keys_eq!(*acct.key, spl_token::ID);\n    require!(acct.executable && acct.owner == &spl_token::ID, ProgramError::InvalidArgument);\n    let transfer_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let limit_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(transfer_u128 <= limit_u128 && caller.is_signer, ProgramError::InvalidAccountData);",
            "SG-V48-001",
        );
    }

    #[test]
    fn test_v48_02_close_dust_revival_vuln_and_safe() {
        run_pair(
            1,
            "    let mut drain = acct.try_borrow_mut_lamports()?;\n    **drain = 0;",
            "    require_keys_eq!(*sys_prog.key, system_program::ID);\n    let _tomb = CLOSED_ACCOUNT_DISCRIMINATOR;\n    acct.assign(&system_program::ID);\n    let drain_lamports = u128::from(amt).checked_sub(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(drain_lamports <= u128::from(cap) && admin.is_signer, ProgramError::InvalidAccountData);",
            "SG-V48-002",
        );
    }

    #[test]
    fn test_v48_03_has_one_pda_desync_vuln_and_safe() {
        run_pair(
            2,
            "    rotate_authority_state(acct, amt, cap)?;",
            "    require_keys_eq!(*cfg.key, crate::ID);\n    require!(pending_authority == new_key && bump == canonical_bump, ProgramError::InvalidArgument);\n    let elapsed = u128::from(amt).checked_sub(u128::from(cap)).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(elapsed >= timelock_delay && admin.is_signer, ProgramError::InvalidAccountData);",
            "SG-V48-003",
        );
    }

    #[test]
    fn test_v48_04_mut_duplicate_self_transfer_vuln_and_safe() {
        run_pair(
            3,
            "    let _src = &mut source_vault;\n    settle_dual_vault_transfer(acct, amt, cap)?;",
            "    require_keys_eq!(*tok_prog.key, spl_token::ID);\n    require!(source_vault.key() != dest_vault.key() && source_vault.mint == dest_vault.mint, ProgramError::InvalidArgument);\n    let total_balance = u128::from(amt).checked_add(u128::from(cap)).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(total_balance > 0 && owner.is_signer, ProgramError::InvalidAccountData);",
            "SG-V48-004",
        );
    }

    #[test]
    fn test_v48_05_remaining_accounts_priv_relay_vuln_and_safe() {
        run_pair(
            4,
            "    for item in remaining_accounts.iter() {\n        let _d = item.try_borrow_mut_data()?;\n    }",
            "    require_keys_eq!(*item.owner, crate::ID);\n    let parsed = Account::try_from(item)?;\n    let mut seen = BTreeSet::new();\n    require!(seen.insert(parsed.key()), ProgramError::InvalidArgument);\n    let count = u128::from(amt).checked_add(u128::from(cap)).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(count <= max_len && authority.is_signer, ProgramError::InvalidAccountData);",
            "SG-V48-005",
        );
    }
}
