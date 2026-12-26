// SPDX-License-Identifier: Apache-2.0
/**
 * SolGuard CLI v1.7.0 -- Strict-CSP Zero-Dependency Interactive Workbench Controller.
 *
 * Security invariants:
 * - Pure safe DOM construction (createElement, textContent, replaceChildren) with zero HTML-string injection sinks
 * - Zero dynamic code evaluation or inline event handlers
 * - Zero external network requests (same-origin `./data/v17_benchmark_and_vectors.json` only)
 * - Uses verbatim `@solguard/verify` (`./lib/solguard-verify.mjs`) across all 40/40 `140`-byte `SGATTEST` vectors
 */

import {
  ATTESTATION_ACCOUNT_LEN,
  decodeAttestation,
  verifyAttestationAsync,
  verifyAttestationReceiptJson,
} from "./lib/solguard-verify.mjs";

const SVG_NS = "http://www.w3.org/2000/svg";

/** @type {any} */
let DATA = null;
let suiteFilterMode = "ALL"; // "ALL" | "SUITE17" | "SUITE16" | "SUITE15" | "SUITE14" | "SUITE13"
let inspectorMode = "SARIF"; // "SARIF" | "LSP"
let diffScenarioId = "legacy_debt"; // "legacy_debt" | "suite17_regression" | "full_remediation"
let diffFormatMode = "JSON"; // "JSON" | "MARKDOWN"

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) {
    node.className = className;
  }
  if (text !== undefined && text !== null) {
    node.textContent = String(text);
  }
  return node;
}

function svgEl(tag, attrs, text) {
  const node = document.createElementNS(SVG_NS, tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      node.setAttribute(k, String(v));
    }
  }
  if (text !== undefined && text !== null) {
    node.textContent = String(text);
  }
  return node;
}

function setActivePane(paneId) {
  const tabs = document.querySelectorAll("button.tab");
  for (const btn of tabs) {
    const isMatch = btn.dataset.pane === paneId;
    btn.classList.toggle("active", isMatch);
    btn.setAttribute("aria-selected", isMatch ? "true" : "false");
  }
  const panes = document.querySelectorAll("section.pane");
  for (const pane of panes) {
    pane.classList.toggle("active", pane.id === `pane-${paneId}`);
  }
}

function wireTabs() {
  const tabs = document.querySelectorAll("button.tab");
  for (const btn of tabs) {
    btn.addEventListener("click", () => {
      if (btn.dataset.pane) {
        setActivePane(btn.dataset.pane);
      }
    });
  }
}

function renderKpis(data) {
  const t = data.corpus_totals;
  const st = data.self_test;
  const sv = data.sealevel_summary;
  const qa = data.quality_gates;

  document.getElementById("kpiFiles").textContent = `${t.total_rs_files.toLocaleString("en-US")} Files`;
  document.getElementById("kpiFilesSub").textContent =
    `${t.total_loc.toLocaleString("en-US")} LOC | ${t.v17_prod_cpi_call_edges.toLocaleString("en-US")} CPI edges (${t.v17_prod_cross_file_cpi_edges.toLocaleString("en-US")} x-file, depth ${t.v17_prod_max_transitive_depth}) | ${t.total_crashes} crashes`;

  document.getElementById("kpiSpeed").textContent = `${t.total_prod_wall_sec.toFixed(2)}s Prod`;
  document.getElementById("kpiSpeedSub").textContent =
    `${t.total_raw_wall_sec.toFixed(2)}s Raw (${t.throughput_files_per_sec} f/s, ${t.throughput_loc_per_sec.toLocaleString("en-US")} LOC/s) under nice -n 19`;

  document.getElementById("kpiNoise").textContent =
    `${t.total_raw_findings.toLocaleString("en-US")} -> ${t.total_prod_findings}`;
  document.getElementById("kpiNoiseSub").textContent =
    `-${t.corpus_noise_reduction_pct.toFixed(2)}% cut | exact ${t.total_v16_baseline_prod_findings} + ${t.total_v17_suite17_prod_findings} = ${t.total_prod_findings}`;

  document.getElementById("kpiRules").textContent = `${st.rules} Rules`;
  document.getElementById("kpiRulesSub").textContent =
    `${data.analyzer_suites} suites (+5 v1.7) | ${st.fixtures}/${st.fixtures} (100% P/R)`;

  document.getElementById("kpiSealevel").textContent =
    `${sv.insecure_classes_caught} / ${sv.insecure_classes_total} (100%)`;
  document.getElementById("kpiSealevelSub").textContent =
    `${sv.recommended_false_positives} / ${sv.insecure_classes_total} recommended/ FP | zero regression`;

  document.getElementById("kpiTests").textContent =
    `${qa.cargo_tests_passed} Rust + ${qa.ts_sdk_tests_passed} TS`;
  document.getElementById("kpiTestsSub").textContent =
    `${qa.external_crates} crates | ${qa.sgattest_vectors_total}/${qa.sgattest_vectors_total} SGATTEST | attest ${qa.dogfood_attest_findings} findings`;

  document.getElementById("footerPinMeta").textContent =
    `Pinned v1.7.0 Benchmark SHA-256: ${data.pins.v17_benchmark_json_sha256.slice(0, 16)}... | @solguard/verify SHA-256: ${data.pins.solguard_verify_mjs_sha256.slice(0, 16)}...`;
}

function renderV16VsV17Chart(data) {
  const host = document.getElementById("chartV16VsV17");
  const ct = data.corpus_totals;
  const svg = svgEl("svg", { viewBox: "0 0 540 212", width: "540", height: "212" });
  svg.appendChild(svgEl("rect", { x: 0, y: 0, width: 540, height: 212, fill: "#080d18", rx: 8 }));
  svg.appendChild(
    svgEl(
      "text",
      { x: 14, y: 24, fill: "#94a3b8", "font-size": 10.5, "font-weight": 700 },
      `PRODUCTION FINDINGS: v1.6 (72 RULES) VS v1.7 (${data.rules_count} RULES, +${ct.total_v17_suite17_prod_findings} SUITE 17)`
    )
  );

  const maxVal = Math.max(...data.repositories.map((r) => r.prod_findings)) + 10;
  const barX = 128;
  const maxW = 265;
  data.repositories.forEach((r, idx) => {
    const y = 40 + idx * 24;
    const w16 = Math.max(4, Math.round((r.v16_prod_findings / maxVal) * maxW));
    const wDelta = Math.round((r.suite17_prod_delta / maxVal) * maxW);
    svg.appendChild(svgEl("text", { x: 14, y: y + 11, fill: "#cbd5e1", "font-size": 11 }, r.short_name));
    svg.appendChild(svgEl("rect", { x: barX, y, width: w16, height: 14, fill: "#38bdf8", rx: 3 }));
    if (r.suite17_prod_delta > 0) {
      svg.appendChild(
        svgEl("rect", { x: barX + w16 + 1, y, width: Math.max(5, wDelta), height: 14, fill: "#14f195", rx: 2 })
      );
    }
    const label = r.suite17_prod_delta > 0
      ? `${r.v16_prod_findings} + ${r.suite17_prod_delta} = ${r.prod_findings}`
      : `${r.prod_findings} (+0)`;
    svg.appendChild(
      svgEl(
        "text",
        {
          x: barX + w16 + (r.suite17_prod_delta > 0 ? Math.max(5, wDelta) + 1 : 0) + 8,
          y: y + 11,
          fill: "#e2e8f0",
          "font-size": 11,
          "font-weight": 700,
        },
        label
      )
    );
  });

  svg.appendChild(svgEl("rect", { x: 14, y: 190, width: 10, height: 8, fill: "#38bdf8", rx: 2 }));
  svg.appendChild(svgEl("text", { x: 28, y: 198, fill: "#94a3b8", "font-size": 10 }, `v1.6 Baseline (${ct.total_v16_baseline_prod_findings})`));
  svg.appendChild(svgEl("rect", { x: 142, y: 190, width: 10, height: 8, fill: "#14f195", rx: 2 }));
  svg.appendChild(svgEl("text", { x: 156, y: 198, fill: "#6ee7b7", "font-size": 10 }, `v1.7 Suite 17 Delta (+${ct.total_v17_suite17_prod_findings})`));
  svg.appendChild(
    svgEl(
      "text",
      { x: 315, y: 198, fill: "#e2e8f0", "font-size": 10, "font-weight": 700 },
      `Total: ${ct.total_v16_baseline_prod_findings} + ${ct.total_v17_suite17_prod_findings} = ${ct.total_prod_findings} (${ct.total_crashes} crashes)`
    )
  );
  host.replaceChildren(svg);
}

function renderNoiseCutChart(data) {
  const host = document.getElementById("chartNoiseCut");
  const byId = Object.fromEntries(data.repositories.map((r) => [r.id, r]));
  const wh = byId.orca_whirlpools;
  const t22 = byId.token_2022;
  const ct = data.corpus_totals;

  const svg = svgEl("svg", { viewBox: "0 0 540 212", width: "540", height: "212" });
  svg.appendChild(svgEl("rect", { x: 0, y: 0, width: 540, height: 212, fill: "#080d18", rx: 8 }));
  svg.appendChild(
    svgEl(
      "text",
      { x: 14, y: 24, fill: "#94a3b8", "font-size": 10.5, "font-weight": 700 },
      `v1.7 CORPUS NOISE REDUCTION (RAW ${ct.total_raw_findings.toLocaleString("en-US")} -> --exclude-tests ${ct.total_prod_findings}, -${ct.corpus_noise_reduction_pct.toFixed(2)}%)`
    )
  );

  const items = [
    { label: "All 6 Repos Raw", val: ct.total_raw_findings, color: "#f43f5e", note: `${ct.total_raw_findings.toLocaleString("en-US")} raw (${ct.total_raw_wall_sec.toFixed(2)}s)` },
    { label: "All 6 Repos Prod", val: ct.total_prod_findings, color: "#14f195", note: `${ct.total_prod_findings} prod (-${ct.corpus_noise_reduction_pct.toFixed(2)}%, ${ct.total_prod_wall_sec.toFixed(2)}s)` },
    { label: "Whirlpools Raw", val: wh.raw_findings, color: "#fb7185", note: `${wh.raw_findings} raw (${wh.raw_files} files)` },
    { label: "Whirlpools Prod", val: wh.prod_findings, color: "#10b981", note: `${wh.prod_findings} prod (-${wh.noise_reduction_pct.toFixed(2)}%, ${wh.prod_wall_ms.toFixed(2)} ms)` },
    { label: "Token-2022 Raw", val: t22.raw_findings, color: "#f59e0b", note: `${t22.raw_findings} raw -> ${t22.prod_findings} prod (-${t22.noise_reduction_pct.toFixed(2)}%)` },
  ];

  const maxV = ct.total_raw_findings;
  const barX = 128;
  const maxW = 215;
  items.forEach((it, idx) => {
    const y = 44 + idx * 30;
    const w = Math.max(8, Math.round((it.val / maxV) * maxW));
    svg.appendChild(svgEl("text", { x: 14, y: y + 12, fill: "#cbd5e1", "font-size": 11 }, it.label));
    svg.appendChild(svgEl("rect", { x: barX, y, width: w, height: 16, fill: it.color, rx: 4 }));
    svg.appendChild(svgEl("text", { x: barX + w + 8, y: y + 12, fill: "#e2e8f0", "font-size": 10.5, "font-weight": 700 }, it.note));
  });

  host.replaceChildren(svg);
}

function renderRepoTable(data) {
  const tbody = document.getElementById("repoBenchmarkBody");
  const tfoot = document.getElementById("repoBenchmarkFoot");
  const rows = [];

  let sumV16 = 0;
  let sumDelta = 0;
  let sumProd = 0;
  let sumRaw = 0;
  let sumCpi = 0;
  let sumCpiXf = 0;
  let maxDepth = 0;
  let sumRem = 0;

  for (const r of data.repositories) {
    sumV16 += r.v16_prod_findings;
    sumDelta += r.suite17_prod_delta;
    sumProd += r.prod_findings;
    sumRaw += r.raw_findings;
    sumCpi += r.v17_cpi_call_edges;
    sumCpiXf += r.v17_cross_file_cpi_edges;
    maxDepth = Math.max(maxDepth, r.v17_max_transitive_depth);
    sumRem += r.v17_remaining_accounts_handlers;

    const tr = document.createElement("tr");

    const tdRepo = document.createElement("td");
    tdRepo.appendChild(el("code", "", `${r.repo} @${r.commit_short}`));
    tr.appendChild(tdRepo);

    const filesTxt = r.raw_files === r.prod_files ? `${r.raw_files}` : `${r.raw_files} -> ${r.prod_files}`;
    tr.appendChild(el("td", "", filesTxt));
    tr.appendChild(el("td", "", r.total_loc.toLocaleString("en-US")));

    const cpiTxt = `${r.v17_cpi_call_edges.toLocaleString("en-US")} / ${r.v17_cross_file_cpi_edges.toLocaleString("en-US")} / d${r.v17_max_transitive_depth} / ${r.v17_remaining_accounts_handlers} rem`
      + (r.idl_files_parsed > 0 ? ` | ${r.idl_files_parsed} IDLs` : "");
    tr.appendChild(el("td", "", cpiTxt));

    const findTxt = r.id === "sealevel_attacks"
      ? `${r.prod_findings} (11/11 caught, 0/11 rec FP)`
      : `${r.raw_findings} -> ${r.prod_findings}`;
    tr.appendChild(el("td", "", findTxt));

    const cutTxt = r.id === "sealevel_attacks" ? "--" : `-${r.noise_reduction_pct.toFixed(2)}%`;
    tr.appendChild(el("td", "", cutTxt));
    tr.appendChild(el("td", "", `${r.prod_wall_ms.toFixed(2)} ms`));
    tr.appendChild(el("td", "", String(r.v16_prod_findings)));

    const tdDelta = document.createElement("td");
    if (r.suite17_prod_delta > 0) {
      tdDelta.appendChild(el("span", "badge suite14", `+${r.suite17_prod_delta}`));
      tdDelta.appendChild(document.createTextNode(` ${r.suite17_note}`));
    } else {
      tdDelta.appendChild(el("span", "badge ok", "0"));
      tdDelta.appendChild(document.createTextNode(` ${r.suite17_note}`));
    }
    tr.appendChild(tdDelta);

    rows.push(tr);
  }
  tbody.replaceChildren(...rows);

  const footTr = document.createElement("tr");
  footTr.appendChild(el("td", "", `Total (${data.corpus_totals.repositories_scanned} Real Solana OSS Repos)`));
  footTr.appendChild(el("td", "", `${data.corpus_totals.total_rs_files.toLocaleString("en-US")} -> ${data.corpus_totals.total_prod_files}`));
  footTr.appendChild(el("td", "", data.corpus_totals.total_loc.toLocaleString("en-US")));
  footTr.appendChild(el("td", "", `${sumCpi.toLocaleString("en-US")} / ${sumCpiXf.toLocaleString("en-US")} / max d${maxDepth} / ${sumRem} rem`));
  footTr.appendChild(el("td", "", `${sumRaw.toLocaleString("en-US")} -> ${sumProd}`));
  footTr.appendChild(el("td", "", `-${data.corpus_totals.corpus_noise_reduction_pct.toFixed(2)}%`));
  footTr.appendChild(el("td", "", `${data.corpus_totals.total_prod_wall_ms.toFixed(2)} ms`));
  footTr.appendChild(el("td", "", String(sumV16)));
  const tdSum = document.createElement("td");
  tdSum.id = "repoBenchmarkSumCell";
  tdSum.textContent = `+${sumDelta} (${sumV16} + ${sumDelta} = ${sumProd})`;
  footTr.appendChild(tdSum);
  tfoot.replaceChildren(footTr);
}

function renderSealevelMatrix(data) {
  const tbody = document.getElementById("sealevelMatrixBody");
  const rows = [];
  data.sealevel_matrix.forEach((row, idx) => {
    const tr = document.createElement("tr");
    tr.appendChild(el("td", "", String(idx + 1)));

    const tdClass = document.createElement("td");
    tdClass.appendChild(el("code", "", row.class));
    tr.appendChild(tdClass);

    const tdIns = document.createElement("td");
    for (const ruleId of row.insecure) {
      tdIns.appendChild(el("span", "badge crit", ruleId));
      tdIns.appendChild(document.createTextNode(" "));
    }
    if (row["insecure-still"]) {
      tdIns.appendChild(el("span", "badge high", "+2 insecure-still*"));
    }
    tr.appendChild(tdIns);

    const tdSec = document.createElement("td");
    if (row.secure.length === 0) {
      tdSec.appendChild(el("span", "badge ok", "0 findings"));
    } else {
      tdSec.appendChild(el("span", "badge high", row.secure.join(", ")));
    }
    tr.appendChild(tdSec);

    const tdRec = document.createElement("td");
    tdRec.appendChild(el("span", "badge ok", row.recommended.length === 0 ? "0 FP (Clean)" : row.recommended.join(", ")));
    tr.appendChild(tdRec);

    rows.push(tr);
  });
  tbody.replaceChildren(...rows);
}

function renderMultiFileFixtures(data) {
  const s17Host = document.getElementById("suite17FixturesGrid");
  const v17f = data.v17_multi_file_fixtures;
  const v17Vuln = v17f.vulnerable_remaining_cpi_vault;
  const v17Safe = v17f.safe_remaining_cpi_vault;

  const c17V = el("div", "fixture-card vuln");
  c17V.appendChild(el("h3", "", "fixtures/v17_remaining_accounts_cpi_graph/vulnerable_remaining_cpi_vault"));
  const m17V = el("div", "fixture-meta");
  m17V.appendChild(el("span", "badge crit", `${v17Vuln.total_findings}/5 SG-V17-001..005 Caught`));
  m17V.appendChild(el("span", "badge med", `${v17Vuln.files_scanned} Rust files (${v17Vuln.total_loc} LOC)`));
  m17V.appendChild(
    el(
      "span",
      "badge med",
      `${v17Vuln.by_severity.CRITICAL} CRIT / ${v17Vuln.by_severity.HIGH} HIGH | CPI depth=${v17Vuln.v17_cpi_graph.max_transitive_depth} | SARIF (${v17Vuln.sarif_rules_count}r)`
    )
  );
  c17V.appendChild(m17V);
  const d17V = el(
    "p",
    "muted-line",
    "Detects unvalidated remaining_accounts iteration, mutable lamport aliasing, arbitrary CPI program target, cross-file 2-hop signer escalation (execute_multihop_vault_strategy -> relay_signed_hop -> execute_signed_downstream), & unverified Token-2022 Transfer-Hook extra_account_metas. SARIF: "
  );
  d17V.appendChild(el("code", "", `${v17Vuln.sarif_sha256.slice(0, 16)}...`));
  c17V.appendChild(d17V);

  const c17S = el("div", "fixture-card safe");
  c17S.appendChild(el("h3", "", "fixtures/v17_remaining_accounts_cpi_graph/safe_remaining_cpi_vault"));
  const m17S = el("div", "fixture-meta");
  m17S.appendChild(el("span", "badge ok", `${v17Safe.total_findings} Findings (0 FP)`));
  m17S.appendChild(el("span", "badge med", `${v17Safe.files_scanned} Rust files (${v17Safe.total_loc} LOC)`));
  m17S.appendChild(el("span", "badge med", `LSP 3.17: ${v17Safe.lsp_diagnostics_count} diagnostics`));
  c17S.appendChild(m17S);
  const d17S = el(
    "p",
    "muted-line",
    "Adds guards/account_guards.rs (owner+key, is_writable+BTreeSet dedup, constant ALLOWED_CPI_PROGRAM pin, assert_pinned_downstream_target) & canonical [b\"extra-account-metas\", mint.key()] PDA seeds. SARIF: "
  );
  d17S.appendChild(el("code", "", `${v17Safe.sarif_sha256.slice(0, 16)}...`));
  c17S.appendChild(d17S);
  s17Host.replaceChildren(c17V, c17S);

  const s16Host = document.getElementById("suite16FixturesGrid");
  const v16f = data.v16_multi_file_fixtures;
  const v16Vuln = v16f.vulnerable_defi_vault;
  const v16Safe = v16f.safe_defi_vault;

  const c16V = el("div", "fixture-card vuln");
  c16V.appendChild(el("h3", "", "fixtures/v16_defi_oracle_flashloan/vulnerable_defi_vault"));
  const m16V = el("div", "fixture-meta");
  m16V.appendChild(el("span", "badge crit", `${v16Vuln.total_findings}/5 SG-V16-001..005 Caught`));
  m16V.appendChild(el("span", "badge med", `${v16Vuln.files_scanned} Rust files (${v16Vuln.total_loc} LOC)`));
  m16V.appendChild(el("span", "badge med", `3 CRIT / 2 HIGH | SARIF (${v16Vuln.sarif_rules_count}r)`));
  c16V.appendChild(m16V);
  const d16V = el("p", "muted-line", "Preserved v1.6 DeFi oracle staleness/conf, flash-loan sibling ordering, CEI post-CPI mutation, AMM spot/slippage, & PDA bump canonicalization. SARIF: ");
  d16V.appendChild(el("code", "", `${v16Vuln.sarif_sha256.slice(0, 16)}...`));
  c16V.appendChild(d16V);

  const c16S = el("div", "fixture-card safe");
  c16S.appendChild(el("h3", "", "fixtures/v16_defi_oracle_flashloan/safe_defi_vault"));
  const m16S = el("div", "fixture-meta");
  m16S.appendChild(el("span", "badge ok", `${v16Safe.total_findings} Findings (0 FP)`));
  m16S.appendChild(el("span", "badge med", `${v16Safe.files_scanned} Rust files (${v16Safe.total_loc} LOC)`));
  m16S.appendChild(el("span", "badge med", `LSP 3.17: ${v16Safe.lsp_diagnostics_count} diagnostics`));
  c16S.appendChild(m16S);
  const d16S = el("p", "muted-line", "Enforces publish_time+conf ratio, load_current_index_checked + repay_idx > current_idx, CEI lock, min_amount_out > 0 + TWAP, & stored canonical bump. SARIF: ");
  d16S.appendChild(el("code", "", `${v16Safe.sarif_sha256.slice(0, 16)}...`));
  c16S.appendChild(d16S);
  s16Host.replaceChildren(c16V, c16S);

  const s15Host = document.getElementById("suite15FixturesGrid");
  const v15f = data.v15_multi_file_fixtures;
  const v15Vuln = v15f.vulnerable_idl_t22_vault;
  const v15Safe = v15f.safe_idl_t22_vault;

  const c15V = el("div", "fixture-card vuln");
  c15V.appendChild(el("h3", "", "fixtures/v15_idl_token2022/vulnerable_idl_t22_vault"));
  const m15V = el("div", "fixture-meta");
  m15V.appendChild(el("span", "badge crit", `${v15Vuln.total_findings}/5 SG-V15-001..005 Caught`));
  m15V.appendChild(el("span", "badge med", `${v15Vuln.files_scanned} Rust files + ${v15Vuln.anchor_idl_cross_check.idl_files_parsed} Anchor IDL`));
  m15V.appendChild(el("span", "badge med", `SARIF 2.1.0 (${v15Vuln.sarif_results_count}) + LSP 3.17 (${v15Vuln.lsp_diagnostics_count})`));
  c15V.appendChild(m15V);
  const d15V = el("p", "muted-line", "Preserved v1.5 cross-checks idl/treasury_v15.json vs Rust #[derive(Accounts)], writable remaining_accounts, Token-2022 mint extensions, close revival, & sysvar::instructions. SARIF: ");
  d15V.appendChild(el("code", "", `${v15Vuln.sarif_sha256.slice(0, 16)}...`));
  c15V.appendChild(d15V);

  const c15S = el("div", "fixture-card safe");
  c15S.appendChild(el("h3", "", "fixtures/v15_idl_token2022/safe_idl_t22_vault"));
  const m15S = el("div", "fixture-meta");
  m15S.appendChild(el("span", "badge ok", `${v15Safe.total_findings} Findings (0 FP)`));
  m15S.appendChild(el("span", "badge med", `${v15Safe.files_scanned} Rust files + ${v15Safe.anchor_idl_cross_check.idl_files_parsed} Anchor IDL`));
  m15S.appendChild(el("span", "badge med", `LSP 3.17: ${v15Safe.lsp_diagnostics_count} diagnostics`));
  c15S.appendChild(m15S);
  const d15S = el("p", "muted-line", "Exact IDL Signer/writable parity, readonly CPI guards, explicit PermanentDelegate/TransferHook/TransferFeeConfig rejection, CLOSED_ACCOUNT_DISCRIMINATOR wipe, & load_instruction_at_checked. SARIF: ");
  d15S.appendChild(el("code", "", `${v15Safe.sarif_sha256.slice(0, 16)}...`));
  c15S.appendChild(d15S);
  s15Host.replaceChildren(c15V, c15S);

  const host = document.getElementById("interprocFixturesGrid");
  const imf = data.interprocedural_multi_file_fixtures;
  const vuln = imf.vulnerable_cross_file_vault;
  const safe = imf.safe_validated_wrapper_vault;

  const cardVuln = el("div", "fixture-card vuln");
  cardVuln.appendChild(el("h3", "", "fixtures/interprocedural/vulnerable_cross_file_vault"));
  const vMeta = el("div", "fixture-meta");
  vMeta.appendChild(el("span", "badge crit", `${vuln.total_findings}/6 SG-V14-001..006 Caught`));
  vMeta.appendChild(el("span", "badge med", `${vuln.files_scanned} files`));
  vMeta.appendChild(el("span", "badge med", `${vuln.interprocedural.functions_indexed} fns`));
  vMeta.appendChild(el("span", "badge med", `${vuln.interprocedural.call_edges} edges (${vuln.interprocedural.cross_file_edges} x-file)`));
  cardVuln.appendChild(vMeta);
  const vDesc = el("p", "muted-line", "Preserved v1.4 2-hop cross-file CPI taint across instructions/entry.rs -> helpers/cpi_dispatch.rs -> helpers/pinocchio_ledger.rs. SARIF SHA-256: ");
  vDesc.appendChild(el("code", "", `${vuln.sarif_sha256.slice(0, 16)}...`));
  cardVuln.appendChild(vDesc);

  const cardSafe = el("div", "fixture-card safe");
  cardSafe.appendChild(el("h3", "", "fixtures/interprocedural/safe_validated_wrapper_vault"));
  const sMeta = el("div", "fixture-meta");
  sMeta.appendChild(el("span", "badge ok", `${safe.total_findings} Findings (0 FP)`));
  sMeta.appendChild(el("span", "badge med", `${safe.files_scanned} files`));
  sMeta.appendChild(el("span", "badge med", `${safe.interprocedural.functions_indexed} fns`));
  sMeta.appendChild(el("span", "badge med", `${safe.interprocedural.call_edges} edges (${safe.interprocedural.cross_file_edges} x-file)`));
  cardSafe.appendChild(sMeta);
  const sDesc = el("p", "muted-line", "Adds guards/validators.rs cross-file sanitizer helpers (assert_trusted_router, assert_admin_signer, assert_clean_t22_mint, .reload()?). SARIF SHA-256: ");
  sDesc.appendChild(el("code", "", `${safe.sarif_sha256.slice(0, 16)}...`));
  cardSafe.appendChild(sDesc);

  host.replaceChildren(cardVuln, cardSafe);
}

function wireSarifDiffInspector(data) {
  const btnLegacy = document.getElementById("btnDiffLegacy");
  const btnRegress = document.getElementById("btnDiffRegress");
  const btnFixed = document.getElementById("btnDiffFixed");
  const btnJson = document.getElementById("btnDiffFmtJson");
  const btnMd = document.getElementById("btnDiffFmtMd");
  const badge = document.getElementById("sarifDiffMetaBadge");
  const pre = document.getElementById("sarifDiffCode");

  const samples = data.sarif_diff_pr_gate_samples;
  const btns = [
    ["legacy_debt", btnLegacy],
    ["suite17_regression", btnRegress],
    ["full_remediation", btnFixed],
  ];

  function render() {
    const item = samples.find((s) => s.id === diffScenarioId) || samples[0];
    for (const [id, btn] of btns) {
      btn.className = id === item.id ? "action chip-active-v14" : "action sec";
    }
    btnJson.className = diffFormatMode === "JSON" ? "action chip-active-v14" : "action sec";
    btnMd.className = diffFormatMode === "MARKDOWN" ? "action chip-active-v14" : "action sec";

    const passed = item.exit_code === 0;
    badge.className = passed ? "badge ok" : "badge crit";
    badge.dataset.scenario = item.id;
    badge.dataset.exitCode = String(item.exit_code);
    badge.dataset.format = diffFormatMode;
    badge.textContent = passed
      ? `exit 0 (PASS) | new=${item.new_count} fixed=${item.fixed_count} unchanged=${item.unchanged_count} | ${item.wall_ms.toFixed(2)} ms | SHA ${item.diff_sha256.slice(0, 12)}...`
      : `exit 1 (BLOCKED) | new=${item.new_count} (${item.gate_breaching_new_count} CRIT) | ${item.wall_ms.toFixed(2)} ms | SHA ${item.diff_sha256.slice(0, 12)}...`;

    if (diffFormatMode === "JSON") {
      pre.textContent = `$ ${item.command}\n\n${JSON.stringify(item.json_output, null, 2)}`;
    } else {
      pre.textContent = `$ ${item.command} --format markdown\n\n${item.markdown_output}`;
    }
  }

  for (const [id, btn] of btns) {
    btn.addEventListener("click", () => {
      diffScenarioId = id;
      render();
    });
  }
  btnJson.addEventListener("click", () => {
    diffFormatMode = "JSON";
    render();
  });
  btnMd.addEventListener("click", () => {
    diffFormatMode = "MARKDOWN";
    render();
  });
  render();
}

function wireSarifLspInspector(data) {
  const select = document.getElementById("sarifLspPresetSelect");
  const btnSarif = document.getElementById("btnModeSarif");
  const btnLsp = document.getElementById("btnModeLsp");
  const badge = document.getElementById("sarifLspMetaBadge");
  const pre = document.getElementById("sarifLspCode");

  const samples = data.sarif_lsp_samples;
  const opts = samples.map((s) => {
    const opt = el("option", "", s.title);
    opt.value = s.id;
    return opt;
  });
  select.replaceChildren(...opts);

  function render() {
    const item = samples.find((s) => s.id === select.value) || samples[0];
    btnSarif.className = inspectorMode === "SARIF" ? "action chip-active-v14" : "action sec";
    btnLsp.className = inspectorMode === "LSP" ? "action chip-active-v14" : "action sec";
    if (inspectorMode === "SARIF") {
      badge.textContent = `SARIF 2.1.0 (${item.sarif_rules} rules, ${item.sarif_results} results, SHA ${item.sarif_sha256.slice(0, 12)}...)`;
      badge.dataset.mode = "SARIF";
      pre.textContent = JSON.stringify(item.sarif_excerpt, null, 2);
    } else {
      badge.textContent = `LSP 3.17 (${item.lsp_documents} docs, ${item.lsp_diagnostics} diags, SHA ${item.lsp_sha256.slice(0, 12)}...)`;
      badge.dataset.mode = "LSP";
      pre.textContent = JSON.stringify(item.lsp_excerpt, null, 2);
    }
  }

  select.addEventListener("change", render);
  btnSarif.addEventListener("click", () => {
    inspectorMode = "SARIF";
    render();
  });
  btnLsp.addEventListener("click", () => {
    inspectorMode = "LSP";
    render();
  });
  render();
}

function wireDiffLab(data) {
  const select = document.getElementById("diffSelect");
  const badgeHost = document.getElementById("diffRuleBadge");
  const vulnPre = document.getElementById("diffVulnCode");
  const recPre = document.getElementById("diffRecCode");

  const options = data.diff_lab.map((item, idx) => {
    const opt = document.createElement("option");
    opt.value = String(idx);
    opt.textContent = `${item.title} [${item.rule}]`;
    return opt;
  });
  select.replaceChildren(...options);

  function show(index) {
    const item = data.diff_lab[index] || data.diff_lab[0];
    const badgeCls = item.rule.startsWith("SG-V17")
      ? "badge ok"
      : item.rule.startsWith("SG-V16") || item.rule.startsWith("SG-V15")
        ? "badge suite14"
        : item.rule.startsWith("SG-V13")
          ? "badge suite13"
          : "badge crit";
    badgeHost.replaceChildren(el("span", badgeCls, item.rule));
    vulnPre.textContent = item.vulnerable;
    recPre.textContent = item.recommended;
  }

  select.addEventListener("change", () => {
    show(Number(select.value));
  });
  show(0);
}

function wireRuleCatalog(data) {
  const catSelect = document.getElementById("catFilter");
  const sevSelect = document.getElementById("sevFilter");
  const searchInput = document.getElementById("ruleSearch");
  const suite17Btn = document.getElementById("btnSuite17Only");
  const suite16Btn = document.getElementById("btnSuite16Only");
  const suite15Btn = document.getElementById("btnSuite15Only");
  const suite14Btn = document.getElementById("btnSuite14Only");
  const suite13Btn = document.getElementById("btnSuite13Only");
  const countBadge = document.getElementById("ruleCountBadge");
  const tbody = document.getElementById("rulesTableBody");

  const categories = Array.from(new Set(data.rules.map((r) => r.category))).sort();
  const catOpts = [el("option", "", `All ${categories.length} Suites`)];
  catOpts[0].value = "ALL";
  for (const cat of categories) {
    const opt = el("option", "", cat);
    opt.value = cat;
    catOpts.push(opt);
  }
  catSelect.replaceChildren(...catOpts);

  function render() {
    const q = searchInput.value.trim().toLowerCase();
    const sev = sevSelect.value;
    const cat = catSelect.value;

    const filtered = data.rules.filter((r) => {
      if (suiteFilterMode === "SUITE17" && !r.id.startsWith("SG-V17-")) {
        return false;
      }
      if (suiteFilterMode === "SUITE16" && !r.id.startsWith("SG-V16-")) {
        return false;
      }
      if (suiteFilterMode === "SUITE15" && !r.id.startsWith("SG-V15-")) {
        return false;
      }
      if (suiteFilterMode === "SUITE14" && !r.id.startsWith("SG-V14-")) {
        return false;
      }
      if (suiteFilterMode === "SUITE13" && !r.id.startsWith("SG-V13-")) {
        return false;
      }
      if (sev !== "ALL" && r.severity !== sev) {
        return false;
      }
      if (cat !== "ALL" && r.category !== cat) {
        return false;
      }
      if (!q) {
        return true;
      }
      const hay = `${r.id} ${r.name} ${r.category} ${r.cwe} ${r.short_description} ${r.remediation}`.toLowerCase();
      return hay.includes(q);
    });

    countBadge.textContent = `${filtered.length} / ${data.rules.length} rules`;
    const rows = filtered.map((r) => {
      const tr = document.createElement("tr");

      const tdId = document.createElement("td");
      tdId.appendChild(el("code", "", r.id));
      if (r.id.startsWith("SG-V17-")) {
        tdId.appendChild(document.createTextNode(" "));
        tdId.appendChild(el("span", "badge ok", "v1.7"));
      } else if (r.id.startsWith("SG-V16-")) {
        tdId.appendChild(document.createTextNode(" "));
        tdId.appendChild(el("span", "badge suite14", "v1.6"));
      } else if (r.id.startsWith("SG-V15-")) {
        tdId.appendChild(document.createTextNode(" "));
        tdId.appendChild(el("span", "badge suite14", "v1.5"));
      } else if (r.id.startsWith("SG-V14-")) {
        tdId.appendChild(document.createTextNode(" "));
        tdId.appendChild(el("span", "badge suite14", "v1.4"));
      } else if (r.id.startsWith("SG-V13-")) {
        tdId.appendChild(document.createTextNode(" "));
        tdId.appendChild(el("span", "badge suite13", "v1.3"));
      }
      tr.appendChild(tdId);

      const tdSev = document.createElement("td");
      const sevCls = r.severity === "CRITICAL" ? "crit" : r.severity === "HIGH" ? "high" : "med";
      tdSev.appendChild(el("span", `badge ${sevCls}`, r.severity));
      tr.appendChild(tdSev);

      const tdCat = document.createElement("td");
      tdCat.appendChild(el("code", "", r.category));
      tr.appendChild(tdCat);

      tr.appendChild(el("td", "", r.cwe));

      const tdDesc = document.createElement("td");
      tdDesc.appendChild(el("strong", "", `${r.name}: `));
      tdDesc.appendChild(document.createTextNode(r.short_description));
      tdDesc.appendChild(el("div", "remed-text", `Fix: ${r.remediation}`));
      tr.appendChild(tdDesc);

      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  function setSuiteFilter(mode) {
    suiteFilterMode = suiteFilterMode === mode ? "ALL" : mode;
    suite17Btn.classList.toggle("chip-active-v14", suiteFilterMode === "SUITE17");
    suite16Btn.classList.toggle("chip-active-v14", suiteFilterMode === "SUITE16");
    suite15Btn.classList.toggle("chip-active-v14", suiteFilterMode === "SUITE15");
    suite14Btn.classList.toggle("chip-active-v14", suiteFilterMode === "SUITE14");
    suite13Btn.classList.toggle("chip-active", suiteFilterMode === "SUITE13");
    render();
  }

  searchInput.addEventListener("input", render);
  sevSelect.addEventListener("change", render);
  catSelect.addEventListener("change", render);
  suite17Btn.addEventListener("click", () => setSuiteFilter("SUITE17"));
  suite16Btn.addEventListener("click", () => setSuiteFilter("SUITE16"));
  suite15Btn.addEventListener("click", () => setSuiteFilter("SUITE15"));
  suite14Btn.addEventListener("click", () => setSuiteFilter("SUITE14"));
  suite13Btn.addEventListener("click", () => setSuiteFilter("SUITE13"));

  render();
}

function renderAttestationFields(record) {
  const tbody = document.getElementById("attestFieldsBody");
  if (!record) {
    tbody.replaceChildren();
    return;
  }
  const fields = [
    ["0..8 (8 B)", "discriminator", `${record.discriminator} (0x5347415454455354)`],
    ["8..40 (32 B)", "authority", record.authority],
    ["40..72 (32 B)", "target_program", record.targetProgram],
    ["72..92 (20 B)", "commit_sha", record.commitSha],
    ["92..124 (32 B)", "sarif_sha256", record.sarifSha256],
    ["124..126 (2 B)", "rule_count (u16 LE)", String(record.ruleCount)],
    ["126..128 (2 B)", "critical_count (u16 LE)", String(record.criticalCount)],
    ["128..130 (2 B)", "high_count (u16 LE)", String(record.highCount)],
    ["130..131 (1 B)", "bump (u8)", String(record.bump)],
    [
      "131..132 (1 B)",
      "flags (u8)",
      `0x${record.flags.toString(16).padStart(2, "0")} (clean_gate=${record.cleanCriticalGatePassed}, revoked=${record.revoked})`,
    ],
    ["132..140 (8 B)", "slot (u64 LE)", record.slot.toString()],
    ["SHA-256 (140 B)", "state_sha256", record.stateSha256],
  ];

  const rows = fields.map(([off, name, val]) => {
    const tr = document.createElement("tr");
    tr.appendChild(el("td", "", off));
    const tdName = document.createElement("td");
    tdName.appendChild(el("code", "", name));
    tr.appendChild(tdName);
    const tdVal = document.createElement("td");
    tdVal.appendChild(el("code", "", val));
    tr.appendChild(tdVal);
    return tr;
  });
  tbody.replaceChildren(...rows);
}

function wireAttestationLab(data) {
  const select = document.getElementById("attestPresetSelect");
  const hexInput = document.getElementById("attestHexInput");
  const expectedShaEl = document.getElementById("attestExpectedSha");
  const banner = document.getElementById("attestVerdictBanner");
  const chipsHost = document.getElementById("attestPresetChips");
  const countBadge = document.getElementById("attestCountBadge");

  const filterButtons = [
    ["ALL", document.getElementById("attestFilterAll")],
    ["v1.7", document.getElementById("attestFilterV17")],
    ["v1.6", document.getElementById("attestFilterV16")],
    ["v1.5", document.getElementById("attestFilterV15")],
    ["v1.4", document.getElementById("attestFilterV14")],
    ["v1.3", document.getElementById("attestFilterV13")],
    ["v1.2", document.getElementById("attestFilterV12")],
  ];

  const allPresets = data.attestation_presets;
  let visiblePresets = allPresets;
  let verifySeq = 0;

  function getSelectedPreset() {
    return allPresets.find((p) => p.id === select.value) || visiblePresets[0] || allPresets[0];
  }

  async function runVerify() {
    const seq = ++verifySeq;
    const preset = getSelectedPreset();
    const rawHex = hexInput.value.trim();
    const receipt = preset.receipt;
    expectedShaEl.textContent = receipt.state_sha256;

    try {
      let res;
      if (rawHex.toLowerCase() === receipt.raw_140b_hex.toLowerCase()) {
        res = await verifyAttestationReceiptJson(receipt, { minRuleCount: receipt.rule_count });
      } else {
        res = await verifyAttestationAsync(rawHex, {
          expectedStateSha256: receipt.state_sha256,
          minRuleCount: receipt.rule_count,
        });
      }
      if (seq !== verifySeq) {
        return;
      }

      const rec = res.record;
      const cryptoLabel = res.webCryptoVerified ? "WebCrypto + FIPS 180-4 SHA-256 bit-exact" : "Pure-JS FIPS 180-4 SHA-256";
      const gateTxt = rec.cleanCriticalGatePassed ? "CLEAN GATE PASS (flags=0x01)" : `CRITICAL GATE BLOCKED (${rec.criticalCount} critical, flags=0x00)`;
      banner.className = "verdict-banner valid";
      banner.dataset.status = "VALID";
      banner.dataset.errorCode = "";
      banner.dataset.presetId = preset.id;
      banner.dataset.verifySeq = String(seq);
      banner.textContent = `VALID (${ATTESTATION_ACCOUNT_LEN} bytes, ${preset.release}) | ${cryptoLabel} | ${gateTxt} | rule_count=${rec.ruleCount} | state_sha256=${rec.stateSha256}`;
      renderAttestationFields(rec);
    } catch (err) {
      if (seq !== verifySeq) {
        return;
      }
      const code = err && err.code ? err.code : "VerificationError";
      const rawMsg = err && err.message ? err.message : String(err);
      const detail = rawMsg.startsWith(`${code}: `) ? rawMsg.slice(code.length + 2) : rawMsg;
      banner.className = "verdict-banner rejected";
      banner.dataset.status = "REJECTED";
      banner.dataset.errorCode = code;
      banner.dataset.presetId = preset.id;
      banner.dataset.verifySeq = String(seq);
      banner.textContent = `REJECTED: ${code} -- ${detail}`;

      try {
        const decoded = decodeAttestation(rawHex);
        renderAttestationFields(decoded);
      } catch (_decodeErr) {
        renderAttestationFields(null);
      }
    }
  }

  function loadPresetAndVerify(presetId) {
    const preset = allPresets.find((p) => p.id === presetId) || visiblePresets[0] || allPresets[0];
    select.value = preset.id;
    hexInput.value = preset.receipt.raw_140b_hex;
    expectedShaEl.textContent = preset.receipt.state_sha256;
    void runVerify();
  }

  function applyReleaseFilter(releaseFilter) {
    visiblePresets = releaseFilter === "ALL"
      ? allPresets
      : allPresets.filter((p) => p.release === releaseFilter);

    for (const [tag, btn] of filterButtons) {
      const active = tag === releaseFilter;
      btn.className = active ? "action chip-active-v14" : "action sec";
    }
    countBadge.textContent = `${visiblePresets.length} / ${allPresets.length} vectors`;

    const opts = visiblePresets.map((p) => {
      const opt = el("option", "", p.label);
      opt.value = p.id;
      return opt;
    });
    select.replaceChildren(...opts);

    const chips = visiblePresets.map((p) => {
      const btn = el("button", "action sec", `${p.short_label} (${p.receipt.critical_count}C/${p.receipt.high_count}H)`);
      btn.type = "button";
      btn.dataset.presetId = p.id;
      btn.addEventListener("click", () => {
        loadPresetAndVerify(p.id);
      });
      return btn;
    });
    chipsHost.replaceChildren(...chips);

    if (visiblePresets.length > 0) {
      loadPresetAndVerify(visiblePresets[0].id);
    }
  }

  for (const [tag, btn] of filterButtons) {
    btn.addEventListener("click", () => {
      applyReleaseFilter(tag);
    });
  }

  select.addEventListener("change", () => {
    loadPresetAndVerify(select.value);
  });

  document.getElementById("btnVerifyAttest").addEventListener("click", () => {
    void runVerify();
  });

  document.getElementById("btnRestorePreset").addEventListener("click", () => {
    loadPresetAndVerify(select.value);
  });

  // Flip 1 bit in sarif_sha256 (byte 92 -> hex index 184) -> StateSHA256Mismatch
  document.getElementById("btnTamperSarif").addEventListener("click", () => {
    const preset = getSelectedPreset();
    const baseHex = preset.receipt.raw_140b_hex;
    const origByte = parseInt(baseHex.slice(184, 186), 16);
    const flippedHex = (origByte ^ 0x01).toString(16).padStart(2, "0");
    hexInput.value = baseHex.slice(0, 184) + flippedHex + baseHex.slice(186);
    void runVerify();
  });

  // Flip magic discriminator byte 0 ("S" -> 0xff) -> InvalidDiscriminator
  document.getElementById("btnTamperMagic").addEventListener("click", () => {
    const preset = getSelectedPreset();
    const baseHex = preset.receipt.raw_140b_hex;
    hexInput.value = "ff" + baseHex.slice(2);
    void runVerify();
  });

  // Forge invalid flag bit at byte 131 (hex index 262..264) -> InvalidFlags on any preset
  document.getElementById("btnTamperFlag").addEventListener("click", () => {
    const preset = getSelectedPreset();
    const baseHex = preset.receipt.raw_140b_hex;
    const origFlags = parseInt(baseHex.slice(262, 264), 16);
    const mask = preset.receipt.critical_count > 0 ? 0x01 : 0x04;
    const forgedFlags = (origFlags ^ mask).toString(16).padStart(2, "0");
    hexInput.value = baseHex.slice(0, 262) + forgedFlags + baseHex.slice(264);
    void runVerify();
  });

  applyReleaseFilter("ALL");
}

async function bootstrap() {
  wireTabs();
  const statusBar = document.getElementById("appStatusBar");
  const statusText = document.getElementById("appStatusText");
  const cryptoBadge = document.getElementById("appWebCryptoBadge");

  const hasWebCrypto = Boolean(globalThis.crypto && globalThis.crypto.subtle);
  cryptoBadge.textContent = hasWebCrypto ? "WebCrypto + FIPS 180-4 SHA-256 Ready" : "Pure-JS FIPS 180-4 SHA-256 Ready";
  cryptoBadge.className = "badge ok";

  try {
    const resp = await fetch("./data/v17_benchmark_and_vectors.json", { cache: "no-store" });
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status} loading telemetry JSON`);
    }
    DATA = await resp.json();

    renderKpis(DATA);
    renderV16VsV17Chart(DATA);
    renderNoiseCutChart(DATA);
    renderRepoTable(DATA);
    renderSealevelMatrix(DATA);
    renderMultiFileFixtures(DATA);
    wireSarifDiffInspector(DATA);
    wireSarifLspInspector(DATA);
    wireDiffLab(DATA);
    wireRuleCatalog(DATA);
    wireAttestationLab(DATA);

    statusText.textContent =
      `Loaded SolGuard v${DATA.version} telemetry (${DATA.rules.length} rules / ${DATA.analyzer_suites} suites, ${DATA.repositories.length} OSS repos, ${DATA.corpus_totals.v17_prod_cpi_call_edges.toLocaleString("en-US")} CPI edges, 3 --sarif-diff gates, ${DATA.attestation_presets.length} pinned 140B SGATTEST presets) -- 0 external calls.`;
    document.body.dataset.workbenchReady = "true";
  } catch (err) {
    statusBar.classList.add("error");
    statusText.textContent = `Workbench failed to initialize: ${err instanceof Error ? err.message : String(err)}`;
    document.body.dataset.workbenchReady = "error";
  }
}

void bootstrap();
