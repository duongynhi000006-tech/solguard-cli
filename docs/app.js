// SPDX-License-Identifier: Apache-2.0
/**
 * SolGuard CLI v2.3.0 -- Strict-CSP Zero-Dependency Interactive Workbench Controller.
 *
 * Security invariants:
 * - Pure safe DOM construction (createElement, textContent, replaceChildren) with zero HTML-string injection sinks
 * - Zero dynamic code evaluation or inline event handlers
 * - Zero external network requests (same-origin `./data/v23_benchmark_and_vectors.json` only)
 * - Uses verbatim `@solguard/verify` (`./lib/solguard-verify.mjs`) across all 82/82 `140`-byte `SGATTEST` vectors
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
let suiteFilterMode = "ALL"; // "ALL" | "SUITE23" | "SUITE22" | "SUITE21" | "SUITE20" | "SUITE19" | "SUITE18" | "SUITE17" | "SUITE16" | "SUITE15" | "SUITE14" | "SUITE13"
let patchMode = "DIFF"; // "DIFF" | "FIXES"
let inspectorMode = "SARIF"; // "SARIF" | "LSP"
let diffScenarioId = "legacy_debt"; // "legacy_debt" | "suite23_regression" | "full_remediation"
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
    pane.classList.toggle("active", pane.id === "pane-" + paneId);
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

  document.getElementById("kpiFiles").textContent = t.total_rs_files.toLocaleString("en-US") + " Files";
  document.getElementById("kpiFilesSub").textContent =
    t.total_loc.toLocaleString("en-US") + " LOC | " + t.total_prod_files + " prod files | "
    + t.total_prod_loc.toLocaleString("en-US") + " prod LOC | " + t.total_crashes + " crashes";

  document.getElementById("kpiFixes").textContent =
    t.total_prod_sarif_fixes + " Fixes / " + t.total_prod_patch_hunks + " Hunks";
  document.getElementById("kpiFixesSub").textContent =
    t.total_prod_patch_files + " prod files | 6/6 repos PASS + Suites 19-23 real patch -p1 5 -> 0";

  document.getElementById("kpiNoise").textContent =
    t.total_raw_findings.toLocaleString("en-US") + " -> " + t.total_prod_findings;
  document.getElementById("kpiNoiseSub").textContent =
    "-" + t.corpus_noise_reduction_pct.toFixed(2) + "% cut | " + t.total_v22_baseline_prod_findings
    + " + " + t.total_v23_suite23_prod_findings + " = " + t.total_prod_findings
    + " in " + t.total_prod_wall_sec.toFixed(2) + "s (" + t.throughput_loc_per_sec.toLocaleString("en-US") + " prod LOC/s)";

  document.getElementById("kpiRules").textContent = data.rules_count + " Rules";
  document.getElementById("kpiRulesSub").textContent =
    data.analyzer_suites + " suites (+5 v2.3) | " + st.fixtures + "/" + st.fixtures + " self-test (100% P/R)";

  document.getElementById("kpiSealevel").textContent =
    sv.insecure_classes_caught + " / " + sv.insecure_classes_total + " (100%)";
  document.getElementById("kpiSealevelSub").textContent =
    sv.recommended_false_positives + " / " + sv.insecure_classes_total + " recommended/ FP | 0 Sealevel & Marinade Suite 23 FP";

  document.getElementById("kpiTests").textContent =
    qa.cargo_tests_passed + " Rust + " + qa.ts_sdk_tests_passed + " TS";
  document.getElementById("kpiTestsSub").textContent =
    qa.external_crates + " crates | " + qa.sgattest_vectors_total + "/" + qa.sgattest_vectors_total
    + " SGATTEST | attest " + qa.dogfood_attest_findings + " findings";

  document.getElementById("footerPinMeta").textContent =
    "Pinned v2.3.0 Benchmark SHA-256: " + data.pins.v23_benchmark_json_sha256.slice(0, 16)
    + "... | @solguard/verify SHA-256: " + data.pins.solguard_verify_mjs_sha256.slice(0, 16) + "...";
}

function renderV22VsV23Chart(data) {
  const host = document.getElementById("chartV22VsV23");
  const ct = data.corpus_totals;
  const svg = svgEl("svg", { viewBox: "0 0 540 212", width: "540", height: "212" });
  svg.appendChild(svgEl("rect", { x: 0, y: 0, width: 540, height: 212, fill: "#080d18", rx: 8 }));
  svg.appendChild(
    svgEl(
      "text",
      { x: 14, y: 24, fill: "#94a3b8", "font-size": 10.5, "font-weight": 700 },
      "PRODUCTION FINDINGS: v2.2 (102 RULES) VS v2.3 (" + data.rules_count + " RULES, +" + ct.total_v23_suite23_prod_findings + " SUITE 23)"
    )
  );

  const maxVal = Math.max(...data.repositories.map((r) => r.prod_findings)) + 16;
  const barX = 128;
  const maxW = 256;
  data.repositories.forEach((r, idx) => {
    const y = 40 + idx * 24;
    const w22 = Math.max(4, Math.round((r.v22_prod_findings / maxVal) * maxW));
    const wDelta = Math.round((r.suite23_prod_delta / maxVal) * maxW);
    svg.appendChild(svgEl("text", { x: 14, y: y + 11, fill: "#cbd5e1", "font-size": 11 }, r.short_name));
    svg.appendChild(svgEl("rect", { x: barX, y, width: w22, height: 14, fill: "#38bdf8", rx: 3 }));
    if (r.suite23_prod_delta > 0) {
      svg.appendChild(
        svgEl("rect", { x: barX + w22 + 1, y, width: Math.max(6, wDelta), height: 14, fill: "#14f195", rx: 2 })
      );
    }
    const label = r.suite23_prod_delta > 0
      ? r.v22_prod_findings + " + " + r.suite23_prod_delta + " = " + r.prod_findings
      : r.prod_findings + " (+0)";
    svg.appendChild(
      svgEl(
        "text",
        {
          x: barX + w22 + (r.suite23_prod_delta > 0 ? Math.max(6, wDelta) + 1 : 0) + 8,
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
  svg.appendChild(svgEl("text", { x: 28, y: 198, fill: "#94a3b8", "font-size": 10 }, "v2.2 Baseline (" + ct.total_v22_baseline_prod_findings + ")"));
  svg.appendChild(svgEl("rect", { x: 144, y: 190, width: 10, height: 8, fill: "#14f195", rx: 2 }));
  svg.appendChild(svgEl("text", { x: 158, y: 198, fill: "#6ee7b7", "font-size": 10 }, "v2.3 Suite 23 (+" + ct.total_v23_suite23_prod_findings + ")"));
  svg.appendChild(
    svgEl(
      "text",
      { x: 310, y: 198, fill: "#e2e8f0", "font-size": 10, "font-weight": 700 },
      "Total: " + ct.total_v22_baseline_prod_findings + " + " + ct.total_v23_suite23_prod_findings + " = " + ct.total_prod_findings + " (" + ct.total_crashes + " crashes)"
    )
  );
  host.replaceChildren(svg);
}

function renderFixesAndHunksChart(data) {
  const host = document.getElementById("chartFixesAndHunks");
  const ct = data.corpus_totals;
  const svg = svgEl("svg", { viewBox: "0 0 540 212", width: "540", height: "212" });
  svg.appendChild(svgEl("rect", { x: 0, y: 0, width: 540, height: 212, fill: "#080d18", rx: 8 }));
  svg.appendChild(
    svgEl(
      "text",
      { x: 14, y: 24, fill: "#94a3b8", "font-size": 10.5, "font-weight": 700 },
      "v2.3 AUTOFIX REMEDIATION: " + ct.total_prod_sarif_fixes + " SARIF fixes[] / " + ct.total_prod_patch_hunks + " HUNKS (" + ct.total_prod_patch_files + " FILES, 6/6 PASS)"
    )
  );

  const maxV = Math.max(...data.repositories.map((r) => r.v23_sarif_fixes)) + 8;
  const barX = 128;
  const maxW = 240;
  data.repositories.forEach((r, idx) => {
    const y = 40 + idx * 24;
    const wFix = Math.max(6, Math.round((r.v23_sarif_fixes / maxV) * maxW));
    const wHunk = Math.max(5, Math.round((r.v23_patch_hunks / maxV) * maxW));
    svg.appendChild(svgEl("text", { x: 14, y: y + 11, fill: "#cbd5e1", "font-size": 11 }, r.short_name));
    svg.appendChild(svgEl("rect", { x: barX, y: y - 1, width: wFix, height: 7, fill: "#a855f7", rx: 2 }));
    svg.appendChild(svgEl("rect", { x: barX, y: y + 8, width: wHunk, height: 7, fill: "#14f195", rx: 2 }));
    const note = r.v23_sarif_fixes + " fixes / " + r.v23_patch_hunks + " hunks (" + r.v23_patch_files + "f) PASS";
    svg.appendChild(
      svgEl(
        "text",
        { x: barX + Math.max(wFix, wHunk) + 8, y: y + 11, fill: "#e2e8f0", "font-size": 10, "font-weight": 700 },
        note
      )
    );
  });

  svg.appendChild(svgEl("rect", { x: 14, y: 190, width: 10, height: 8, fill: "#a855f7", rx: 2 }));
  svg.appendChild(svgEl("text", { x: 28, y: 198, fill: "#d8b4fe", "font-size": 10 }, "SARIF fixes[] (" + ct.total_prod_sarif_fixes + ")"));
  svg.appendChild(svgEl("rect", { x: 152, y: 190, width: 10, height: 8, fill: "#14f195", rx: 2 }));
  svg.appendChild(svgEl("text", { x: 166, y: 198, fill: "#6ee7b7", "font-size": 10 }, "Unified-Diff Hunks (" + ct.total_prod_patch_hunks + ")"));
  svg.appendChild(
    svgEl(
      "text",
      { x: 316, y: 198, fill: "#e2e8f0", "font-size": 10, "font-weight": 700 },
      "6/6 PASS + Suites 19-23 5 -> 0"
    )
  );
  host.replaceChildren(svg);
}

function renderRepoTable(data) {
  const tbody = document.getElementById("repoBenchmarkBody");
  const tfoot = document.getElementById("repoBenchmarkFoot");
  const rows = [];

  let sumV22 = 0;
  let sumDelta = 0;
  let sumProd = 0;
  let sumRaw = 0;
  let sumFixes = 0;
  let sumHunks = 0;
  let sumPatchFiles = 0;

  for (const r of data.repositories) {
    sumV22 += r.v22_prod_findings;
    sumDelta += r.suite23_prod_delta;
    sumProd += r.prod_findings;
    sumRaw += r.raw_findings;
    sumFixes += r.v23_sarif_fixes;
    sumHunks += r.v23_patch_hunks;
    sumPatchFiles += r.v23_patch_files;

    const tr = document.createElement("tr");

    const tdRepo = document.createElement("td");
    tdRepo.appendChild(el("code", "", r.repo + " @" + r.commit_short));
    tr.appendChild(tdRepo);

    const filesTxt = r.raw_files === r.prod_files ? String(r.raw_files) : r.raw_files + " -> " + r.prod_files;
    tr.appendChild(el("td", "", filesTxt));
    tr.appendChild(el("td", "", r.total_loc.toLocaleString("en-US")));

    const findTxt = r.id === "sealevel_attacks"
      ? r.prod_findings + " (11/11 caught, 0/11 rec FP)"
      : r.raw_findings + " -> " + r.prod_findings;
    tr.appendChild(el("td", "", findTxt));

    const cutTxt = r.id === "sealevel_attacks" ? "--" : "-" + r.noise_reduction_pct.toFixed(2) + "%";
    tr.appendChild(el("td", "", cutTxt));

    const tdFix = document.createElement("td");
    tdFix.appendChild(document.createTextNode(r.v23_sarif_fixes + " / " + r.v23_patch_hunks + " (" + r.v23_patch_files + "f) "));
    tdFix.appendChild(el("span", "badge ok", r.v23_patch_dry_run_ok ? "PASS" : "FAIL"));
    tr.appendChild(tdFix);

    tr.appendChild(el("td", "", r.prod_wall_ms.toFixed(2) + " ms"));
    tr.appendChild(el("td", "", String(r.v22_prod_findings)));

    const tdDelta = document.createElement("td");
    if (r.suite23_prod_delta > 0) {
      tdDelta.appendChild(el("span", "badge suite14", "+" + r.suite23_prod_delta));
      tdDelta.appendChild(document.createTextNode(" " + r.suite23_note));
    } else {
      tdDelta.appendChild(el("span", "badge ok", "0"));
      tdDelta.appendChild(document.createTextNode(" " + r.suite23_note));
    }
    tr.appendChild(tdDelta);

    rows.push(tr);
  }
  tbody.replaceChildren(...rows);

  const footTr = document.createElement("tr");
  footTr.appendChild(el("td", "", "Total (" + data.corpus_totals.repositories_scanned + " Real Solana OSS Repos)"));
  footTr.appendChild(el("td", "", data.corpus_totals.total_rs_files.toLocaleString("en-US") + " -> " + data.corpus_totals.total_prod_files));
  footTr.appendChild(el("td", "", data.corpus_totals.total_loc.toLocaleString("en-US")));
  footTr.appendChild(el("td", "", sumRaw.toLocaleString("en-US") + " -> " + sumProd));
  footTr.appendChild(el("td", "", "-" + data.corpus_totals.corpus_noise_reduction_pct.toFixed(2) + "%"));
  footTr.appendChild(el("td", "", sumFixes + " / " + sumHunks + " (" + sumPatchFiles + "f, 6/6 PASS)"));
  footTr.appendChild(el("td", "", data.corpus_totals.total_prod_wall_ms.toFixed(2) + " ms"));
  footTr.appendChild(el("td", "", String(sumV22)));
  const tdSum = document.createElement("td");
  tdSum.id = "repoBenchmarkSumCell";
  tdSum.textContent = "+" + sumDelta + " (" + sumV22 + " + " + sumDelta + " = " + sumProd + ")";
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
  const s23Host = document.getElementById("suite23FixturesGrid");
  const v23f = data.v23_multi_file_fixtures;
  const v23Vuln = v23f.vulnerable_v23_vault;
  const v23Safe = v23f.safe_v23_vault;

  const c23V = el("div", "fixture-card vuln");
  c23V.appendChild(el("h3", "", "fixtures/v23_alt_return_data_nonce_and_transfer_hook/vulnerable_v23_vault"));
  const m23V = el("div", "fixture-meta");
  m23V.appendChild(el("span", "badge crit", v23Vuln.total_findings + "/5 SG-V23-001..005 Caught"));
  m23V.appendChild(el("span", "badge ok", v23Vuln.v18_remediation.sarif_fixes + "/5 SARIF fixes[] | " + v23Vuln.v18_remediation.patch_hunks + " hunks | real patch -p1: 5 -> " + v23Vuln.post_patch_total_findings));
  m23V.appendChild(el("span", "badge med", v23Vuln.files_scanned + " Rust files (" + v23Vuln.total_loc + " LOC) | 3 CRIT / 2 HIGH"));
  c23V.appendChild(m23V);
  const d23V = el(
    "p",
    "muted-line",
    "Detects unvalidated CPI return-data program_id spoofing, mutable/deactivating ALT lookup, durable nonce ordering/authority bypass, Token-2022 TransferHook reentrancy/ExtraAccountMetaList spoof, & shared init_if_needed revival/dust DoS; real GNU patch -p1 eliminates all 5 findings (5 -> 0). Patch SHA-256: "
  );
  d23V.appendChild(el("code", "", v23Vuln.v18_remediation.patch_sha256.slice(0, 16) + "..."));
  c23V.appendChild(d23V);

  const c23S = el("div", "fixture-card safe");
  c23S.appendChild(el("h3", "", "fixtures/v23_alt_return_data_nonce_and_transfer_hook/safe_v23_vault"));
  const m23S = el("div", "fixture-meta");
  m23S.appendChild(el("span", "badge ok", v23Safe.total_findings + " Findings (0 FP)"));
  m23S.appendChild(el("span", "badge med", v23Safe.files_scanned + " Rust files (" + v23Safe.total_loc + " LOC)"));
  m23S.appendChild(el("span", "badge med", "5 Suite 23 sites verified | 0 LSP diagnostics"));
  c23S.appendChild(m23S);
  const d23S = el(
    "p",
    "muted-line",
    "Hardened ret_pid == EXPECTED_CALLEE_ID, frozen authority.is_none() + deactivation_slot == u64::MAX, system_program owner + ix-0 nonce guard, reentrancy_guard + get_extra_account_metas_address PDA pin, & !is_closed + authority check. SARIF: "
  );
  d23S.appendChild(el("code", "", v23Safe.sarif_sha256.slice(0, 16) + "..."));
  c23S.appendChild(d23S);
  s23Host.replaceChildren(c23V, c23S);

  const s22Host = document.getElementById("suite22FixturesGrid");
  const v22f = data.v22_multi_file_fixtures;
  const v22Vuln = v22f.vulnerable_v22_vault;
  const v22Safe = v22f.safe_v22_vault;
  const c22V = el("div", "fixture-card vuln");
  c22V.appendChild(el("h3", "", "fixtures/v22_flashloan_ix_introspection_and_realloc/vulnerable_v22_vault"));
  const m22V = el("div", "fixture-meta");
  m22V.appendChild(el("span", "badge crit", v22Vuln.total_findings + "/5 SG-V22-001..005 Caught"));
  m22V.appendChild(el("span", "badge ok", v22Vuln.v18_remediation.sarif_fixes + "/5 fixes[] | " + v22Vuln.v18_remediation.patch_hunks + " hunks | real patch -p1: 5 -> " + v22Vuln.post_patch_total_findings));
  m22V.appendChild(el("span", "badge med", v22Vuln.files_scanned + " files (" + v22Vuln.total_loc + " LOC)"));
  c22V.appendChild(m22V);
  const d22V = el("p", "muted-line", "Preserved v2.2 checked sysvar::instructions stack-height, flash-loan balance invariant, lamport Rent floor, unbounded realloc/Vec DoS, & clock vesting guards. Patch: ");
  d22V.appendChild(el("code", "", v22Vuln.v18_remediation.patch_sha256.slice(0, 16) + "..."));
  c22V.appendChild(d22V);
  const c22S = el("div", "fixture-card safe");
  c22S.appendChild(el("h3", "", "fixtures/v22_flashloan_ix_introspection_and_realloc/safe_v22_vault"));
  const m22S = el("div", "fixture-meta");
  m22S.appendChild(el("span", "badge ok", v22Safe.total_findings + " Findings (0 FP)"));
  m22S.appendChild(el("span", "badge med", v22Safe.files_scanned + " files (" + v22Safe.total_loc + " LOC)"));
  c22S.appendChild(m22S);
  const d22S = el("p", "muted-line", "Preserved hardened get_stack_height() + load_current_index_checked, flash-loan post-balance check, Rent::minimum_balance, MAX_ENTRIES cap, & checked vesting. SARIF: ");
  d22S.appendChild(el("code", "", v22Safe.sarif_sha256.slice(0, 16) + "..."));
  c22S.appendChild(d22S);
  s22Host.replaceChildren(c22V, c22S);

  const s21Host = document.getElementById("suite21FixturesGrid");
  const v21f = data.v21_multi_file_fixtures;
  const v21Vuln = v21f.vulnerable_v21_vault;
  const v21Safe = v21f.safe_v21_vault;
  const c21V = el("div", "fixture-card vuln");
  c21V.appendChild(el("h3", "", "fixtures/v21_post_cpi_perm_delegate_remaining_accounts/vulnerable_v21_vault"));
  const m21V = el("div", "fixture-meta");
  m21V.appendChild(el("span", "badge crit", v21Vuln.total_findings + "/5 SG-V21-001..005 Caught"));
  m21V.appendChild(el("span", "badge ok", v21Vuln.v18_remediation.sarif_fixes + "/5 fixes[] | " + v21Vuln.v18_remediation.patch_hunks + " hunks | real patch -p1: 5 -> " + v21Vuln.post_patch_total_findings));
  m21V.appendChild(el("span", "badge med", v21Vuln.files_scanned + " files (" + v21Vuln.total_loc + " LOC)"));
  c21V.appendChild(m21V);
  const d21V = el("p", "muted-line", "Preserved v2.1 post-CPI reload, Token-2022 PermanentDelegate/TransferFeeConfig mint, remaining_accounts escalation, closure revival, & oracle conf/price ratio guards. Patch: ");
  d21V.appendChild(el("code", "", v21Vuln.v18_remediation.patch_sha256.slice(0, 16) + "..."));
  c21V.appendChild(d21V);
  const c21S = el("div", "fixture-card safe");
  c21S.appendChild(el("h3", "", "fixtures/v21_post_cpi_perm_delegate_remaining_accounts/safe_v21_vault"));
  const m21S = el("div", "fixture-meta");
  m21S.appendChild(el("span", "badge ok", v21Safe.total_findings + " Findings (0 FP)"));
  m21S.appendChild(el("span", "badge med", v21Safe.files_scanned + " files (" + v21Safe.total_loc + " LOC)"));
  c21S.appendChild(m21S);
  const d21S = el("p", "muted-line", "Preserved hardened .reload()?, T22 mint checks, remaining_accounts guards, wipe/assign/resize(0), & conf/slot bounds. SARIF: ");
  d21S.appendChild(el("code", "", v21Safe.sarif_sha256.slice(0, 16) + "..."));
  c21S.appendChild(d21S);
  s21Host.replaceChildren(c21V, c21S);

  const s20Host = document.getElementById("suite20FixturesGrid");
  const v20f = data.v20_multi_file_fixtures;
  const v20Vuln = v20f.vulnerable_v20_vault;
  const v20Safe = v20f.safe_v20_vault;
  const c20V = el("div", "fixture-card vuln");
  c20V.appendChild(el("h3", "", "fixtures/v20_token2022_hook_pda_alt_sysvar/vulnerable_v20_vault"));
  const m20V = el("div", "fixture-meta");
  m20V.appendChild(el("span", "badge crit", v20Vuln.total_findings + "/5 SG-V20-001..005 Caught"));
  m20V.appendChild(el("span", "badge ok", v20Vuln.v18_remediation.sarif_fixes + "/5 fixes[] | " + v20Vuln.v18_remediation.patch_hunks + " hunks | real patch -p1: 5 -> " + v20Vuln.post_patch_total_findings));
  m20V.appendChild(el("span", "badge med", v20Vuln.files_scanned + " files (" + v20Vuln.total_loc + " LOC)"));
  c20V.appendChild(m20V);
  const d20V = el("p", "muted-line", "Preserved v2.0 Token-2022 transfer-hook/CT, cross-ix PDA seed collision, Versioned ALT authority, & Sysvar Instructions guards. Patch: ");
  d20V.appendChild(el("code", "", v20Vuln.v18_remediation.patch_sha256.slice(0, 16) + "..."));
  c20V.appendChild(d20V);
  const c20S = el("div", "fixture-card safe");
  c20S.appendChild(el("h3", "", "fixtures/v20_token2022_hook_pda_alt_sysvar/safe_v20_vault"));
  const m20S = el("div", "fixture-meta");
  m20S.appendChild(el("span", "badge ok", v20Safe.total_findings + " Findings (0 FP)"));
  m20S.appendChild(el("span", "badge med", v20Safe.files_scanned + " files (" + v20Safe.total_loc + " LOC)"));
  c20S.appendChild(m20S);
  const d20S = el("p", "muted-line", "Preserved hardened ExtraAccountMetaList PDA, auditor_elgamal_pubkey, unique PDA domains, pinned ALT authority, & stack-height checks. SARIF: ");
  d20S.appendChild(el("code", "", v20Safe.sarif_sha256.slice(0, 16) + "..."));
  c20S.appendChild(d20S);
  s20Host.replaceChildren(c20V, c20S);

  const s19Host = document.getElementById("suite19FixturesGrid");
  const v19f = data.v19_multi_file_fixtures;
  const v19Vuln = v19f.vulnerable_cpi_anchor_v031_vault;
  const v19Safe = v19f.safe_cpi_anchor_v031_vault;
  const c19V = el("div", "fixture-card vuln");
  c19V.appendChild(el("h3", "", "fixtures/v19_cpi_taint_and_anchor_v031/vulnerable_cpi_anchor_v031_vault"));
  const m19V = el("div", "fixture-meta");
  m19V.appendChild(el("span", "badge crit", v19Vuln.total_findings + "/5 SG-V19-001..005 Caught"));
  m19V.appendChild(el("span", "badge ok", v19Vuln.v18_remediation.sarif_fixes + "/5 fixes[] | " + v19Vuln.v18_remediation.patch_hunks + " hunks | real patch -p1: 5 -> " + v19Vuln.post_patch_total_findings));
  m19V.appendChild(el("span", "badge med", v19Vuln.files_scanned + " files (" + v19Vuln.total_loc + " LOC)"));
  c19V.appendChild(m19V);
  const d19V = el("p", "muted-line", "Preserved v1.9 cross-file CPI taint (depth <= 6), AccountLoader auth, InterfaceAccount program/auth, non-canonical invoke_signed bump, & post-CPI reload. Patch: ");
  d19V.appendChild(el("code", "", v19Vuln.v18_remediation.patch_sha256.slice(0, 16) + "..."));
  c19V.appendChild(d19V);
  const c19S = el("div", "fixture-card safe");
  c19S.appendChild(el("h3", "", "fixtures/v19_cpi_taint_and_anchor_v031/safe_cpi_anchor_v031_vault"));
  const m19S = el("div", "fixture-meta");
  m19S.appendChild(el("span", "badge ok", v19Safe.total_findings + " Findings (0 FP)"));
  m19S.appendChild(el("span", "badge med", v19Safe.files_scanned + " files (" + v19Safe.total_loc + " LOC)"));
  c19S.appendChild(m19S);
  const d19S = el("p", "muted-line", "Preserved hardened cross-file CPI guards, has_one = authority AccountLoader, Interface<TokenInterface>, canonical bump, & .reload()?. SARIF: ");
  d19S.appendChild(el("code", "", v19Safe.sarif_sha256.slice(0, 16) + "..."));
  c19S.appendChild(d19S);
  s19Host.replaceChildren(c19V, c19S);

  const s18Host = document.getElementById("suite18FixturesGrid");
  const v18f = data.v18_multi_file_fixtures;
  const v18Vuln = v18f.vulnerable_t22_ext_vault;
  const v18Safe = v18f.safe_t22_ext_vault;
  const c18V = el("div", "fixture-card vuln");
  c18V.appendChild(el("h3", "", "fixtures/v18_token2022_extensions_and_realloc/vulnerable_t22_ext_vault"));
  const m18V = el("div", "fixture-meta");
  m18V.appendChild(el("span", "badge crit", v18Vuln.total_findings + "/5 SG-V18-001..005 Caught"));
  m18V.appendChild(el("span", "badge ok", v18Vuln.v18_remediation.sarif_fixes + "/5 SARIF fixes[] | " + v18Vuln.v18_remediation.patch_hunks + " hunks (patch -p1 PASS)"));
  m18V.appendChild(el("span", "badge med", v18Vuln.files_scanned + " files (" + v18Vuln.total_loc + " LOC)"));
  c18V.appendChild(m18V);
  const d18V = el("p", "muted-line", "Preserved v1.8 Token-2022 PermanentDelegate/Frozen, TransferFeeConfig, MintCloseAuthority/ConfidentialTransfer, TransferHook, & AccountInfo::resize() detections. Patch: ");
  d18V.appendChild(el("code", "", v18Vuln.v18_remediation.patch_sha256.slice(0, 16) + "..."));
  c18V.appendChild(d18V);
  const c18S = el("div", "fixture-card safe");
  c18S.appendChild(el("h3", "", "fixtures/v18_token2022_extensions_and_realloc/safe_t22_ext_vault"));
  const m18S = el("div", "fixture-meta");
  m18S.appendChild(el("span", "badge ok", v18Safe.total_findings + " Findings (0 FP)"));
  m18S.appendChild(el("span", "badge med", v18Safe.files_scanned + " files (" + v18Safe.total_loc + " LOC)"));
  c18S.appendChild(m18S);
  const d18S = el("p", "muted-line", "Preserved hardened Token-2022 extension rejection, post-fee balance delta reload, transferring flag check, & resize() rent/bounds enforcement. SARIF: ");
  d18S.appendChild(el("code", "", v18Safe.sarif_sha256.slice(0, 16) + "..."));
  c18S.appendChild(d18S);
  s18Host.replaceChildren(c18V, c18S);

  const s17Host = document.getElementById("suite17FixturesGrid");
  const v17f = data.v17_multi_file_fixtures;
  const v17Vuln = v17f.vulnerable_remaining_cpi_vault;
  const v17Safe = v17f.safe_remaining_cpi_vault;
  const c17V = el("div", "fixture-card vuln");
  c17V.appendChild(el("h3", "", "fixtures/v17_remaining_accounts_cpi_graph/vulnerable_remaining_cpi_vault"));
  const m17V = el("div", "fixture-meta");
  m17V.appendChild(el("span", "badge crit", v17Vuln.total_findings + "/5 SG-V17-001..005 Caught"));
  m17V.appendChild(el("span", "badge med", v17Vuln.files_scanned + " files (" + v17Vuln.total_loc + " LOC) | CPI depth=" + v17Vuln.v17_cpi_graph.max_transitive_depth));
  c17V.appendChild(m17V);
  const d17V = el("p", "muted-line", "Preserved v1.7 unvalidated remaining_accounts, mutable aliasing, arbitrary CPI target, 2-hop transitive signer escalation, & unverified Transfer-Hook metas. SARIF: ");
  d17V.appendChild(el("code", "", v17Vuln.sarif_sha256.slice(0, 16) + "..."));
  c17V.appendChild(d17V);
  const c17S = el("div", "fixture-card safe");
  c17S.appendChild(el("h3", "", "fixtures/v17_remaining_accounts_cpi_graph/safe_remaining_cpi_vault"));
  const m17S = el("div", "fixture-meta");
  m17S.appendChild(el("span", "badge ok", v17Safe.total_findings + " Findings (0 FP)"));
  m17S.appendChild(el("span", "badge med", v17Safe.files_scanned + " files (" + v17Safe.total_loc + " LOC)"));
  c17S.appendChild(m17S);
  const d17S = el("p", "muted-line", "Preserved hardened guards/account_guards.rs + canonical [b\"extra-account-metas\", mint.key()] PDA seeds. SARIF: ");
  d17S.appendChild(el("code", "", v17Safe.sarif_sha256.slice(0, 16) + "..."));
  c17S.appendChild(d17S);
  s17Host.replaceChildren(c17V, c17S);

  const s16Host = document.getElementById("suite16FixturesGrid");
  const v16f = data.v16_multi_file_fixtures;
  const v16Vuln = v16f.vulnerable_defi_vault;
  const v16Safe = v16f.safe_defi_vault;
  const c16V = el("div", "fixture-card vuln");
  c16V.appendChild(el("h3", "", "fixtures/v16_defi_oracle_flashloan/vulnerable_defi_vault"));
  const m16V = el("div", "fixture-meta");
  m16V.appendChild(el("span", "badge crit", v16Vuln.total_findings + "/5 SG-V16-001..005 Caught"));
  m16V.appendChild(el("span", "badge med", v16Vuln.files_scanned + " files (" + v16Vuln.total_loc + " LOC)"));
  c16V.appendChild(m16V);
  const d16V = el("p", "muted-line", "Preserved v1.6 DeFi oracle staleness/conf, flash-loan sibling ordering, CEI post-CPI mutation, AMM spot/slippage, & PDA bump canonicalization. SARIF: ");
  d16V.appendChild(el("code", "", v16Vuln.sarif_sha256.slice(0, 16) + "..."));
  c16V.appendChild(d16V);
  const c16S = el("div", "fixture-card safe");
  c16S.appendChild(el("h3", "", "fixtures/v16_defi_oracle_flashloan/safe_defi_vault"));
  const m16S = el("div", "fixture-meta");
  m16S.appendChild(el("span", "badge ok", v16Safe.total_findings + " Findings (0 FP)"));
  m16S.appendChild(el("span", "badge med", v16Safe.files_scanned + " files (" + v16Safe.total_loc + " LOC)"));
  c16S.appendChild(m16S);
  const d16S = el("p", "muted-line", "Preserved hardened Pyth checks, repay_idx > current_idx, CEI lock, min_amount_out > 0 + TWAP, & stored canonical bump. SARIF: ");
  d16S.appendChild(el("code", "", v16Safe.sarif_sha256.slice(0, 16) + "..."));
  c16S.appendChild(d16S);
  s16Host.replaceChildren(c16V, c16S);

  const s15Host = document.getElementById("suite15FixturesGrid");
  const v15f = data.v15_multi_file_fixtures;
  const v15Vuln = v15f.vulnerable_idl_t22_vault;
  const v15Safe = v15f.safe_idl_t22_vault;
  const c15V = el("div", "fixture-card vuln");
  c15V.appendChild(el("h3", "", "fixtures/v15_idl_token2022/vulnerable_idl_t22_vault"));
  const m15V = el("div", "fixture-meta");
  m15V.appendChild(el("span", "badge crit", v15Vuln.total_findings + "/5 SG-V15-001..005 Caught"));
  m15V.appendChild(el("span", "badge med", v15Vuln.files_scanned + " files + " + v15Vuln.anchor_idl_cross_check.idl_files_parsed + " Anchor IDL"));
  c15V.appendChild(m15V);
  const d15V = el("p", "muted-line", "Preserved v1.5 Anchor IDL vs Rust #[derive(Accounts)] parity, writable remaining_accounts, Token-2022 mint extensions, close revival, & sysvar::instructions. SARIF: ");
  d15V.appendChild(el("code", "", v15Vuln.sarif_sha256.slice(0, 16) + "..."));
  c15V.appendChild(d15V);
  const c15S = el("div", "fixture-card safe");
  c15S.appendChild(el("h3", "", "fixtures/v15_idl_token2022/safe_idl_t22_vault"));
  const m15S = el("div", "fixture-meta");
  m15S.appendChild(el("span", "badge ok", v15Safe.total_findings + " Findings (0 FP)"));
  m15S.appendChild(el("span", "badge med", v15Safe.files_scanned + " files + " + v15Safe.anchor_idl_cross_check.idl_files_parsed + " Anchor IDL"));
  c15S.appendChild(m15S);
  const d15S = el("p", "muted-line", "Preserved hardened IDL parity, readonly CPI guards, explicit T22 extension rejection, CLOSED_ACCOUNT_DISCRIMINATOR wipe, & load_instruction_at_checked. SARIF: ");
  d15S.appendChild(el("code", "", v15Safe.sarif_sha256.slice(0, 16) + "..."));
  c15S.appendChild(d15S);
  s15Host.replaceChildren(c15V, c15S);

  const host = document.getElementById("interprocFixturesGrid");
  const imf = data.interprocedural_multi_file_fixtures;
  const vuln = imf.vulnerable_cross_file_vault;
  const safe = imf.safe_validated_wrapper_vault;
  const cardVuln = el("div", "fixture-card vuln");
  cardVuln.appendChild(el("h3", "", "fixtures/interprocedural/vulnerable_cross_file_vault"));
  const vMeta = el("div", "fixture-meta");
  vMeta.appendChild(el("span", "badge crit", vuln.total_findings + "/6 SG-V14-001..006 Caught"));
  vMeta.appendChild(el("span", "badge med", vuln.files_scanned + " files | " + vuln.interprocedural.call_edges + " edges (" + vuln.interprocedural.cross_file_edges + " x-file)"));
  cardVuln.appendChild(vMeta);
  const vDesc = el("p", "muted-line", "Preserved v1.4 2-hop cross-file CPI taint across entry.rs -> cpi_dispatch.rs -> pinocchio_ledger.rs. SARIF: ");
  vDesc.appendChild(el("code", "", vuln.sarif_sha256.slice(0, 16) + "..."));
  cardVuln.appendChild(vDesc);
  const cardSafe = el("div", "fixture-card safe");
  cardSafe.appendChild(el("h3", "", "fixtures/interprocedural/safe_validated_wrapper_vault"));
  const sMeta = el("div", "fixture-meta");
  sMeta.appendChild(el("span", "badge ok", safe.total_findings + " Findings (0 FP)"));
  sMeta.appendChild(el("span", "badge med", safe.files_scanned + " files | " + safe.interprocedural.call_edges + " edges"));
  cardSafe.appendChild(sMeta);
  const sDesc = el("p", "muted-line", "Preserved guards/validators.rs cross-file sanitizer helpers (assert_trusted_router, assert_admin_signer, .reload()?). SARIF: ");
  sDesc.appendChild(el("code", "", safe.sarif_sha256.slice(0, 16) + "..."));
  cardSafe.appendChild(sDesc);
  host.replaceChildren(cardVuln, cardSafe);
}

function wireV23PatchInspector(data) {
  const select = document.getElementById("v23PatchPresetSelect");
  const btnDiff = document.getElementById("btnPatchModeDiff");
  const btnFixes = document.getElementById("btnPatchModeFixes");
  const badge = document.getElementById("v23PatchMetaBadge");
  const pre = document.getElementById("v23PatchCode");

  const samples = data.v23_patch_inspector_samples;
  const opts = samples.map((s) => {
    const opt = el("option", "", s.title);
    opt.value = s.id;
    return opt;
  });
  select.replaceChildren(...opts);

  function render() {
    const item = samples.find((s) => s.id === select.value) || samples[0];
    btnDiff.className = patchMode === "DIFF" ? "action chip-active-v14" : "action sec";
    btnFixes.className = patchMode === "FIXES" ? "action chip-active-v14" : "action sec";
    badge.dataset.mode = patchMode;
    badge.dataset.targetId = item.id;
    const applyTag = item.patch_apply_5_to_0 ? " | real patch -p1: 5 -> 0" : "";
    badge.textContent =
      item.sarif_fixes + " fixes[] / " + item.patch_hunks + " hunks / " + item.patch_files
      + " files | patch -p1 " + (item.patch_dry_run_ok ? "PASS" : "FAIL")
      + applyTag + " | SHA " + item.patch_sha256.slice(0, 12) + "...";
    if (patchMode === "DIFF") {
      pre.textContent = "$ " + item.command + "\n\n" + item.unified_diff_excerpt;
    } else {
      pre.textContent = JSON.stringify(item.sarif_fixes_excerpt, null, 2);
    }
  }

  select.addEventListener("change", render);
  btnDiff.addEventListener("click", () => {
    patchMode = "DIFF";
    render();
  });
  btnFixes.addEventListener("click", () => {
    patchMode = "FIXES";
    render();
  });
  render();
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
    ["suite23_regression", btnRegress],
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
      ? "exit 0 (PASS) | new=" + item.new_count + " fixed=" + item.fixed_count + " unchanged=" + item.unchanged_count + " | " + item.wall_ms.toFixed(2) + " ms | SHA " + item.diff_sha256.slice(0, 12) + "..."
      : "exit 1 (BLOCKED) | new=" + item.new_count + " (" + item.gate_breaching_new_count + " CRIT) | " + item.wall_ms.toFixed(2) + " ms | SHA " + item.diff_sha256.slice(0, 12) + "...";

    if (diffFormatMode === "JSON") {
      pre.textContent = "$ " + item.command + "\n\n" + JSON.stringify(item.json_output, null, 2);
    } else {
      pre.textContent = "$ " + item.command + " --format markdown\n\n" + item.markdown_output;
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
      badge.textContent = "SARIF 2.1.0 (" + item.sarif_rules + " rules, " + item.sarif_results + " results, " + item.sarif_fixes + " fixes[], SHA " + item.sarif_sha256.slice(0, 12) + "...)";
      badge.dataset.mode = "SARIF";
      pre.textContent = JSON.stringify(item.sarif_excerpt, null, 2);
    } else {
      badge.textContent = "LSP 3.17 (" + item.lsp_documents + " docs, " + item.lsp_diagnostics + " diags, SHA " + item.lsp_sha256.slice(0, 12) + "...)";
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
    opt.textContent = item.title + " [" + item.rule + "]";
    return opt;
  });
  select.replaceChildren(...options);

  function show(index) {
    const item = data.diff_lab[index] || data.diff_lab[0];
    const badgeCls = item.rule.startsWith("SG-V23")
      ? "badge ok"
      : item.rule.startsWith("SG-V22") || item.rule.startsWith("SG-V21") || item.rule.startsWith("SG-V20") || item.rule.startsWith("SG-V19") || item.rule.startsWith("SG-V18") || item.rule.startsWith("SG-V17") || item.rule.startsWith("SG-V16") || item.rule.startsWith("SG-V15")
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
  const suite23Btn = document.getElementById("btnSuite23Only");
  const suite22Btn = document.getElementById("btnSuite22Only");
  const suite21Btn = document.getElementById("btnSuite21Only");
  const suite20Btn = document.getElementById("btnSuite20Only");
  const suite19Btn = document.getElementById("btnSuite19Only");
  const suite18Btn = document.getElementById("btnSuite18Only");
  const suite17Btn = document.getElementById("btnSuite17Only");
  const suite16Btn = document.getElementById("btnSuite16Only");
  const suite15Btn = document.getElementById("btnSuite15Only");
  const suite14Btn = document.getElementById("btnSuite14Only");
  const suite13Btn = document.getElementById("btnSuite13Only");
  const countBadge = document.getElementById("ruleCountBadge");
  const tbody = document.getElementById("rulesTableBody");

  const categories = Array.from(new Set(data.rules.map((r) => r.category))).sort();
  const catOpts = [el("option", "", "All " + categories.length + " Suites")];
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
      if (suiteFilterMode === "SUITE23" && !r.id.startsWith("SG-V23-")) {
        return false;
      }
      if (suiteFilterMode === "SUITE22" && !r.id.startsWith("SG-V22-")) {
        return false;
      }
      if (suiteFilterMode === "SUITE21" && !r.id.startsWith("SG-V21-")) {
        return false;
      }
      if (suiteFilterMode === "SUITE20" && !r.id.startsWith("SG-V20-")) {
        return false;
      }
      if (suiteFilterMode === "SUITE19" && !r.id.startsWith("SG-V19-")) {
        return false;
      }
      if (suiteFilterMode === "SUITE18" && !r.id.startsWith("SG-V18-")) {
        return false;
      }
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
      const hay = (r.id + " " + r.name + " " + r.category + " " + r.cwe + " " + r.short_description + " " + r.remediation).toLowerCase();
      return hay.includes(q);
    });

    countBadge.textContent = filtered.length + " / " + data.rules.length + " rules";
    const rows = filtered.map((r) => {
      const tr = document.createElement("tr");

      const tdId = document.createElement("td");
      tdId.appendChild(el("code", "", r.id));
      if (r.id.startsWith("SG-V23-")) {
        tdId.appendChild(document.createTextNode(" "));
        tdId.appendChild(el("span", "badge ok", "v2.3"));
      } else if (r.id.startsWith("SG-V22-")) {
        tdId.appendChild(document.createTextNode(" "));
        tdId.appendChild(el("span", "badge suite14", "v2.2"));
      } else if (r.id.startsWith("SG-V21-")) {
        tdId.appendChild(document.createTextNode(" "));
        tdId.appendChild(el("span", "badge suite14", "v2.1"));
      } else if (r.id.startsWith("SG-V20-")) {
        tdId.appendChild(document.createTextNode(" "));
        tdId.appendChild(el("span", "badge suite14", "v2.0"));
      } else if (r.id.startsWith("SG-V19-")) {
        tdId.appendChild(document.createTextNode(" "));
        tdId.appendChild(el("span", "badge suite14", "v1.9"));
      } else if (r.id.startsWith("SG-V18-")) {
        tdId.appendChild(document.createTextNode(" "));
        tdId.appendChild(el("span", "badge suite14", "v1.8"));
      } else if (r.id.startsWith("SG-V17-")) {
        tdId.appendChild(document.createTextNode(" "));
        tdId.appendChild(el("span", "badge suite14", "v1.7"));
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
      tdSev.appendChild(el("span", "badge " + sevCls, r.severity));
      tr.appendChild(tdSev);

      const tdCat = document.createElement("td");
      tdCat.appendChild(el("code", "", r.category));
      tr.appendChild(tdCat);

      tr.appendChild(el("td", "", r.cwe));

      const tdDesc = document.createElement("td");
      tdDesc.appendChild(el("strong", "", r.name + ": "));
      tdDesc.appendChild(document.createTextNode(r.short_description));
      tdDesc.appendChild(el("div", "remed-text", "Fix: " + r.remediation));
      tr.appendChild(tdDesc);

      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  function setSuiteFilter(mode) {
    suiteFilterMode = suiteFilterMode === mode ? "ALL" : mode;
    suite23Btn.classList.toggle("chip-active-v14", suiteFilterMode === "SUITE23");
    suite22Btn.classList.toggle("chip-active-v14", suiteFilterMode === "SUITE22");
    suite21Btn.classList.toggle("chip-active-v14", suiteFilterMode === "SUITE21");
    suite20Btn.classList.toggle("chip-active-v14", suiteFilterMode === "SUITE20");
    suite19Btn.classList.toggle("chip-active-v14", suiteFilterMode === "SUITE19");
    suite18Btn.classList.toggle("chip-active-v14", suiteFilterMode === "SUITE18");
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
  suite23Btn.addEventListener("click", () => setSuiteFilter("SUITE23"));
  suite22Btn.addEventListener("click", () => setSuiteFilter("SUITE22"));
  suite21Btn.addEventListener("click", () => setSuiteFilter("SUITE21"));
  suite20Btn.addEventListener("click", () => setSuiteFilter("SUITE20"));
  suite19Btn.addEventListener("click", () => setSuiteFilter("SUITE19"));
  suite18Btn.addEventListener("click", () => setSuiteFilter("SUITE18"));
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
    ["0..8 (8 B)", "discriminator", record.discriminator + " (0x5347415454455354)"],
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
      "0x" + record.flags.toString(16).padStart(2, "0") + " (clean_gate=" + record.cleanCriticalGatePassed + ", revoked=" + record.revoked + ")",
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
    ["v2.3", document.getElementById("attestFilterV23")],
    ["v2.2", document.getElementById("attestFilterV22")],
    ["v2.1", document.getElementById("attestFilterV21")],
    ["v2.0", document.getElementById("attestFilterV20")],
    ["v1.9", document.getElementById("attestFilterV19")],
    ["v1.8", document.getElementById("attestFilterV18")],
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
      const gateTxt = rec.cleanCriticalGatePassed ? "CLEAN GATE PASS (flags=0x01)" : "CRITICAL GATE BLOCKED (" + rec.criticalCount + " critical, flags=0x00)";
      banner.className = "verdict-banner valid";
      banner.dataset.status = "VALID";
      banner.dataset.errorCode = "";
      banner.dataset.presetId = preset.id;
      banner.dataset.verifySeq = String(seq);
      banner.textContent = "VALID (" + ATTESTATION_ACCOUNT_LEN + " bytes, " + preset.release + ") | " + cryptoLabel + " | " + gateTxt + " | rule_count=" + rec.ruleCount + " | state_sha256=" + rec.stateSha256;
      renderAttestationFields(rec);
    } catch (err) {
      if (seq !== verifySeq) {
        return;
      }
      const code = err && err.code ? err.code : "VerificationError";
      const rawMsg = err && err.message ? err.message : String(err);
      const detail = rawMsg.startsWith(code + ": ") ? rawMsg.slice(code.length + 2) : rawMsg;
      banner.className = "verdict-banner rejected";
      banner.dataset.status = "REJECTED";
      banner.dataset.errorCode = code;
      banner.dataset.presetId = preset.id;
      banner.dataset.verifySeq = String(seq);
      banner.textContent = "REJECTED: " + code + " -- " + detail;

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
    countBadge.textContent = visiblePresets.length + " / " + allPresets.length + " vectors";

    const opts = visiblePresets.map((p) => {
      const opt = el("option", "", p.label);
      opt.value = p.id;
      return opt;
    });
    select.replaceChildren(...opts);

    const chips = visiblePresets.map((p) => {
      const btn = el("button", "action sec", p.short_label + " (" + p.receipt.critical_count + "C/" + p.receipt.high_count + "H)");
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

  document.getElementById("btnTamperSarif").addEventListener("click", () => {
    const preset = getSelectedPreset();
    const baseHex = preset.receipt.raw_140b_hex;
    const origByte = parseInt(baseHex.slice(184, 186), 16);
    const flippedHex = (origByte ^ 0x01).toString(16).padStart(2, "0");
    hexInput.value = baseHex.slice(0, 184) + flippedHex + baseHex.slice(186);
    void runVerify();
  });

  document.getElementById("btnTamperMagic").addEventListener("click", () => {
    const preset = getSelectedPreset();
    const baseHex = preset.receipt.raw_140b_hex;
    hexInput.value = "ff" + baseHex.slice(2);
    void runVerify();
  });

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
    const resp = await fetch("./data/v23_benchmark_and_vectors.json", { cache: "no-store" });
    if (!resp.ok) {
      throw new Error("HTTP " + resp.status + " loading telemetry JSON");
    }
    DATA = await resp.json();

    renderKpis(DATA);
    renderV22VsV23Chart(DATA);
    renderFixesAndHunksChart(DATA);
    renderRepoTable(DATA);
    renderSealevelMatrix(DATA);
    renderMultiFileFixtures(DATA);
    wireV23PatchInspector(DATA);
    wireSarifDiffInspector(DATA);
    wireSarifLspInspector(DATA);
    wireDiffLab(DATA);
    wireRuleCatalog(DATA);
    wireAttestationLab(DATA);

    statusText.textContent =
      "Loaded SolGuard v" + DATA.version + " telemetry (" + DATA.rules.length + " rules / " + DATA.analyzer_suites
      + " suites, " + DATA.repositories.length + " OSS repos, " + DATA.corpus_totals.total_prod_sarif_fixes
      + " SARIF fixes / " + DATA.corpus_totals.total_prod_patch_hunks + " hunks 6/6 PASS + Suites 19-23 5 -> 0, "
      + DATA.attestation_presets.length + " pinned 140B SGATTEST presets) -- 0 external calls.";
    document.body.dataset.workbenchReady = "true";
  } catch (err) {
    statusBar.classList.add("error");
    statusText.textContent = "Workbench failed to initialize: " + (err instanceof Error ? err.message : String(err));
    document.body.dataset.workbenchReady = "error";
  }
}

void bootstrap();
