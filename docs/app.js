// SPDX-License-Identifier: Apache-2.0
/**
 * SolGuard CLI v3.6.0 -- Strict-CSP Zero-Dependency Interactive Workbench Controller
 * (LANDMARK 170+ RULES: 172R / 36S | 623 Rust Tests | 316 Self-Test | 173/173 SGATTEST | 18x 5->0 | Day-1 TMPDIR Guard).
 *
 * Security invariants:
 * - Pure safe DOM construction (createElement, textContent, replaceChildren) with zero HTML-string injection sinks
 * - Zero dynamic code evaluation or inline event handlers
 * - Zero external network requests (same-origin `./data/v36_benchmark_and_vectors.json` only)
 * - Uses verbatim `@solguard/verify` (`./lib/solguard-verify.mjs`) across all 173/173 `140`-byte `SGATTEST` vectors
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
let suiteFilterMode = "ALL"; // "ALL" | "SUITE36".."SUITE13"
let patchMode = "DIFF"; // "DIFF" | "FIXES"
let inspectorMode = "SARIF"; // "SARIF" | "LSP"
let diffScenarioId = "legacy_debt"; // "legacy_debt" | "suite36_regression" | "full_remediation"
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
    t.total_prod_patch_files + " prod files | 6/6 repos PASS + Suites 19-36 real patch -p1 5 -> 0";

  document.getElementById("kpiNoise").textContent =
    t.total_raw_findings.toLocaleString("en-US") + " -> " + t.total_prod_findings;
  document.getElementById("kpiNoiseSub").textContent =
    "-" + t.corpus_noise_reduction_pct.toFixed(2) + "% cut | " + t.total_v35_baseline_prod_findings
    + " + " + t.total_v36_suite36_prod_findings + " = " + t.total_prod_findings
    + " in " + t.total_prod_wall_sec.toFixed(2) + "s (" + t.throughput_loc_per_sec.toLocaleString("en-US") + " prod LOC/s)";

  document.getElementById("kpiRules").textContent = data.rules_count + " Rules";
  document.getElementById("kpiRulesSub").textContent =
    data.analyzer_suites + " suites (+5 v3.6) | " + st.fixtures + "/" + st.fixtures + " self-test (100% P/R)";

  document.getElementById("kpiSealevel").textContent =
    sv.insecure_classes_caught + " / " + sv.insecure_classes_total + " (100%)";
  document.getElementById("kpiSealevelSub").textContent =
    sv.recommended_false_positives + " / " + sv.insecure_classes_total + " recommended/ FP | 0 Token-2022 S24..36 SPL-internal FP";

  document.getElementById("kpiTests").textContent =
    qa.cargo_tests_passed + " Rust + " + qa.ts_sdk_tests_passed + " TS";
  document.getElementById("kpiTestsSub").textContent =
    qa.external_crates + " crates | " + qa.sgattest_vectors_total + "/" + qa.sgattest_vectors_total
    + " SGATTEST | attest " + qa.dogfood_attest_findings + " findings";

  document.getElementById("footerPinMeta").textContent =
    "Pinned v3.6.0 Benchmark SHA-256: " + data.pins.v36_benchmark_json_sha256.slice(0, 16)
    + "... | @solguard/verify SHA-256: " + data.pins.solguard_verify_mjs_sha256.slice(0, 16) + "...";
}

function renderV35VsV36Chart(data) {
  const host = document.getElementById("chartV35VsV36");
  const ct = data.corpus_totals;
  const svg = svgEl("svg", { viewBox: "0 0 540 212", width: "540", height: "212" });
  svg.appendChild(svgEl("rect", { x: 0, y: 0, width: 540, height: 212, fill: "#080d18", rx: 8 }));
  svg.appendChild(
    svgEl(
      "text",
      { x: 14, y: 24, fill: "#94a3b8", "font-size": 10.5, "font-weight": 700 },
      "PRODUCTION FINDINGS: v3.5 (167 RULES) VS v3.6 (" + data.rules_count + " RULES, +" + ct.total_v36_suite36_prod_findings + " SUITE 36 FP)"
    )
  );

  const maxVal = Math.max(...data.repositories.map((r) => r.prod_findings)) + 16;
  const barX = 128;
  const maxW = 256;
  data.repositories.forEach((r, idx) => {
    const y = 40 + idx * 24;
    const w34 = Math.max(4, Math.round((r.v35_prod_findings / maxVal) * maxW));
    const wDelta = Math.round((r.suite36_prod_delta / maxVal) * maxW);
    svg.appendChild(svgEl("text", { x: 14, y: y + 11, fill: "#cbd5e1", "font-size": 11 }, r.short_name));
    svg.appendChild(svgEl("rect", { x: barX, y, width: w34, height: 14, fill: "#38bdf8", rx: 3 }));
    if (r.suite36_prod_delta > 0) {
      svg.appendChild(
        svgEl("rect", { x: barX + w34 + 1, y, width: Math.max(8, wDelta), height: 14, fill: "#14f195", rx: 2 })
      );
    }
    const label = r.suite36_prod_delta > 0
      ? r.v35_prod_findings + " + " + r.suite36_prod_delta + " = " + r.prod_findings
      : r.prod_findings + " (+0)";
    svg.appendChild(
      svgEl(
        "text",
        {
          x: barX + w34 + (r.suite36_prod_delta > 0 ? Math.max(8, wDelta) + 1 : 0) + 8,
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
  svg.appendChild(svgEl("text", { x: 28, y: 198, fill: "#94a3b8", "font-size": 10 }, "v3.5 Baseline (" + ct.total_v35_baseline_prod_findings + ")"));
  svg.appendChild(svgEl("rect", { x: 144, y: 190, width: 10, height: 8, fill: "#14f195", rx: 2 }));
  svg.appendChild(svgEl("text", { x: 158, y: 198, fill: "#6ee7b7", "font-size": 10 }, "v3.6 Suite 36 (+" + ct.total_v36_suite36_prod_findings + ")"));
  svg.appendChild(
    svgEl(
      "text",
      { x: 306, y: 198, fill: "#e2e8f0", "font-size": 10, "font-weight": 700 },
      "Total: " + ct.total_v35_baseline_prod_findings + " + " + ct.total_v36_suite36_prod_findings + " = " + ct.total_prod_findings + " (" + ct.total_crashes + " crashes)"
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
      "v3.6 AUTOFIX REMEDIATION: " + ct.total_prod_sarif_fixes + " SARIF fixes[] / " + ct.total_prod_patch_hunks + " HUNKS (" + ct.total_prod_patch_files + " FILES, 6/6 PASS)"
    )
  );

  const maxV = Math.max(...data.repositories.map((r) => r.v36_sarif_fixes)) + 8;
  const barX = 128;
  const maxW = 240;
  data.repositories.forEach((r, idx) => {
    const y = 40 + idx * 24;
    const wFix = Math.max(6, Math.round((r.v36_sarif_fixes / maxV) * maxW));
    const wHunk = Math.max(5, Math.round((r.v36_patch_hunks / maxV) * maxW));
    svg.appendChild(svgEl("text", { x: 14, y: y + 11, fill: "#cbd5e1", "font-size": 11 }, r.short_name));
    svg.appendChild(svgEl("rect", { x: barX, y: y - 1, width: wFix, height: 7, fill: "#a855f7", rx: 2 }));
    svg.appendChild(svgEl("rect", { x: barX, y: y + 8, width: wHunk, height: 7, fill: "#14f195", rx: 2 }));
    const note = r.v36_sarif_fixes + " fixes / " + r.v36_patch_hunks + " hunks (" + r.v36_patch_files + "f) PASS";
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
      { x: 312, y: 198, fill: "#e2e8f0", "font-size": 10, "font-weight": 700 },
      "6/6 PASS + Suites 19-36 5 -> 0"
    )
  );
  host.replaceChildren(svg);
}

function renderRepoTable(data) {
  const tbody = document.getElementById("repoBenchmarkBody");
  const tfoot = document.getElementById("repoBenchmarkFoot");
  const rows = [];

  let sumV34 = 0;
  let sumDelta = 0;
  let sumProd = 0;
  let sumRaw = 0;
  let sumFixes = 0;
  let sumHunks = 0;
  let sumPatchFiles = 0;

  for (const r of data.repositories) {
    sumV34 += r.v35_prod_findings;
    sumDelta += r.suite36_prod_delta;
    sumProd += r.prod_findings;
    sumRaw += r.raw_findings;
    sumFixes += r.v36_sarif_fixes;
    sumHunks += r.v36_patch_hunks;
    sumPatchFiles += r.v36_patch_files;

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
    tdFix.appendChild(document.createTextNode(r.v36_sarif_fixes + " / " + r.v36_patch_hunks + " (" + r.v36_patch_files + "f) "));
    tdFix.appendChild(el("span", "badge ok", r.v36_patch_dry_run_ok ? "PASS" : "FAIL"));
    tr.appendChild(tdFix);

    tr.appendChild(el("td", "", r.prod_wall_ms.toFixed(2) + " ms"));
    tr.appendChild(el("td", "", String(r.v35_prod_findings)));

    const tdDelta = document.createElement("td");
    if (r.suite36_prod_delta > 0) {
      tdDelta.appendChild(el("span", "badge suite14", "+" + r.suite36_prod_delta));
      tdDelta.appendChild(document.createTextNode(" " + r.suite36_note));
    } else {
      tdDelta.appendChild(el("span", "badge ok", "0"));
      tdDelta.appendChild(document.createTextNode(" " + r.suite36_note));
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
  footTr.appendChild(el("td", "", String(sumV34)));
  const tdSum = document.createElement("td");
  tdSum.id = "repoBenchmarkSumCell";
  tdSum.textContent = "+" + sumDelta + " (" + sumV34 + " + " + sumDelta + " = " + sumProd + ")";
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

function renderFixturePair(hostId, vulnTitle, vulnObj, ruleTag, vulnDesc, safeTitle, safeObj, safeDesc) {
  const host = document.getElementById(hostId);
  const cV = el("div", "fixture-card vuln");
  cV.appendChild(el("h3", "", vulnTitle));
  const mV = el("div", "fixture-meta");
  mV.appendChild(el("span", "badge crit", vulnObj.total_findings + "/" + vulnObj.total_findings + " " + ruleTag + " Caught"));
  if (vulnObj.v18_remediation) {
    const postTag = vulnObj.post_patch_total_findings === 0 ? " | real patch -p1: 5 -> 0" : " (patch -p1 PASS)";
    mV.appendChild(el("span", "badge ok", vulnObj.v18_remediation.sarif_fixes + "/5 fixes[] | " + vulnObj.v18_remediation.patch_hunks + " hunks" + postTag));
  }
  mV.appendChild(el("span", "badge med", vulnObj.files_scanned + " files (" + vulnObj.total_loc + " LOC)"));
  cV.appendChild(mV);
  const dV = el("p", "muted-line", vulnDesc + " ");
  const digestV = vulnObj.v18_remediation ? vulnObj.v18_remediation.patch_sha256 : vulnObj.sarif_sha256;
  dV.appendChild(el("code", "", digestV.slice(0, 16) + "..."));
  cV.appendChild(dV);

  const cS = el("div", "fixture-card safe");
  cS.appendChild(el("h3", "", safeTitle));
  const mS = el("div", "fixture-meta");
  mS.appendChild(el("span", "badge ok", safeObj.total_findings + " Findings (0 FP)"));
  mS.appendChild(el("span", "badge med", safeObj.files_scanned + " files (" + safeObj.total_loc + " LOC)"));
  cS.appendChild(mS);
  const dS = el("p", "muted-line", safeDesc + " ");
  dS.appendChild(el("code", "", safeObj.sarif_sha256.slice(0, 16) + "..."));
  cS.appendChild(dS);
  host.replaceChildren(cV, cS);
}

function renderMultiFileFixtures(data) {
  renderFixturePair(
    "suite36FixturesGrid",
    "fixtures/v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart/vulnerable_v36_vault",
    data.v36_multi_file_fixtures.vulnerable_v36_vault,
    "SG-V36-001..005",
    "Detects Kamino Multiply flash-leverage loop LTV/slippage/rebalance bypass, Meteora DAMM v2 dynamic fee-scheduler/Q64.64 sqrt-price/position split bypass, Solayer sUSD T-Bill yield rebase/epoch cap bypass, Exponent PT/YT maturity strip/implied-rate bypass, & Squads Smart-Account policy spending-limit/session-scope bypass; real GNU patch -p1 cuts 5 -> 0 (3 hunks / 3 files). Patch:",
    "fixtures/v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart/safe_v36_vault",
    data.v36_multi_file_fixtures.safe_v36_vault,
    "Hardened EXPECTED_KAMINO_MULTIPLY_PROGRAM_ID + LTV/flash-fee/u128 debt ceiling/slippage, EXPECTED_METEORA_DAMM_V2_PROGRAM_ID + fee-scheduler/activation/Q64.64 sqrt/split <= 10_000, EXPECTED_SOLAYER_SUSD_PROGRAM_ID + monotonic yield/epoch cap/u128 solvency/settlement lock, EXPECTED_EXPONENT_PT_YT_PROGRAM_ID + maturity/APY cap/u128 PT==YT, & EXPECTED_SQUADS_SMART_ACCT_PROGRAM_ID + signer/role/u128 period cap/window/whitelist. SARIF:"
  );
  renderFixturePair(
    "suite35FixturesGrid",
    "fixtures/v35_jitotip_jupperps_wormholentt_pumpamm_driftvault/vulnerable_v35_vault",
    data.v35_multi_file_fixtures.vulnerable_v35_vault,
    "SG-V35-001..005",
    "Detects Jito TipRouter NCN ballot quorum / Merkle proof & fee split bypass, Jupiter Perps JLP custody oracle spread / AUM & leverage cap bypass, Wormhole NTT transceiver quorum / inbound rate-limit & replay bypass, PumpAmm constant-product / LP burn & creator fee bypass, & Drift Vault / Insurance Fund cooldown / equity share & deficit bypass; real GNU patch -p1 cuts 5 -> 0 (3 hunks / 3 files). Patch:",
    "fixtures/v35_jitotip_jupperps_wormholentt_pumpamm_driftvault/safe_v35_vault",
    data.v35_multi_file_fixtures.safe_v35_vault,
    "Hardened EXPECTED_JITO_TIP_ROUTER_PROGRAM_ID + checked u128 quorum/Merkle/replay lock, EXPECTED_JUP_PERPS_PROGRAM_ID + oracle spread/age/AUM & u128 leverage cap, EXPECTED_WORMHOLE_NTT_PROGRAM_ID + transceiver quorum/peer chain/u128 rate capacity/replay lock, EXPECTED_PUMP_AMM_PROGRAM_ID + checked u128 k>=k0/LP burn/creator fee/canonical PDA, & EXPECTED_DRIFT_VAULT_PROGRAM_ID + cooldown/zero deficit/u128 equity/replay lock. SARIF:"
  );
  renderFixturePair(
    "suite34FixturesGrid",
    "fixtures/v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric/vulnerable_v34_vault",
    data.v34_multi_file_fixtures.vulnerable_v34_vault,
    "SG-V34-001..005",
    "Preserved v3.4 Raydium CPMM swap constant-product & observation bypass, Meteora DBC Q64.64 sqrt-price & DAMM migration bypass, Marginfi v2 bank weight / isolated tier & health-factor bypass, Phoenix CLOB maker seat / tick-lot & self-trade bypass, & Fragmetric restake receipt pricing / withdrawal queue & NCN slash bypass; real GNU patch -p1 cuts 5 -> 0 (3 hunks / 3 files). Patch:",
    "fixtures/v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric/safe_v34_vault",
    data.v34_multi_file_fixtures.safe_v34_vault,
    "Preserved hardened EXPECTED_RAYDIUM_CPMM_PROGRAM_ID + checked u128 k_after >= k_before + fee/open/obs guards, EXPECTED_METEORA_DBC_PROGRAM_ID + Q64.64 bounds + migration threshold & !dbc_pool_migrated lock, EXPECTED_MARGINFI_PROGRAM_ID + bank weights/isolated tier + u128 health + borrow cap, EXPECTED_PHOENIX_CLOB_PROGRAM_ID + SEAT_APPROVED/MARKET_ACTIVE + tick/lot/STP + u128 notional, & EXPECTED_FRAGMETRIC_PROGRAM_ID + u128 receipt floor + epoch/fee/slash sync + !frag_batch_settled lock. SARIF:"
  );
  renderFixturePair(
    "suite33FixturesGrid",
    "fixtures/v33_surge_kvault_dca_dln_emode/vulnerable_v33_vault",
    data.v33_multi_file_fixtures.vulnerable_v33_vault,
    "SG-V33-001..005",
    "Preserved v3.3 SwitchboardSurge TEE quote sig/staleness bypass, Kamino kVault allocation cap & idle liquidity drain, Jupiter DCA keeper cadence & slippage bypass, deBridge DLN order hash & cross-chain replay, & Lending E-Mode category LTV mismatch; real GNU patch -p1 cuts 5 -> 0 (3 hunks / 3 files). Patch:",
    "fixtures/v33_surge_kvault_dca_dln_emode/safe_v33_vault",
    data.v33_multi_file_fixtures.safe_v33_vault,
    "Preserved hardened EXPECTED_SWITCHBOARD_SURGE_PROGRAM_ID + verify_ed25519_tee_quote_sig + EXPECTED_SURGE_MR_ENCLAVE + u128 bps dev, EXPECTED_KVAULT_PROGRAM_ID + kvault_admin.is_signer + checked sum_alloc_bps <= 10_000 + idle liquidity floor, EXPECTED_JUPITER_DCA_PROGRAM_ID + cadence/slippage/fee + checked_sub, EXPECTED_DLN_DST_PROGRAM_ID + order_id/src_chain_id + !dln_order_fulfilled, & E-Mode signer + category parity + u128 health bound. SARIF:"
  );
  renderFixturePair(
    "suite32FixturesGrid",
    "fixtures/v32_sanctum_mplcore_perp_group_loaderv4/vulnerable_v32_vault",
    data.v32_multi_file_fixtures.vulnerable_v32_vault,
    "SG-V32-001..005",
    "Preserved v3.2 Sanctum LST SOL-value calculator/depeg pricing spoof, Metaplex Core plugin authority & permanent freeze/burn bypass, Perp insurance-fund drawdown cap & ADL socialized-loss bypass, Token-2022 Group member cap & MetadataPointer bypass, & SIMD-0167 Loader-v4 upgrade timelock & buffer-close bypass; real GNU patch -p1 cuts 5 -> 0. Patch:",
    "fixtures/v32_sanctum_mplcore_perp_group_loaderv4/safe_v32_vault",
    data.v32_multi_file_fixtures.safe_v32_vault,
    "Preserved hardened EXPECTED_SOL_VALUE_CALCULATOR_ID + expected_lst_pool_state + lst_epoch_updated + u128 bps floor, EXPECTED_MPL_CORE_PROGRAM_ID + expected_collection_pda + dual signers + !is_permanent_freeze_or_burn_delegate, max_epoch_insurance_drawdown + MIN_INSURANCE_RESERVE_FLOOR + adl_rank_score + !deficit_settled, EXPECTED_TOKEN_METADATA_PROGRAM + member_mint != group_mint + checked_add cap, & EXPECTED_LOADER_V4_PROGRAM_ID + timelock ETA + ELF hash + treasury close. SARIF:"
  );
  renderFixturePair(
    "suite31FixturesGrid",
    "fixtures/v31_ephemeral_paymaster_clob_vesting_auction/vulnerable_v31_vault",
    data.v31_multi_file_fixtures.vulnerable_v31_vault,
    "SG-V31-001..005",
    "Preserved v3.1 MagicBlock Ephemeral Rollup delegation/commit-undelegate bypass, Solana Actions/Blinks gasless paymaster spoof & relayer drain, CLOB orderbook self-trade wash & post-only tick bypass, token vesting cliff-cancel & linear-stream overdraw, & Dutch auction clearing-price floor & sealed-bid reveal bypass; real GNU patch -p1 cuts 5 -> 0. Patch:",
    "fixtures/v31_ephemeral_paymaster_clob_vesting_auction/safe_v31_vault",
    data.v31_multi_file_fixtures.safe_v31_vault,
    "Preserved hardened EXPECTED_DELEGATION_PROGRAM_ID + commit_seq + undelegate signer, expected_paymaster_sponsor + fee/CU caps + nonce lock, maker != taker + tick_size + post-only + u128 checked_mul, total_allocated.checked_sub + cliff + !stream_canceled, & reserve_price_floor + reveal_slot > commit_end_slot + bid hash. SARIF:"
  );
  renderFixturePair(
    "suite30FixturesGrid",
    "fixtures/v30_restaking_cctp_wsol_acl_futarchy/vulnerable_v30_vault",
    data.v30_multi_file_fixtures.vulnerable_v30_vault,
    "SG-V30-001..005",
    "Preserved v3.0 Jito Restaking NCN slash quorum/cooldown/cap bypass, cross-chain CCTP/Hyperlane ISM domain/sender/nonce-bitmap bypass, WSOL SyncNative mint/owner/recipient/rent-floor sweep, RWA sRFC-37 Token-ACL sanctions/issuer/freshness bypass, & MetaDAO Futarchy TWAP slots/u128 margin/finalization bypass; real GNU patch -p1 cuts 5 -> 0. Patch:",
    "fixtures/v30_restaking_cctp_wsol_acl_futarchy/safe_v30_vault",
    data.v30_multi_file_fixtures.safe_v30_vault,
    "Preserved hardened EXPECTED_JITO_RESTAKING_PROGRAM + MIN_NCN_SLASH_QUORUM_BPS + !slash_epoch_settled, EXPECTED_CCTP_MESSENGER_ID + expected_remote_domain + !used_crosschain_nonce_bit, spl_token::native_mint::ID + sync_native_invoked, EXPECTED_TOKEN_ACL_PROGRAM + !account_on_sanctions_list, & EXPECTED_FUTARCHY_AUTOCRAT_ID + MIN_FUTARCHY_TWAP_SLOTS. SARIF:"
  );
  renderFixturePair(
    "suite29FixturesGrid",
    "fixtures/v29_vrf_session_dlmm_stake_crank/vulnerable_v29_vault",
    data.v29_multi_file_fixtures.vulnerable_v29_vault,
    "SG-V29-001..005",
    "Preserved v2.9 On-Chain VRF callback pin/commit-reveal/replay bypass, ephemeral session-key PDA/expiry/scope/spend-cap bypass, Meteora DLMM BinArray PDA/BTreeSet dedup/active-bin/u128 bypass, native StakeAccount program/signer/lockup/commission bypass, & permissionless keeper/crank cooldown/lock/cap/solvency bypass; real GNU patch -p1 cuts 5 -> 0. Patch:",
    "fixtures/v29_vrf_session_dlmm_stake_crank/safe_v29_vault",
    data.v29_multi_file_fixtures.safe_v29_vault,
    "Preserved hardened EXPECTED_VRF_PROGRAM_ID + reveal_slot > commit_slot + !vrf_request_consumed, expected_session_token_pda + session_valid_until + max_session_cap, BTreeSet seen_bin_arrays + active_bin_id bounds, NATIVE_STAKE_PROGRAM_ID + lockup/custodian, & !crank_epoch_executed + MIN_PROTOCOL_SOLVENCY_FLOOR. SARIF:"
  );
  renderFixturePair(
    "suite28FixturesGrid",
    "fixtures/v28_passkey_multisig_airdrop_curve_zk/vulnerable_v28_vault",
    data.v28_multi_file_fixtures.vulnerable_v28_vault,
    "SG-V28-001..005",
    "Preserved v2.8 SIMD-0075 Secp256r1 passkey precompile/low-S/rp_id_hash/nonce bypass, Squads v4 multisig BTreeSet dedup/threshold/stale-batch bypass, SPL Merkle Distributor bitmap/domain-sep/clawback bypass, bonding-curve graduation u128 k-invariant & LP migration authority bypass, & Light-Protocol ZK-Compression Groth16/nullifier bypass; real GNU patch -p1 cuts 5 -> 0. Patch:",
    "fixtures/v28_passkey_multisig_airdrop_curve_zk/safe_v28_vault",
    data.v28_multi_file_fixtures.safe_v28_vault,
    "Preserved hardened SECP256R1_PROGRAM_ID + sig_s_low_canonical + rp_id_hash + challenge_nonce, BTreeSet seen_multisig_members + multisig_threshold + stale_transaction_index, !claim_status_claimed + MERKLE_CLAIM_LEAF_PREFIX + clawback_start_ts, !curve_graduated + u128 new_k >= prev_k + lp_mint_burned, & LIGHT_SYSTEM_PROGRAM_ID + verify_groth16_validity_proof + nullifier_queue_inserted. SARIF:"
  );
  renderFixturePair(
    "suite27FixturesGrid",
    "fixtures/v27_t22_guards_lending_gov_clmm_pnft/vulnerable_v27_vault",
    data.v27_multi_file_fixtures.vulnerable_v27_vault,
    "SG-V27-001..005",
    "Preserved v2.7 Token-2022 CpiGuard & RequiredMemoTransfers bypass, Lending liquidation-bonus/close-factor & bad-debt rounding drain, SPL-Governance flash-vote snapshot & quorum bypass, CLMM tick-array crossing alignment & fee_growth underflow, & Metaplex pNFT/Core RuleSet royalty bypass; real GNU patch -p1 cuts 5 -> 0. Patch:",
    "fixtures/v27_t22_guards_lending_gov_clmm_pnft/safe_v27_vault",
    data.v27_multi_file_fixtures.safe_v27_vault,
    "Preserved hardened cpi_guard_locked + require_incoming_transfer_memos + spl_memo::ID, MAX_LIQ_BONUS_BPS + MAX_CLOSE_FACTOR_BPS + bad_debt_reserve_floor + u128 div_ceil, proposal_snapshot_slot + MIN_QUORUM_BPS, TICK_ARRAY_SIZE * tick_spacing + wrapping_sub, & MPL_TOKEN_AUTH_RULES_ID + TokenState::Unlocked. SARIF:"
  );
  renderFixturePair(
    "suite26FixturesGrid",
    "fixtures/v26_hooks_cnft_nonce_and_pool/vulnerable_v26_vault",
    data.v26_multi_file_fixtures.vulnerable_v26_vault,
    "SG-V26-001..005",
    "Preserved v2.6 Token-2022 Transfer-Hook Confidential CPI reentrancy & ExtraAccountMetaList PDA spoof, Bubblegum cNFT Merkle-proof missing root/depth/tree-delegate validation, Durable Nonce authority retention & ix-0 ordering hijack, remaining_accounts slice dedup & owner check, & Stake-Pool dust zero-share rounding; real patch -p1 cuts 5 -> 0. Patch:",
    "fixtures/v26_hooks_cnft_nonce_and_pool/safe_v26_vault",
    data.v26_multi_file_fixtures.safe_v26_vault,
    "Preserved hardened !hook_reentrancy_locked + ExtraAccountMetaList PDA, expected_merkle_root + MAX_TREE_DEPTH, nonce_ix_index == 0 + revoked authority, BTreeSet seen_remaining_keys, & u128 VIRTUAL_POOL_SHARES. SARIF:"
  );
  renderFixturePair(
    "suite25FixturesGrid",
    "fixtures/v25_bpf_alt_oracle_and_mev/vulnerable_v25_vault",
    data.v25_multi_file_fixtures.vulnerable_v25_vault,
    "SG-V25-001..005",
    "Preserved v2.5 BPF Loader v3 ProgramData authority retention & CPI substitution, ALT untrusted authority & stale-index swap, oracle negative-exponent overflow & conf/price ratio, DEX zero min_amount_out / deadline / Jito tip sandwich, & Bytemuck zero-copy PDA realloc truncation; real GNU patch -p1 cuts 5 -> 0. Patch:",
    "fixtures/v25_bpf_alt_oracle_and_mev/safe_v25_vault",
    data.v25_multi_file_fixtures.safe_v25_vault,
    "Preserved hardened executable + LOADER_V3_ID + immutable authority, frozen/active ALT + expected_cpi_account pin, MIN_ORACLE_EXPO + checked_pow + conf/price + staleness, min_amount_out > 0 + deadline_ts + MAX_JITO_TIP_LAMPORTS, & MAX_ZERO_COPY_BYTES + 8B alignment + Rent top-up. SARIF:"
  );
  renderFixturePair(
    "suite24FixturesGrid",
    "fixtures/v24_token2022_deep_triage/vulnerable_v24_vault",
    data.v24_multi_file_fixtures.vulnerable_v24_vault,
    "SG-V24-001..005",
    "Preserved v2.4 Transfer-Hook signer propagation & ExtraAccountMetaList PDA spoof, PermanentDelegate / DefaultAccountState gov drain, ScaledUiAmount dust truncation, retained MintClose/Freeze auth, & raw TLV desync; real patch -p1 cuts 5 -> 0. Patch:",
    "fixtures/v24_token2022_deep_triage/safe_v24_vault",
    data.v24_multi_file_fixtures.safe_v24_vault,
    "Preserved hardened get_extra_account_metas_address + verify_meta_signer_flags, allowlist + multisig + timelock, u128 ceil + min_dust_amount, None CloseMint/FreezeAccount revoke, & try_calculate_account_len + get_extension::<T>(). SARIF:"
  );
  renderFixturePair(
    "suite23FixturesGrid",
    "fixtures/v23_alt_return_data_nonce_and_transfer_hook/vulnerable_v23_vault",
    data.v23_multi_file_fixtures.vulnerable_v23_vault,
    "SG-V23-001..005",
    "Preserved v2.3 CPI return-data program_id spoof, mutable/deactivating ALT, durable nonce ordering, Transfer-Hook reentrancy, & shared init_if_needed revival. Patch:",
    "fixtures/v23_alt_return_data_nonce_and_transfer_hook/safe_v23_vault",
    data.v23_multi_file_fixtures.safe_v23_vault,
    "Preserved hardened ret_pid pin, frozen ALT authority, ix-0 nonce guard, reentrancy_guard, & !is_closed check. SARIF:"
  );
  renderFixturePair(
    "suite22FixturesGrid",
    "fixtures/v22_flashloan_ix_introspection_and_realloc/vulnerable_v22_vault",
    data.v22_multi_file_fixtures.vulnerable_v22_vault,
    "SG-V22-001..005",
    "Preserved v2.2 checked sysvar::instructions stack-height, flash-loan balance invariant, lamport Rent floor, unbounded realloc/Vec DoS, & clock vesting guards. Patch:",
    "fixtures/v22_flashloan_ix_introspection_and_realloc/safe_v22_vault",
    data.v22_multi_file_fixtures.safe_v22_vault,
    "Preserved hardened get_stack_height() + load_current_index_checked, flash-loan post-balance check, Rent::minimum_balance, MAX_ENTRIES cap, & checked vesting. SARIF:"
  );
  renderFixturePair(
    "suite21FixturesGrid",
    "fixtures/v21_post_cpi_perm_delegate_remaining_accounts/vulnerable_v21_vault",
    data.v21_multi_file_fixtures.vulnerable_v21_vault,
    "SG-V21-001..005",
    "Preserved v2.1 post-CPI reload, Token-2022 PermanentDelegate/TransferFeeConfig mint, remaining_accounts escalation, closure revival, & oracle conf/price ratio guards. Patch:",
    "fixtures/v21_post_cpi_perm_delegate_remaining_accounts/safe_v21_vault",
    data.v21_multi_file_fixtures.safe_v21_vault,
    "Preserved hardened .reload()?, T22 mint checks, remaining_accounts guards, wipe/assign/resize(0), & conf/slot bounds. SARIF:"
  );
  renderFixturePair(
    "suite20FixturesGrid",
    "fixtures/v20_token2022_hook_pda_alt_sysvar/vulnerable_v20_vault",
    data.v20_multi_file_fixtures.vulnerable_v20_vault,
    "SG-V20-001..005",
    "Preserved v2.0 Token-2022 transfer-hook/CT, cross-ix PDA seed collision, Versioned ALT authority, & Sysvar Instructions guards. Patch:",
    "fixtures/v20_token2022_hook_pda_alt_sysvar/safe_v20_vault",
    data.v20_multi_file_fixtures.safe_v20_vault,
    "Preserved hardened ExtraAccountMetaList PDA, auditor_elgamal_pubkey, unique PDA domains, pinned ALT authority, & stack-height checks. SARIF:"
  );
  renderFixturePair(
    "suite19FixturesGrid",
    "fixtures/v19_cpi_taint_and_anchor_v031/vulnerable_cpi_anchor_v031_vault",
    data.v19_multi_file_fixtures.vulnerable_cpi_anchor_v031_vault,
    "SG-V19-001..005",
    "Preserved v1.9 cross-file CPI taint (depth <= 6), AccountLoader auth, InterfaceAccount program/auth, non-canonical invoke_signed bump, & post-CPI reload. Patch:",
    "fixtures/v19_cpi_taint_and_anchor_v031/safe_cpi_anchor_v031_vault",
    data.v19_multi_file_fixtures.safe_cpi_anchor_v031_vault,
    "Preserved hardened cross-file CPI guards, has_one = authority AccountLoader, Interface<TokenInterface>, canonical bump, & .reload()?. SARIF:"
  );
  renderFixturePair(
    "suite18FixturesGrid",
    "fixtures/v18_token2022_extensions_and_realloc/vulnerable_t22_ext_vault",
    data.v18_multi_file_fixtures.vulnerable_t22_ext_vault,
    "SG-V18-001..005",
    "Preserved v1.8 Token-2022 PermanentDelegate/Frozen, TransferFeeConfig, MintCloseAuthority/ConfidentialTransfer, TransferHook, & AccountInfo::resize() detections. Patch:",
    "fixtures/v18_token2022_extensions_and_realloc/safe_t22_ext_vault",
    data.v18_multi_file_fixtures.safe_t22_ext_vault,
    "Preserved hardened Token-2022 extension rejection, post-fee balance delta reload, transferring flag check, & resize() rent/bounds enforcement. SARIF:"
  );
  renderFixturePair(
    "suite17FixturesGrid",
    "fixtures/v17_remaining_accounts_cpi_graph/vulnerable_remaining_cpi_vault",
    data.v17_multi_file_fixtures.vulnerable_remaining_cpi_vault,
    "SG-V17-001..005",
    "Preserved v1.7 unvalidated remaining_accounts, mutable aliasing, arbitrary CPI target, 2-hop transitive signer escalation, & unverified Transfer-Hook metas. SARIF:",
    "fixtures/v17_remaining_accounts_cpi_graph/safe_remaining_cpi_vault",
    data.v17_multi_file_fixtures.safe_remaining_cpi_vault,
    "Preserved hardened guards/account_guards.rs + canonical [b\"extra-account-metas\", mint.key()] PDA seeds. SARIF:"
  );
  renderFixturePair(
    "suite16FixturesGrid",
    "fixtures/v16_defi_oracle_flashloan/vulnerable_defi_vault",
    data.v16_multi_file_fixtures.vulnerable_defi_vault,
    "SG-V16-001..005",
    "Preserved v1.6 DeFi oracle staleness/conf, flash-loan sibling ordering, CEI post-CPI mutation, AMM spot/slippage, & PDA bump canonicalization. SARIF:",
    "fixtures/v16_defi_oracle_flashloan/safe_defi_vault",
    data.v16_multi_file_fixtures.safe_defi_vault,
    "Preserved hardened Pyth checks, repay_idx > current_idx, CEI lock, min_amount_out > 0 + TWAP, & stored canonical bump. SARIF:"
  );
  renderFixturePair(
    "suite15FixturesGrid",
    "fixtures/v15_idl_token2022/vulnerable_idl_t22_vault",
    data.v15_multi_file_fixtures.vulnerable_idl_t22_vault,
    "SG-V15-001..005",
    "Preserved v1.5 Anchor IDL vs Rust #[derive(Accounts)] parity, writable remaining_accounts, Token-2022 mint extensions, close revival, & sysvar::instructions. SARIF:",
    "fixtures/v15_idl_token2022/safe_idl_t22_vault",
    data.v15_multi_file_fixtures.safe_idl_t22_vault,
    "Preserved hardened IDL parity, readonly CPI guards, explicit T22 extension rejection, CLOSED_ACCOUNT_DISCRIMINATOR wipe, & load_instruction_at_checked. SARIF:"
  );
  renderFixturePair(
    "interprocFixturesGrid",
    "fixtures/interprocedural/vulnerable_cross_file_vault",
    data.interprocedural_multi_file_fixtures.vulnerable_cross_file_vault,
    "SG-V14-001..006",
    "Preserved v1.4 2-hop cross-file CPI taint across entry.rs -> cpi_dispatch.rs -> pinocchio_ledger.rs. SARIF:",
    "fixtures/interprocedural/safe_validated_wrapper_vault",
    data.interprocedural_multi_file_fixtures.safe_validated_wrapper_vault,
    "Preserved guards/validators.rs cross-file sanitizer helpers (assert_trusted_router, assert_admin_signer, .reload()?). SARIF:"
  );
}

function wireV36PatchInspector(data) {
  const select = document.getElementById("v36PatchPresetSelect");
  const btnDiff = document.getElementById("btnPatchModeDiff");
  const btnFixes = document.getElementById("btnPatchModeFixes");
  const badge = document.getElementById("v36PatchMetaBadge");
  const pre = document.getElementById("v36PatchCode");

  const samples = data.v36_patch_inspector_samples;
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
    ["suite36_regression", btnRegress],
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
    const badgeCls = item.rule.startsWith("SG-V36")
      ? "badge ok"
      : item.rule.startsWith("SG-V3") || item.rule.startsWith("SG-V2") || item.rule.startsWith("SG-V19") || item.rule.startsWith("SG-V18") || item.rule.startsWith("SG-V17") || item.rule.startsWith("SG-V16") || item.rule.startsWith("SG-V15") || item.rule.startsWith("SG-V14")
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
  const suiteBtns = [
    ["SUITE36", "SG-V36-", document.getElementById("btnSuite36Only"), "chip-active-v14"],
    ["SUITE35", "SG-V35-", document.getElementById("btnSuite35Only"), "chip-active-v14"],
    ["SUITE34", "SG-V34-", document.getElementById("btnSuite34Only"), "chip-active-v14"],
    ["SUITE33", "SG-V33-", document.getElementById("btnSuite33Only"), "chip-active-v14"],
    ["SUITE32", "SG-V32-", document.getElementById("btnSuite32Only"), "chip-active-v14"],
    ["SUITE31", "SG-V31-", document.getElementById("btnSuite31Only"), "chip-active-v14"],
    ["SUITE30", "SG-V30-", document.getElementById("btnSuite30Only"), "chip-active-v14"],
    ["SUITE29", "SG-V29-", document.getElementById("btnSuite29Only"), "chip-active-v14"],
    ["SUITE28", "SG-V28-", document.getElementById("btnSuite28Only"), "chip-active-v14"],
    ["SUITE27", "SG-V27-", document.getElementById("btnSuite27Only"), "chip-active-v14"],
    ["SUITE26", "SG-V26-", document.getElementById("btnSuite26Only"), "chip-active-v14"],
    ["SUITE25", "SG-V25-", document.getElementById("btnSuite25Only"), "chip-active-v14"],
    ["SUITE24", "SG-V24-", document.getElementById("btnSuite24Only"), "chip-active-v14"],
    ["SUITE23", "SG-V23-", document.getElementById("btnSuite23Only"), "chip-active-v14"],
    ["SUITE22", "SG-V22-", document.getElementById("btnSuite22Only"), "chip-active-v14"],
    ["SUITE21", "SG-V21-", document.getElementById("btnSuite21Only"), "chip-active-v14"],
    ["SUITE20", "SG-V20-", document.getElementById("btnSuite20Only"), "chip-active-v14"],
    ["SUITE19", "SG-V19-", document.getElementById("btnSuite19Only"), "chip-active-v14"],
    ["SUITE18", "SG-V18-", document.getElementById("btnSuite18Only"), "chip-active-v14"],
    ["SUITE17", "SG-V17-", document.getElementById("btnSuite17Only"), "chip-active-v14"],
    ["SUITE16", "SG-V16-", document.getElementById("btnSuite16Only"), "chip-active-v14"],
    ["SUITE15", "SG-V15-", document.getElementById("btnSuite15Only"), "chip-active-v14"],
    ["SUITE14", "SG-V14-", document.getElementById("btnSuite14Only"), "chip-active-v14"],
    ["SUITE13", "SG-V13-", document.getElementById("btnSuite13Only"), "chip-active"],
  ];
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

    const activePair = suiteBtns.find(([m]) => m === suiteFilterMode);
    const filtered = data.rules.filter((r) => {
      if (activePair && !r.id.startsWith(activePair[1])) {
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
      const mVer = /^SG-V(\d+)-/.exec(r.id);
      if (mVer) {
        const verNum = Number(mVer[1]);
        const verTag = "v" + Math.floor(verNum / 10) + "." + (verNum % 10);
        const cls = verNum === 36 ? "badge ok" : verNum === 13 ? "badge suite13" : "badge suite14";
        tdId.appendChild(document.createTextNode(" "));
        tdId.appendChild(el("span", cls, verTag));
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
    for (const [m, , btn, activeCls] of suiteBtns) {
      btn.classList.toggle(activeCls, suiteFilterMode === m);
    }
    render();
  }

  searchInput.addEventListener("input", render);
  sevSelect.addEventListener("change", render);
  catSelect.addEventListener("change", render);
  for (const [m, , btn] of suiteBtns) {
    btn.addEventListener("click", () => setSuiteFilter(m));
  }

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
    ["v3.6", document.getElementById("attestFilterV36")],
    ["v3.5", document.getElementById("attestFilterV35")],
    ["v3.4", document.getElementById("attestFilterV34")],
    ["v3.3", document.getElementById("attestFilterV33")],
    ["v3.2", document.getElementById("attestFilterV32")],
    ["v3.1", document.getElementById("attestFilterV31")],
    ["v3.0", document.getElementById("attestFilterV30")],
    ["v2.9", document.getElementById("attestFilterV29")],
    ["v2.8", document.getElementById("attestFilterV28")],
    ["v2.7", document.getElementById("attestFilterV27")],
    ["v2.6", document.getElementById("attestFilterV26")],
    ["v2.5", document.getElementById("attestFilterV25")],
    ["v2.4", document.getElementById("attestFilterV24")],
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
    const resp = await fetch("./data/v36_benchmark_and_vectors.json", { cache: "no-store" });
    if (!resp.ok) {
      throw new Error("HTTP " + resp.status + " loading telemetry JSON");
    }
    DATA = await resp.json();

    renderKpis(DATA);
    renderV35VsV36Chart(DATA);
    renderFixesAndHunksChart(DATA);
    renderRepoTable(DATA);
    renderSealevelMatrix(DATA);
    renderMultiFileFixtures(DATA);
    wireV36PatchInspector(DATA);
    wireSarifDiffInspector(DATA);
    wireSarifLspInspector(DATA);
    wireDiffLab(DATA);
    wireRuleCatalog(DATA);
    wireAttestationLab(DATA);

    statusText.textContent =
      "Loaded SolGuard v" + DATA.version + " telemetry (" + DATA.rules.length + " rules / " + DATA.analyzer_suites
      + " suites, " + DATA.repositories.length + " OSS repos, " + DATA.corpus_totals.total_prod_sarif_fixes
      + " SARIF fixes / " + DATA.corpus_totals.total_prod_patch_hunks + " hunks 6/6 PASS + Suites 19-36 5 -> 0, "
      + DATA.attestation_presets.length + " pinned 140B SGATTEST presets) -- 0 external calls.";
    document.body.dataset.workbenchReady = "true";
  } catch (err) {
    statusBar.classList.add("error");
    statusText.textContent = "Workbench failed to initialize: " + (err instanceof Error ? err.message : String(err));
    document.body.dataset.workbenchReady = "error";
  }
}

void bootstrap();
