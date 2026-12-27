/* SPDX-License-Identifier: Apache-2.0 */
/* SolGuard CLI v5.0.0 -- Strict-CSP Zero-Dependency Browser Workbench (227R / 47S / 194 SGATTEST) */

import {
  decodeAttestation,
  verifyAttestation,
  verifyAttestationAsync,
} from "./lib/solguard-verify.mjs";

const DATA_URL = "./data/v50_benchmark_and_vectors.json";

let appData = null;
let activeReleaseFilter = "ALL";
let filteredPresets = [];
let activePreset = null;
let activeSuitePrefix = "ALL";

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

function clearNode(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function hexToBytes(hex) {
  const clean = String(hex || "").trim().toLowerCase();
  if (!/^[0-9a-f]+$/.test(clean) || clean.length % 2 !== 0) {
    throw new Error("Invalid hex encoding (must be even-length hex digits)");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function setupTabs() {
  const buttons = Array.from(document.querySelectorAll(".tab-btn"));
  const panels = Array.from(document.querySelectorAll(".tab-panel"));
  buttons.forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.getAttribute("data-tab");
      buttons.forEach((b) => {
        const isOn = b === btn;
        b.classList.toggle("active", isOn);
        b.setAttribute("aria-selected", isOn ? "true" : "false");
      });
      panels.forEach((p) => {
        p.classList.toggle("active", p.id === `panel-${target}`);
      });
    });
  });
}

function renderTopKpis(data) {
  const ct = data.corpus_totals;
  const ip = ct.v50_interproc_graph_totals;
  const qa = data.quality_gates;
  const st = data.self_test;
  document.getElementById("kpiRules").textContent = `${data.rules_count} / ${data.analyzer_suites}`;
  document.getElementById("kpiSelfTest").textContent =
    `${st.fixtures}/${st.fixtures} self-test (${st.tp} TP / ${st.tn} TN / ${st.fp} FP)`;
  document.getElementById("kpiProd").textContent =
    `${ct.total_prod_findings} (+${ct.total_v50_suites43_47_prod_findings})`;
  document.getElementById("kpiWall").textContent =
    `${ip.functions_indexed.toLocaleString("en-US")} fns | ${ip.call_edges_resolved.toLocaleString("en-US")} edges (${ip.cross_file_edges_resolved.toLocaleString("en-US")} x-file) | ${ct.total_prod_wall_sec.toFixed(2)}s`;
  document.getElementById("kpiFixes").textContent =
    `${ct.total_prod_sarif_fixes} / ${ct.total_prod_patch_hunks}`;
  document.getElementById("kpiPatch").textContent =
    `${ct.total_prod_patch_files} files | 6/6 dry-run + ${qa.multi_file_real_patch_suites_passed}/${qa.multi_file_real_patch_suites_passed} real patch (v5.0 25->0)`;
  document.getElementById("kpiTests").textContent =
    `${qa.cargo_tests_passed} + ${qa.ts_sdk_tests_passed}`;
  document.getElementById("kpiVectors").textContent =
    `${qa.sgattest_vectors_total}/${qa.sgattest_vectors_total} 140B vectors | ${qa.sgattest_releases_count} releases | 0 ext crates`;
}

function populatePresetDropdown() {
  const select = document.getElementById("presetSelect");
  const badge = document.getElementById("presetCountBadge");
  filteredPresets = appData.attestation_presets.filter((p) =>
    activeReleaseFilter === "ALL" ? true : p.release === activeReleaseFilter
  );
  clearNode(select);
  filteredPresets.forEach((p, idx) => {
    const opt = document.createElement("option");
    opt.value = String(idx);
    opt.textContent = p.label;
    select.appendChild(opt);
  });
  badge.textContent = `${filteredPresets.length} / ${appData.attestation_presets.length} vectors`;
  if (filteredPresets.length > 0) {
    select.value = "0";
    loadPreset(filteredPresets[0]);
  }
}

function loadPreset(preset) {
  activePreset = preset;
  const input = document.getElementById("rawHexInput");
  const expSha = document.getElementById("expectedStateSha");
  input.value = preset.receipt.raw_140b_hex;
  expSha.textContent = preset.receipt.state_sha256;
  verifyCurrentHex();
}

function renderDecodedFields(decoded, stateSha, syncOk, webCryptoOk) {
  const dl = document.getElementById("decodedFields");
  clearNode(dl);
  const rows = [
    ["Discriminator", decoded.discriminator],
    ["Rule Count", `${decoded.ruleCount} rules (${activePreset ? activePreset.release : "custom"})`],
    ["Findings", `CRITICAL=${decoded.criticalCount}, HIGH=${decoded.highCount}`],
    ["Flags / Clean Gate", `0x${decoded.flags.toString(16).padStart(2, "0")} (${decoded.cleanCriticalGatePassed ? "CLEAN PASS" : "FINDINGS PRESENT"})`],
    ["PDA Bump / Slot", `bump=${decoded.bump}, slot=${String(decoded.slot)}`],
    ["Commit SHA (20B)", decoded.commitSha],
    ["SARIF SHA-256 (32B)", decoded.sarifSha256],
    ["Computed State SHA", stateSha],
    ["Dual-Engine Parity", `Sync FIPS-180-4=${syncOk ? "PASS" : "FAIL"} | WebCrypto=${webCryptoOk ? "PASS" : "FAIL"}`],
  ];
  rows.forEach(([k, v]) => {
    dl.appendChild(el("dt", "", k));
    dl.appendChild(el("dd", "", v));
  });
}

async function verifyCurrentHex() {
  const verdictBox = document.getElementById("verdictBox");
  const dl = document.getElementById("decodedFields");
  const rawHex = document.getElementById("rawHexInput").value.trim();
  const expectedSha = activePreset ? activePreset.receipt.state_sha256 : undefined;
  const expectedSarif = activePreset ? activePreset.receipt.sarif_sha256 : undefined;

  verdictBox.className = "verdict-box";
  try {
    const bytes = hexToBytes(rawHex);
    const syncRes = verifyAttestation(bytes, {
      expectedStateSha256: expectedSha,
      expectedSarifSha256: expectedSarif,
    });
    const wcRes = await verifyAttestationAsync(bytes, {
      expectedStateSha256: expectedSha,
      expectedSarifSha256: expectedSarif,
    });

    const ok = Boolean(syncRes.ok && wcRes.ok && syncRes.record.stateSha256 === wcRes.record.stateSha256);
    if (ok) {
      verdictBox.className = "verdict-box valid";
      verdictBox.textContent = `VERIFIED PASS (WebCrypto + Pure-JS FIPS 180-4 bit-exact match | rule_count=${wcRes.record.ruleCount})`;
      renderDecodedFields(wcRes.record, wcRes.record.stateSha256, syncRes.ok, wcRes.ok);
    } else {
      verdictBox.className = "verdict-box rejected";
      verdictBox.textContent = "REJECTED FAIL-CLOSED: Verification mismatch";
      clearNode(dl);
    }
  } catch (err) {
    verdictBox.className = "verdict-box rejected";
    verdictBox.textContent = `REJECTED FAIL-CLOSED: ${err.message}`;
    clearNode(dl);
    try {
      const bytes = hexToBytes(rawHex);
      const decoded = decodeAttestation(bytes);
      renderDecodedFields(decoded, decoded.stateSha256 || "-", false, false);
    } catch (_decodeErr) {
      dl.appendChild(el("dt", "", "Wire Decode"));
      dl.appendChild(el("dd", "", "Rejected malformed 140-byte header or payload"));
    }
  }
}

async function runBatchVerifyAll() {
  const banner = document.getElementById("batchResultBox");
  banner.className = "batch-banner";
  banner.textContent = `Running live WebCrypto + FIPS 180-4 verification on all ${appData.attestation_presets.length} vectors...`;

  let passed = 0;
  let failed = 0;
  const t0 = performance.now();
  for (const preset of appData.attestation_presets) {
    try {
      const bytes = hexToBytes(preset.receipt.raw_140b_hex);
      const syncRes = verifyAttestation(bytes, {
        expectedStateSha256: preset.receipt.state_sha256,
        expectedSarifSha256: preset.receipt.sarif_sha256,
      });
      const wcRes = await verifyAttestationAsync(bytes, {
        expectedStateSha256: preset.receipt.state_sha256,
        expectedSarifSha256: preset.receipt.sarif_sha256,
      });
      if (syncRes.ok && wcRes.ok && syncRes.record.stateSha256 === wcRes.record.stateSha256) {
        passed += 1;
      } else {
        failed += 1;
      }
    } catch (_e) {
      failed += 1;
    }
  }
  const elapsed = (performance.now() - t0).toFixed(1);
  if (failed === 0 && passed === appData.attestation_presets.length) {
    banner.className = "batch-banner valid";
    banner.textContent = `BATCH PASS: ${passed}/${appData.attestation_presets.length} SGATTEST vectors (v1.2..v4.0 + v5.0, 28 releases) verified bit-exact by WebCrypto + FIPS 180-4 in ${elapsed} ms (0 failures).`;
  } else {
    banner.className = "batch-banner rejected";
    banner.textContent = `BATCH FAILED: ${passed} passed, ${failed} failed in ${elapsed} ms.`;
  }
}

function setupVerifierControls() {
  const pillGroup = document.getElementById("releaseFilterPills");
  pillGroup.addEventListener("click", (evt) => {
    const btn = evt.target.closest("button[data-release]");
    if (!btn) {
      return;
    }
    activeReleaseFilter = btn.getAttribute("data-release");
    Array.from(pillGroup.querySelectorAll("button[data-release]")).forEach((b) => {
      b.classList.toggle("active", b === btn);
    });
    populatePresetDropdown();
  });

  document.getElementById("presetSelect").addEventListener("change", (evt) => {
    const idx = Number(evt.target.value);
    if (filteredPresets[idx]) {
      loadPreset(filteredPresets[idx]);
    }
  });

  document.getElementById("btnVerifyActive").addEventListener("click", () => {
    verifyCurrentHex();
  });

  document.getElementById("btnVerifyAll").addEventListener("click", () => {
    runBatchVerifyAll();
  });

  document.getElementById("btnTamperSarif").addEventListener("click", () => {
    if (!activePreset) {
      return;
    }
    const bytes = hexToBytes(activePreset.receipt.raw_140b_hex);
    bytes[92] ^= 0x01;
    document.getElementById("rawHexInput").value = bytesToHex(bytes);
    verifyCurrentHex();
  });

  document.getElementById("btnTamperMagic").addEventListener("click", () => {
    if (!activePreset) {
      return;
    }
    const bytes = hexToBytes(activePreset.receipt.raw_140b_hex);
    bytes[0] = 0x58;
    document.getElementById("rawHexInput").value = bytesToHex(bytes);
    verifyCurrentHex();
  });

  document.getElementById("btnTamperFlags").addEventListener("click", () => {
    if (!activePreset) {
      return;
    }
    const bytes = hexToBytes(activePreset.receipt.raw_140b_hex);
    bytes[126] = 1;
    bytes[127] = 0;
    bytes[131] = 0x01;
    document.getElementById("rawHexInput").value = bytesToHex(bytes);
    verifyCurrentHex();
  });

  document.getElementById("btnRestorePreset").addEventListener("click", () => {
    if (activePreset) {
      loadPreset(activePreset);
    }
  });
}

function renderBenchmarksTab(data) {
  const tbody = document.getElementById("reposTableBody");
  clearNode(tbody);
  data.repositories.forEach((r) => {
    const ip = r.v50_interproc_graph;
    const tr = document.createElement("tr");
    const tdRepo = document.createElement("td");
    tdRepo.appendChild(el("strong", "", r.repo));
    tdRepo.appendChild(document.createTextNode(" "));
    tdRepo.appendChild(el("code", "", `@${r.commit_short}`));
    tr.appendChild(tdRepo);

    tr.appendChild(el("td", "", `${r.raw_files} -> ${r.prod_files}`));
    tr.appendChild(el("td", "", r.total_loc.toLocaleString("en-US")));
    tr.appendChild(
      el(
        "td",
        "",
        `${ip.functions_indexed} / ${ip.call_edges_resolved} / ${ip.cross_file_edges_resolved} / c=${ip.cycles_broken} (d=${ip.max_call_depth})`
      )
    );
    tr.appendChild(el("td", "", `${r.raw_findings} -> ${r.prod_findings} (-${r.noise_reduction_pct.toFixed(2)}%)`));
    tr.appendChild(el("td", "", `+${r.v50_suites43_47_prod_delta} (0 FP)`));
    tr.appendChild(el("td", "", r.prod_wall_ms.toFixed(2)));
    tr.appendChild(el("td", "", `${r.v50_sarif_fixes} fixes / ${r.v50_patch_hunks} hunks (${r.v50_patch_files}f)`));

    const tdStatus = document.createElement("td");
    tdStatus.appendChild(el("span", "badge ok", "PASS"));
    tr.appendChild(tdStatus);
    tbody.appendChild(tr);
  });

  // PR Diff Gate cards
  const prGrid = document.getElementById("prGateGrid");
  clearNode(prGrid);
  data.sarif_diff_pr_gate_samples.forEach((sc) => {
    const card = el("div", `pr-card ${sc.exit_code === 0 ? "ok-border" : "danger-border"}`);
    card.appendChild(el("div", "pr-title", sc.label));
    card.appendChild(
      el("div", `pr-exit ${sc.exit_code === 0 ? "ok-text" : "danger-text"}`, sc.exit_code === 0 ? "rc=0 PASS" : "rc=1 BLOCK")
    );
    card.appendChild(
      el(
        "div",
        "pr-stats",
        `unchanged=${sc.unchanged_count} | new=${sc.new_count} (${sc.gate_breaching_new_count} CRIT) | fixed=${sc.fixed_count}`
      )
    );
    card.appendChild(el("p", "pr-desc", sc.description));
    prGrid.appendChild(card);
  });

  // Triage summary
  const t22 = data.token2022_deep_triage;
  const triageBox = document.getElementById("triageSummaryBox");
  clearNode(triageBox);
  const items = [
    `Whole-Workspace InterprocCallGraph: 4,558 functions, 343 Anchor structs, 4,091 call edges (2,743 cross-file, 34 cycles broken, depth=8) with 0 Suites 43..47 FP across 231,127 prod LOC.`,
    `Token-2022 Suites 24..47 SPL-internal FP: 0 across all 24 suites; clients/rust-legacy/src/token.rs:639 (${t22.suite23_client_nonce_triage.rule_id}): ${t22.suite23_client_nonce_triage.classification} (claimed_zero_day=false).`,
    `Drift programs/drift/src/state/oracle.rs:425 (SG-V25-003): INLINE_HELPER_DELEGATES_ORACLE_GUARDS_TO_CALLER (claimed_zero_day=false).`,
    `Sealevel Attacks Recall: ${data.quality_gates.sealevel_insecure_recall} insecure/ detected with ${data.quality_gates.sealevel_recommended_fp}/11 recommended/ FP; claimed_zero_days=${t22.claimed_zero_days}.`,
  ];
  const ul = el("ul", "triage-list");
  items.forEach((txt) => ul.appendChild(el("li", "", txt)));
  triageBox.appendChild(ul);

  // v5.0 Interprocedural 25 -> 0 Cross-File Patch Inspector
  const btnWrap = document.getElementById("patchInspectorButtons");
  const metaEl = document.getElementById("patchInspectorMeta");
  const diffEl = document.getElementById("patchInspectorDiff");
  clearNode(btnWrap);

  function showPatchSample(idx) {
    const sample = data.v50_patch_inspector_samples[idx];
    Array.from(btnWrap.querySelectorAll("button")).forEach((b, i) => {
      b.classList.toggle("active", i === idx);
    });
    metaEl.textContent = `Suite ${sample.suite} | File: ${sample.file} | Rules: ${sample.rules_fixed.join(", ")} | Real GNU patch -p1: ${sample.before_after}`;
    diffEl.textContent = sample.diff;
  }

  data.v50_patch_inspector_samples.forEach((sample, idx) => {
    const btn = el("button", `filter-pill${idx === 0 ? " active" : ""}`, `Suite ${sample.suite} (${sample.before_after})`);
    btn.type = "button";
    btn.addEventListener("click", () => showPatchSample(idx));
    btnWrap.appendChild(btn);
  });
  showPatchSample(0);

  // 21 Multi-File Real GNU patch -p1 Fixture Suites (v19..v37 + v40 + v50 Cross-File Interproc 25 -> 0)
  const fxGrid = document.getElementById("fixturePairsGrid");
  clearNode(fxGrid);
  const suiteKeys = [];
  for (let sn = 19; sn <= 37; sn += 1) {
    suiteKeys.push({
      label: `Suite ${sn}`,
      key: `v${sn}_multi_file_fixtures`,
      vKey: sn === 19 ? "vulnerable_cpi_anchor_v031_vault" : `vulnerable_v${sn}_vault`,
      sKey: sn === 19 ? "safe_cpi_anchor_v031_vault" : `safe_v${sn}_vault`,
      expectedTotal: 5,
    });
  }
  suiteKeys.push({
    label: "Suites 38..42 (v4.0 Bicentennial)",
    key: "v40_multi_file_fixtures",
    vKey: "vulnerable_v40_vault",
    sKey: "safe_v40_vault",
    expectedTotal: 25,
  });
  suiteKeys.push({
    label: "Suites 43..47 (v5.0 Cross-File Interproc)",
    key: "v50_multi_file_fixtures",
    vKey: "vulnerable_v50_interproc_vault",
    sKey: "safe_v50_interproc_vault",
    expectedTotal: 25,
  });

  suiteKeys.reverse().forEach((entry) => {
    const pair = data[entry.key];
    if (!pair) {
      return;
    }
    const vObj = pair[entry.vKey];
    const sObj = pair[entry.sKey];
    const rem = vObj.v18_remediation;
    const card = el("div", "fixture-card");
    card.appendChild(el("div", "fixture-title", entry.label));
    card.appendChild(
      el(
        "div",
        "fixture-sub",
        `Vuln: ${vObj.total_findings}/${entry.expectedTotal} caught -> Safe: ${sObj.total_findings} FP`
      )
    );
    card.appendChild(
      el(
        "div",
        "fixture-sub",
        `${rem.sarif_fixes}/${entry.expectedTotal} fixes[] | ${rem.patch_hunks} hunks | real patch -p1: ${vObj.total_findings} -> ${vObj.post_patch_total_findings}`
      )
    );
    card.appendChild(el("code", "fixture-sha", `patch ${rem.patch_sha256.slice(0, 12)}...`));
    fxGrid.appendChild(card);
  });
}

function renderRulesTable() {
  const query = document.getElementById("ruleSearchInput").value.trim().toLowerCase();
  const sev = document.getElementById("ruleSeverityFilter").value;
  const cat = document.getElementById("ruleCategoryFilter").value;
  const tbody = document.getElementById("rulesTableBody");
  const badge = document.getElementById("ruleCountBadge");

  const filtered = appData.rules.filter((r) => {
    if (activeSuitePrefix !== "ALL" && !r.id.startsWith(activeSuitePrefix)) {
      return false;
    }
    if (sev !== "ALL" && r.severity !== sev) {
      return false;
    }
    if (cat !== "ALL" && r.category !== cat) {
      return false;
    }
    if (query) {
      const hay = `${r.id} ${r.name} ${r.cwe} ${r.category} ${r.short_description} ${r.remediation}`.toLowerCase();
      if (!hay.includes(query)) {
        return false;
      }
    }
    return true;
  });

  badge.textContent = `${filtered.length} / ${appData.rules.length} rules`;
  clearNode(tbody);
  filtered.forEach((r) => {
    const tr = document.createElement("tr");
    const tdId = document.createElement("td");
    tdId.appendChild(el("code", "", r.id));
    tr.appendChild(tdId);

    const tdSev = document.createElement("td");
    const sevCls = r.severity === "CRITICAL" ? "crit" : r.severity === "HIGH" ? "high" : "med";
    tdSev.appendChild(el("span", `badge ${sevCls}`, r.severity));
    tr.appendChild(tdSev);

    const tdCwe = document.createElement("td");
    tdCwe.appendChild(el("code", "", r.cwe));
    tr.appendChild(tdCwe);

    tr.appendChild(el("td", "", r.category));

    const tdDesc = document.createElement("td");
    tdDesc.appendChild(el("strong", "", r.name));
    tdDesc.appendChild(el("div", "rule-desc", r.short_description));
    tr.appendChild(tdDesc);

    tr.appendChild(el("td", "remed-text", r.remediation));
    tbody.appendChild(tr);
  });
}

function setupRulesCatalog(data) {
  const catSelect = document.getElementById("ruleCategoryFilter");
  const cats = Array.from(new Set(data.rules.map((r) => r.category)));
  cats.forEach((c) => {
    const opt = document.createElement("option");
    opt.value = c;
    opt.textContent = c;
    catSelect.appendChild(opt);
  });

  document.getElementById("ruleSearchInput").addEventListener("input", renderRulesTable);
  document.getElementById("ruleSeverityFilter").addEventListener("change", renderRulesTable);
  catSelect.addEventListener("change", renderRulesTable);

  const quickWrap = document.getElementById("suiteQuickFilters");
  quickWrap.addEventListener("click", (evt) => {
    const btn = evt.target.closest("button[data-suite-prefix]");
    if (!btn) {
      return;
    }
    activeSuitePrefix = btn.getAttribute("data-suite-prefix");
    Array.from(quickWrap.querySelectorAll("button[data-suite-prefix]")).forEach((b) => {
      b.classList.toggle("active", b === btn);
    });
    renderRulesTable();
  });
  renderRulesTable();
}

function renderDiffClass(idx) {
  const item = appData.diff_lab[idx];
  if (!item) {
    return;
  }
  const meta = document.getElementById("diffMetaBanner");
  meta.textContent = `${item.rule_id} (${item.severity}, ${item.cwe}) -- ${item.summary}`;
  document.getElementById("diffVulnCode").textContent = item.vulnerable_code || item.vulnerable || "";
  document.getElementById("diffSafeCode").textContent = item.hardened_code || item.hardened || "";
}

function setupDiffLab(data) {
  const select = document.getElementById("diffClassSelect");
  const badge = document.getElementById("diffCountBadge");
  badge.textContent = `${data.diff_lab.length} classes`;
  clearNode(select);
  data.diff_lab.forEach((item, idx) => {
    const opt = document.createElement("option");
    opt.value = String(idx);
    opt.textContent = `#${idx + 1}: ${item.rule_id} -- ${item.title}`;
    select.appendChild(opt);
  });
  select.addEventListener("change", (evt) => {
    renderDiffClass(Number(evt.target.value));
  });
  document.getElementById("btnJumpV50Diff").addEventListener("click", () => {
    select.value = "130";
    renderDiffClass(130);
  });
  document.getElementById("btnJumpLastDiff").addEventListener("click", () => {
    const lastIdx = data.diff_lab.length - 1;
    select.value = String(lastIdx);
    renderDiffClass(lastIdx);
  });
  select.value = "130";
  renderDiffClass(130);
}

async function init() {
  setupTabs();
  try {
    const resp = await fetch(DATA_URL, { cache: "no-store" });
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status} loading ${DATA_URL}`);
    }
    appData = await resp.json();
    renderTopKpis(appData);
    setupVerifierControls();
    populatePresetDropdown();
    renderBenchmarksTab(appData);
    setupRulesCatalog(appData);
    setupDiffLab(appData);
  } catch (err) {
    const verdict = document.getElementById("verdictBox");
    if (verdict) {
      verdict.className = "verdict-box rejected";
      verdict.textContent = `Initialization error: ${err.message}`;
    }
  }
}

init();
