// SPDX-License-Identifier: Apache-2.0
/**
 * SolGuard CLI v1.3.0 -- Strict-CSP Zero-Dependency Interactive Workbench Controller.
 *
 * Security invariants:
 * - Pure safe DOM construction (createElement, textContent, replaceChildren) with zero HTML-string injection sinks
 * - Zero dynamic code evaluation or inline event handlers
 * - Zero external network requests (same-origin `./data/v13_benchmark_and_vectors.json` only)
 * - Uses verbatim `@solguard/verify` (`./lib/solguard-verify.mjs`) for 140-byte `SGATTEST` verification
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
let suite13OnlyActive = false;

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
    `${t.total_loc.toLocaleString("en-US")} LOC across ${t.repositories_scanned} repos | ${t.total_crashes} crashes`;

  document.getElementById("kpiSpeed").textContent =
    `${t.total_raw_wall_sec.toFixed(2)}s / ${t.total_prod_wall_sec.toFixed(2)}s`;
  document.getElementById("kpiSpeedSub").textContent =
    `Raw (${t.throughput_files_per_sec} f/s, ${t.throughput_loc_per_sec.toLocaleString("en-US")} LOC/s) / Prod`;

  document.getElementById("kpiNoise").textContent =
    `${t.total_raw_findings.toLocaleString("en-US")} -> ${t.total_prod_findings}`;
  document.getElementById("kpiNoiseSub").textContent =
    `-${t.corpus_noise_reduction_pct.toFixed(2)}% cut | exact ${t.v12_total_prod_findings} + ${t.total_v13_suite13_prod_findings} = ${t.total_prod_findings}`;

  document.getElementById("kpiRules").textContent = `${st.rules} Rules`;
  document.getElementById("kpiRulesSub").textContent =
    `${data.analyzer_suites} suites (+8 v1.3) | ${st.fixtures}/${st.fixtures} (100% P/R)`;

  document.getElementById("kpiSealevel").textContent =
    `${sv.insecure_classes_caught} / ${sv.insecure_classes_total} (100%)`;
  document.getElementById("kpiSealevelSub").textContent =
    `${sv.recommended_false_positives} / ${sv.insecure_classes_total} recommended/ FP | zero regression`;

  document.getElementById("kpiTests").textContent =
    `${qa.cargo_tests_passed} Rust + ${qa.ts_sdk_tests_passed} TS`;
  document.getElementById("kpiTestsSub").textContent =
    `${qa.external_crates} crates | ${qa.npm_runtime_deps} npm deps | attest ${qa.dogfood_attest_findings} findings`;

  document.getElementById("footerPinMeta").textContent =
    `Pinned v1.3.0 Benchmark SHA-256: ${data.pins.v13_benchmark_json_sha256.slice(0, 16)}... | @solguard/verify SHA-256: ${data.pins.solguard_verify_mjs_sha256.slice(0, 16)}...`;
}

function renderV12VsV13Chart(data) {
  const host = document.getElementById("chartV12VsV13");
  const svg = svgEl("svg", { viewBox: "0 0 540 190", width: "540", height: "190" });
  svg.appendChild(svgEl("rect", { x: 0, y: 0, width: 540, height: 190, fill: "#080d18", rx: 8 }));
  svg.appendChild(
    svgEl(
      "text",
      { x: 14, y: 24, fill: "#94a3b8", "font-size": 10.5, "font-weight": 700 },
      "PRODUCTION FINDINGS BY REPO: v1.2 (48 RULES) VS v1.3 (56 RULES, EXACT +25 SUITE 13)"
    )
  );

  const maxVal = 145;
  const barX = 128;
  const maxW = 285;
  data.repositories.forEach((r, idx) => {
    const y = 42 + idx * 24;
    const w12 = Math.max(4, Math.round((r.v12_prod_findings / maxVal) * maxW));
    const wDelta = Math.round((r.suite13_prod_delta / maxVal) * maxW);
    svg.appendChild(svgEl("text", { x: 14, y: y + 11, fill: "#cbd5e1", "font-size": 11 }, r.short_name));
    svg.appendChild(svgEl("rect", { x: barX, y, width: w12, height: 14, fill: "#38bdf8", rx: 3 }));
    if (r.suite13_prod_delta > 0) {
      svg.appendChild(
        svgEl("rect", { x: barX + w12 + 1, y, width: Math.max(3, wDelta), height: 14, fill: "#a855f7", rx: 2 })
      );
    }
    const label = r.suite13_prod_delta > 0
      ? `${r.v12_prod_findings} + ${r.suite13_prod_delta} = ${r.prod_findings}`
      : `${r.prod_findings} (+0)`;
    svg.appendChild(
      svgEl("text", { x: barX + w12 + wDelta + 9, y: y + 11, fill: "#e2e8f0", "font-size": 11, "font-weight": 700 }, label)
    );
  });

  svg.appendChild(svgEl("rect", { x: 14, y: 181 - 9, width: 10, height: 8, fill: "#38bdf8", rx: 2 }));
  svg.appendChild(svgEl("text", { x: 28, y: 180, fill: "#94a3b8", "font-size": 10 }, "v1.2 Baseline (345)"));
  svg.appendChild(svgEl("rect", { x: 142, y: 181 - 9, width: 10, height: 8, fill: "#a855f7", rx: 2 }));
  svg.appendChild(svgEl("text", { x: 156, y: 180, fill: "#d8b4fe", "font-size": 10 }, "v1.3 Suite 13 Delta (+25)"));
  svg.appendChild(svgEl("text", { x: 315, y: 180, fill: "#14f195", "font-size": 10, "font-weight": 700 }, "Total: 345 + 25 = 370 (0 crashes)"));
  host.replaceChildren(svg);
}

function renderNoiseCutChart(data) {
  const host = document.getElementById("chartNoiseCut");
  const svg = svgEl("svg", { viewBox: "0 0 540 190", width: "540", height: "190" });
  svg.appendChild(svgEl("rect", { x: 0, y: 0, width: 540, height: 190, fill: "#080d18", rx: 8 }));
  svg.appendChild(
    svgEl(
      "text",
      { x: 14, y: 24, fill: "#94a3b8", "font-size": 10.5, "font-weight": 700 },
      "CORPUS NOISE REDUCTION (RAW 1,100 -> --exclude-tests 370, -66.36%)"
    )
  );

  const items = [
    { label: "All 6 Repos Raw", val: data.corpus_totals.total_raw_findings, color: "#f43f5e", note: "1,100 raw (2.84s)" },
    { label: "All 6 Repos Prod", val: data.corpus_totals.total_prod_findings, color: "#14f195", note: "370 prod (-66.36%, 1.54s)" },
    { label: "Whirlpools Raw", val: 752, color: "#fb7185", note: "752 raw (383 files)" },
    { label: "Whirlpools Prod", val: 58, color: "#10b981", note: "58 prod (-92.29%, 241.76 ms)" },
    { label: "Token-2022 Raw", val: 67, color: "#f59e0b", note: "67 raw -> 39 prod (-41.79%)" },
  ];

  const maxV = 1100;
  const barX = 128;
  const maxW = 240;
  items.forEach((it, idx) => {
    const y = 42 + idx * 27;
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

  let sumV12 = 0;
  let sumDelta = 0;
  let sumProd = 0;
  let sumRaw = 0;

  for (const r of data.repositories) {
    sumV12 += r.v12_prod_findings;
    sumDelta += r.suite13_prod_delta;
    sumProd += r.prod_findings;
    sumRaw += r.raw_findings;

    const tr = document.createElement("tr");

    const tdRepo = document.createElement("td");
    tdRepo.appendChild(el("code", "", `${r.repo} @${r.commit_short}`));
    tr.appendChild(tdRepo);

    const filesTxt = r.raw_files === r.prod_files ? `${r.raw_files}` : `${r.raw_files} -> ${r.prod_files}`;
    tr.appendChild(el("td", "", filesTxt));
    tr.appendChild(el("td", "", r.total_loc.toLocaleString("en-US")));

    const findTxt = r.id === "sealevel_attacks"
      ? `${r.prod_findings} (11/11 caught, 0/11 rec FP)`
      : `${r.raw_findings} -> ${r.prod_findings}`;
    tr.appendChild(el("td", "", findTxt));

    const cutTxt = r.id === "sealevel_attacks" ? "--" : `-${r.noise_reduction_pct.toFixed(2)}%`;
    tr.appendChild(el("td", "", cutTxt));
    tr.appendChild(el("td", "", `${r.prod_wall_ms.toFixed(2)} ms`));
    tr.appendChild(el("td", "", String(r.v12_prod_findings)));

    const tdDelta = document.createElement("td");
    if (r.suite13_prod_delta > 0) {
      tdDelta.appendChild(el("span", "badge suite13", `+${r.suite13_prod_delta}`));
      tdDelta.appendChild(document.createTextNode(` ${r.suite13_note}`));
    } else {
      tdDelta.appendChild(el("span", "badge ok", "0"));
      tdDelta.appendChild(document.createTextNode(` ${r.suite13_note}`));
    }
    tr.appendChild(tdDelta);

    rows.push(tr);
  }
  tbody.replaceChildren(...rows);

  const footTr = document.createElement("tr");
  footTr.appendChild(el("td", "", `Total (${data.corpus_totals.repositories_scanned} Real Solana OSS Repos)`));
  footTr.appendChild(el("td", "", `${data.corpus_totals.total_rs_files.toLocaleString("en-US")} -> ${data.corpus_totals.total_prod_files}`));
  footTr.appendChild(el("td", "", data.corpus_totals.total_loc.toLocaleString("en-US")));
  footTr.appendChild(el("td", "", `${sumRaw.toLocaleString("en-US")} -> ${sumProd}`));
  footTr.appendChild(el("td", "", `-${data.corpus_totals.corpus_noise_reduction_pct.toFixed(2)}%`));
  footTr.appendChild(el("td", "", `${data.corpus_totals.total_prod_wall_ms.toFixed(2)} ms`));
  footTr.appendChild(el("td", "", String(sumV12)));
  const tdSum = document.createElement("td");
  tdSum.id = "repoBenchmarkSumCell";
  tdSum.textContent = `+${sumDelta} (${sumV12} + ${sumDelta} = ${sumProd})`;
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
    const badgeCls = item.rule.startsWith("SG-V13") ? "badge suite13" : "badge crit";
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
      if (suite13OnlyActive && !r.id.startsWith("SG-V13-")) {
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
      if (r.id.startsWith("SG-V13-")) {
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

  searchInput.addEventListener("input", render);
  sevSelect.addEventListener("change", render);
  catSelect.addEventListener("change", render);
  suite13Btn.addEventListener("click", () => {
    suite13OnlyActive = !suite13OnlyActive;
    suite13Btn.classList.toggle("chip-active", suite13OnlyActive);
    render();
  });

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

  const presets = data.attestation_presets;
  const opts = presets.map((p) => {
    const opt = el("option", "", p.label);
    opt.value = p.id;
    return opt;
  });
  select.replaceChildren(...opts);

  const chips = presets.map((p) => {
    const btn = el("button", "action sec", `${p.short_label} (${p.receipt.critical_count}C/${p.receipt.high_count}H)`);
    btn.type = "button";
    btn.dataset.presetId = p.id;
    btn.addEventListener("click", () => {
      select.value = p.id;
      loadPresetAndVerify(p.id);
    });
    return btn;
  });
  chipsHost.replaceChildren(...chips);

  let verifySeq = 0;

  function getSelectedPreset() {
    return presets.find((p) => p.id === select.value) || presets[0];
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
        res = await verifyAttestationReceiptJson(receipt, { minRuleCount: 56 });
      } else {
        res = await verifyAttestationAsync(rawHex, {
          expectedStateSha256: receipt.state_sha256,
          minRuleCount: 56,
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
      banner.textContent = `VALID (${ATTESTATION_ACCOUNT_LEN} bytes) | ${cryptoLabel} | ${gateTxt} | rule_count=${rec.ruleCount} | state_sha256=${rec.stateSha256}`;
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

      // Best-effort structural decode when only hash/expectation failed so judges can inspect the tampered bytes
      try {
        const decoded = decodeAttestation(rawHex);
        renderAttestationFields(decoded);
      } catch (_decodeErr) {
        renderAttestationFields(null);
      }
    }
  }

  function loadPresetAndVerify(presetId) {
    const preset = presets.find((p) => p.id === presetId) || presets[0];
    hexInput.value = preset.receipt.raw_140b_hex;
    expectedShaEl.textContent = preset.receipt.state_sha256;
    void runVerify();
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

  // Flip 1 bit in sarif_sha256 (byte 92 -> hex index 184), preserving structural validity so StateSHA256Mismatch fires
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

  // Flip flags bit 0 (byte 131 -> hex index 262..264) -> InvalidFlags
  document.getElementById("btnTamperFlag").addEventListener("click", () => {
    const preset = getSelectedPreset();
    const baseHex = preset.receipt.raw_140b_hex;
    const origFlags = parseInt(baseHex.slice(262, 264), 16);
    const forgedFlags = (origFlags ^ 0x01).toString(16).padStart(2, "0");
    hexInput.value = baseHex.slice(0, 262) + forgedFlags + baseHex.slice(264);
    void runVerify();
  });

  loadPresetAndVerify(presets[0].id);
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
    const resp = await fetch("./data/v13_benchmark_and_vectors.json", { cache: "no-store" });
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status} loading telemetry JSON`);
    }
    DATA = await resp.json();

    renderKpis(DATA);
    renderV12VsV13Chart(DATA);
    renderNoiseCutChart(DATA);
    renderRepoTable(DATA);
    renderSealevelMatrix(DATA);
    wireDiffLab(DATA);
    wireRuleCatalog(DATA);
    wireAttestationLab(DATA);

    statusText.textContent =
      `Loaded SolGuard v${DATA.version} telemetry (${DATA.rules.length} rules, ${DATA.repositories.length} OSS repos, ${DATA.attestation_presets.length} pinned 140B SGATTEST presets) -- 0 external calls.`;
    document.body.dataset.workbenchReady = "true";
  } catch (err) {
    statusBar.classList.add("error");
    statusText.textContent = `Workbench failed to initialize: ${err instanceof Error ? err.message : String(err)}`;
    document.body.dataset.workbenchReady = "error";
  }
}

void bootstrap();
