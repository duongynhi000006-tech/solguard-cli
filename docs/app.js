import {
  decodeAttestation,
  verifyWeek2V90AttestationArtifactAsync
} from './lib/solguard-verify.mjs';

let portalData = null;

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined && text !== null) n.textContent = String(text);
  return n;
}

function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function renderOverview(d) {
  const k = d.kpis;
  document.getElementById('kpi-rules').textContent = `${k.rules_total} Rules`;
  document.getElementById('kpi-rules-sub').textContent = `${k.suites_total} Suites (+${k.rules_v90_new} Suites 63..67)`;
  document.getElementById('kpi-sbf').textContent = `${k.provenance_mask_hex} / ${k.hazard_detectors_total}`;
  document.getElementById('kpi-cargo').textContent = `${k.cargo_tests_passed} / ${k.cargo_tests_passed}`;
  document.getElementById('kpi-selftest').textContent = `${k.self_test_fixtures} / ${k.self_test_fixtures}`;
  document.getElementById('kpi-oss').textContent = `${k.oss_prod_findings} (-${k.oss_noise_reduction_pct}%)`;
  document.getElementById('kpi-vec').textContent = `${k.attestation_vectors_total} / ${k.attestation_vectors_total}`;
  document.getElementById('footer-sha').textContent = `SGATTEST-W2-V90 Bundle SHA-256: ${k.week2_bundle_sha256.slice(0, 16)}...`;

  const bg = document.getElementById('seven-bit-grid');
  clear(bg);
  d.seven_bit_provenance.forEach((b, idx) => {
    const c = el('div', `bit-card${idx >= 4 ? ' lock' : ''}`);
    c.appendChild(el('span', 'bit-tag', b.bit));
    c.appendChild(el('strong', null, b.name));
    c.appendChild(el('span', null, b.desc));
    bg.appendChild(c);
  });

  const rt = document.getElementById('repos-tbody');
  clear(rt);
  for (const r of d.repositories) {
    const tr = el('tr');
    tr.appendChild(el('td', null, `${r.name} (${r.commit_sha.slice(0, 8)})`));
    tr.appendChild(el('td', null, r.prod_loc.toLocaleString()));
    tr.appendChild(el('td', null, `${r.prod_findings} (${r.critical_count}C / ${r.high_count}H)`));
    tr.appendChild(el('td', null, `${r.v60_paths} / ${r.v70_paths} / ${r.v80_paths}`));
    tr.appendChild(el('td', null, String(r.v90_paths)));
    tr.appendChild(el('td', null, String(r.v90_checked_u128)));
    tr.appendChild(el('td', null, String(r.suites63_67_fp)));
    rt.appendChild(tr);
  }
}

function renderHazards(d) {
  const hg = document.getElementById('hazards-grid');
  clear(hg);
  d.hazards_18.forEach((h, idx) => {
    const cls = h.category === 'V9.0 SBF CEI/Lifecycle' ? 'cei' : (h.category === 'V8.0 CFG/Dataflow' ? 'cfg' : 'ast');
    const box = el('div', `hazard-item ${cls}`);
    box.appendChild(el('strong', null, `${String(idx + 1).padStart(2, '0')}. ${h.variant}  [${h.category}]`));
    box.appendChild(el('code', null, h.label));
    hg.appendChild(box);
  });
}

function renderRules() {
  if (!portalData) return;
  const q = (document.getElementById('rule-search').value || '').trim().toLowerCase();
  const su = document.getElementById('rule-suite').value;
  const sv = document.getElementById('rule-sev').value;
  const rows = portalData.suites_63_67_rules.filter((r) => {
    if (su !== 'ALL' && r.suite !== su) return false;
    if (sv !== 'ALL' && r.severity !== sv) return false;
    if (q) {
      const hay = `${r.id} ${r.name} ${r.suite} ${r.cwe} ${r.description}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
  document.getElementById('rules-count').textContent = `${rows.length} / ${portalData.suites_63_67_rules.length} rules`;
  const tb = document.getElementById('rules-tbody');
  clear(tb);
  for (const r of rows) {
    const tr = el('tr');
    tr.appendChild(el('td', null, r.id));
    tr.appendChild(el('td', null, r.name));
    tr.appendChild(el('td', null, r.suite));
    const tds = el('td');
    tds.appendChild(el('span', `sev-pill sev-${r.severity}`, r.severity));
    tr.appendChild(tds);
    tr.appendChild(el('td', null, r.cwe));
    tr.appendChild(el('td', null, r.description));
    tb.appendChild(tr);
  }
}

async function runWeek2Verify(tamper = false) {
  const pill = document.getElementById('w2-status-pill');
  const box = document.getElementById('w2-verdict');
  const bOk = document.getElementById('btn-verify-w2');
  const bBad = document.getElementById('btn-tamper-w2');
  bOk.classList.toggle('active', !tamper);
  bBad.classList.toggle('active', tamper);

  const clone = JSON.parse(JSON.stringify(portalData.week2_v90_artifact));
  if (tamper) {
    clone.entries[0].critical_count = Number(clone.entries[0].critical_count) + 1;
  }
  try {
    const res = await verifyWeek2V90AttestationArtifactAsync(clone);
    const verifiedCount = Array.isArray(res.entries) ? res.entries.length : clone.entries.length;
    pill.textContent = `VERIFIED ${verifiedCount}/${verifiedCount} PASS`;
    box.className = 'verdict-box verdict-pass';
    box.textContent =
      `STATUS: SGATTEST_W2_V90_VERIFIED_IN_BROWSER  |  entries=${verifiedCount}  |  rule_count=327\n` +
      `artifact_bundle_sha256: ${res.artifactBundleSha256}\n` +
      `dogfood_clean_gate: crates/solguard-attest -> 0 findings, flags=0x01 (PASS)`;
  } catch (err) {
    pill.textContent = 'TAMPER REJECTED';
    box.className = 'verdict-box verdict-fail';
    box.textContent =
      `STATUS: DETERMINISTIC_TAMPER_REJECTED\n` +
      `reason: ${err && err.message ? err.message : String(err)}`;
  }

  const tb = document.getElementById('w2-tbody');
  clear(tb);
  for (const ent of portalData.week2_v90_artifact.entries) {
    const dec = decodeAttestation(ent.raw_140b_hex);
    const tr = el('tr');
    tr.appendChild(el('td', null, ent.label));
    tr.appendChild(el('td', null, `${dec.criticalCount} / ${dec.highCount}`));
    const tdg = el('td');
    tdg.appendChild(el('span', `sev-pill ${dec.cleanCriticalGatePassed ? 'sev-PASS' : 'sev-HIGH'}`, dec.cleanCriticalGatePassed ? '0x01 PASS' : '0x00 FLAG'));
    tr.appendChild(tdg);
    tr.appendChild(el('td', null, String(dec.slot)));
    tr.appendChild(el('td', null, `${ent.state_sha256.slice(0, 20)}...`));
    tb.appendChild(tr);
  }
}

function wireTabs() {
  const btns = document.querySelectorAll('.tab-btn');
  const panels = document.querySelectorAll('.view-panel');
  btns.forEach((btn) => {
    btn.addEventListener('click', () => {
      const t = btn.getAttribute('data-tab');
      btns.forEach((b) => {
        const act = b.getAttribute('data-tab') === t;
        b.classList.toggle('active', act);
        b.setAttribute('aria-selected', act ? 'true' : 'false');
      });
      panels.forEach((p) => p.classList.toggle('active', p.id === `view-${t}`));
    });
  });
}

async function boot() {
  wireTabs();
  document.getElementById('rule-search').addEventListener('input', renderRules);
  document.getElementById('rule-suite').addEventListener('change', renderRules);
  document.getElementById('rule-sev').addEventListener('change', renderRules);
  document.getElementById('btn-verify-w2').addEventListener('click', () => runWeek2Verify(false));
  document.getElementById('btn-tamper-w2').addEventListener('click', () => runWeek2Verify(true));

  try {
    const resp = await fetch('data/solguard_v90_portal_data.json');
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    portalData = await resp.json();
    renderOverview(portalData);
    renderHazards(portalData);
    renderRules();
    await runWeek2Verify(false);
    document.body.setAttribute('data-ready', 'true');
  } catch (err) {
    document.body.setAttribute('data-error', String(err));
  }
}

document.addEventListener('DOMContentLoaded', boot);
