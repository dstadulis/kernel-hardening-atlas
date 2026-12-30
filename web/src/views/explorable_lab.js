// SPDX-License-Identifier: Apache-2.0
/* Kernel Hardening Atlas — Bret Victor Reactive Z3-Backed Explorable Hardening Lab
 *
 * Directly wired to data/z3_exploit_matrix.json (all 1024 10-bit hardware/software combinations
 * solved via Z3 SMT). Toggling any primitive or picking an OS+Year preset immediately updates
 * every exploit class status (UNSAT / PROBABILISTIC / SAT) and displays the concrete Z3 model
 * counterexample attack trace or UNSAT proof rationale!
 */

import {
  renderTierBadgeSvg,
  Z3_STATUS_META,
} from '../visuals/semiotics.js';
import { escapeHtml, escapeAttr } from '../visuals/isotype.js';

export function renderExplorableLab(container, z3Matrix, state, callbacks) {
  if (!z3Matrix) {
    container.innerHTML = `
      <div class="z3-lab-header">
        <div class="z3-lab-title-group">
          <h3 class="z3-lab-title">Z3 Explorable Hardening Lab</h3>
          <span class="z3-lab-subtitle">Waiting for data/z3_exploit_matrix.json from Z3 solver…</span>
        </div>
        <button type="button" class="panel-close" data-close-lab>Close ×</button>
      </div>
      <div style="padding:18px;font-size:12.5px;color:var(--ink-secondary);">
        Run <code>make verify-z3</code> and <code>node web/build.mjs</code> to populate live 1024-state Z3 SMT survivability proofs and counterexample attack witnesses.
      </div>
    `;
    container.querySelector('[data-close-lab]')?.addEventListener('click', callbacks.onClose);
    return;
  }

  const mask = state.z3Mask;
  const outcomes = z3Matrix.lookupMask(mask) || {};
  const exploitClasses = z3Matrix.exploit_classes;
  const selectedClassId = state.z3SelectedExploitId && outcomes[state.z3SelectedExploitId]
    ? state.z3SelectedExploitId
    : (exploitClasses[0]?.id || null);

  // Tally UNSAT / PROB / SAT
  let unsatCount = 0;
  let probCount = 0;
  let satCount = 0;
  for (const ec of exploitClasses) {
    const st = outcomes[ec.id]?.status;
    if (st === 'UNSAT_MITIGATED') unsatCount += 1;
    else if (st === 'PROBABILISTIC_BOUNDED') probCount += 1;
    else satCount += 1;
  }

  // Preset matching current presetId or exact mask
  const activePreset = (state.z3PresetId && z3Matrix.presets.find((p) => p.id === state.z3PresetId && p.mask === mask))
    || z3Matrix.presets.find((p) => p.mask === mask);

  const presetOptionsHtml = [
    `<option value=""${!activePreset ? ' selected' : ''}>Custom Bitmask (0x${mask.toString(16).padStart(3, '0')})</option>`,
    ...z3Matrix.presets.map((p) => `
      <option value="${escapeAttr(p.id)}"${activePreset?.id === p.id ? ' selected' : ''}>${escapeHtml(p.label)} (${p.year})</option>
    `),
  ].join('');

  // Quick spotlight preset pills (XNU 2026, Linux 2026, CHERI 2026, Baseline 1995)
  const quickPresets = selectQuickPresets(z3Matrix.presets);
  const quickButtonsHtml = quickPresets.map((p) => `
    <button type="button" class="ctrl-chip${activePreset?.id === p.id ? ' is-active' : ''}" data-preset-id="${escapeAttr(p.id)}">${escapeHtml(shortenPresetLabel(p.label))}</button>
  `).join('');

  // Left Column: 10 Primitive Hardware/Software Toggle Switches
  const togglesHtml = z3Matrix.primitives.map((prim) => {
    const isOn = (mask & (1 << prim.bit)) !== 0;
    const isCheri = prim.id.startsWith('cheri');
    const iconColor = isOn
      ? (isCheri ? 'var(--hue-cheri-on-fill)' : 'var(--paper-surface)')
      : (isCheri ? 'var(--hue-cheri)' : 'var(--ink-primary)');
    const iconSurface = isOn
      ? (isCheri ? 'var(--hue-cheri)' : 'var(--ink-primary)')
      : 'var(--paper-bg)';
    const badge = renderTierBadgeSvg(prim.hardware_tier, {
      size: 14,
      hue: iconColor,
      surface: iconSurface,
      coreAlpha: isOn ? 0.55 : 0.25,
    });
    return `
      <button type="button" class="prim-toggle${isOn ? ' is-on' : ''}${isCheri ? ' is-cheri' : ''}" data-toggle-bit="${prim.bit}" title="${escapeAttr(prim.description)}" aria-pressed="${isOn}">
        <span>${badge}</span>
        <span>
          <span class="prim-toggle-label">${escapeHtml(prim.short_label)}</span>
          <span class="prim-toggle-meta">${isOn ? 'ACTIVE' : 'OFF'} · bit ${prim.bit}</span>
        </span>
      </button>
    `;
  }).join('');

  // Middle Column: Live 8 Exploit-Class Z3 Outcomes
  const outcomeCardsHtml = exploitClasses.map((ec) => {
    const cell = outcomes[ec.id] || { status: 'SAT_RESIDUAL_ATTACK', summary: 'No Z3 result for this class.' };
    const meta = Z3_STATUS_META[cell.status] || Z3_STATUS_META.SAT_RESIDUAL_ATTACK;
    const isSel = selectedClassId === ec.id;
    return `
      <button type="button" class="z3-outcome-card ${meta.cssClass}${isSel ? ' is-selected' : ''}" data-select-ec="${escapeAttr(ec.id)}">
        <div class="z3-outcome-top">
          <span class="z3-outcome-name">${escapeHtml(ec.label)}</span>
          <span class="z3-status-pill ${meta.cssClass}">${meta.badge}</span>
        </div>
        <div class="z3-outcome-summary">${escapeHtml(cell.summary || cell.unsat_rationale || '')}</div>
      </button>
    `;
  }).join('');

  // Right Column: Selected Z3 Witness / UNSAT Proof Rationale
  const selEc = exploitClasses.find((e) => e.id === selectedClassId);
  const selCell = selectedClassId ? outcomes[selectedClassId] : null;
  const selMeta = selCell ? (Z3_STATUS_META[selCell.status] || Z3_STATUS_META.SAT_RESIDUAL_ATTACK) : null;

  const witnessHtml = selEc && selCell ? `
    <div class="z3-witness-box">
      <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;margin-bottom:6px;">
        <strong style="font-size:12.5px;">${escapeHtml(selEc.label)}</strong>
        <span class="z3-status-pill ${selMeta.cssClass}">${selMeta.short}</span>
      </div>
      <div style="color:var(--ink-secondary);margin-bottom:6px;">${escapeHtml(selCell.summary)}</div>
      ${selCell.status === 'UNSAT_MITIGATED' ? `
        <div style="padding:7px 9px;background:var(--status-unsat-bg);border-left:2.5px solid var(--status-unsat);margin-bottom:6px;">
          <div class="mono" style="font-size:9.5px;font-weight:700;color:var(--status-unsat);margin-bottom:3px;">Z3 UNSAT PROOF RATIONALE</div>
          <div>${escapeHtml(selCell.unsat_rationale || selCell.summary)}</div>
        </div>
      ` : `
        <div style="padding:7px 9px;background:${selCell.status === 'PROBABILISTIC_BOUNDED' ? 'var(--status-prob-bg)' : 'var(--status-sat-bg)'};border-left:2.5px solid ${selMeta.color};margin-bottom:6px;">
          <div class="mono" style="font-size:9.5px;font-weight:700;color:${selMeta.color};margin-bottom:3px;">Z3 COUNTEREXAMPLE ATTACK WITNESS</div>
          ${(selCell.attack_path || []).length > 0 ? `
            <ol class="z3-witness-steps">
              ${selCell.attack_path.map((step) => `<li>${escapeHtml(step)}</li>`).join('')}
            </ol>
          ` : `<div>${escapeHtml(selCell.unsat_rationale || 'Residual exploitation path satisfiable under current active primitives.')}</div>`}
        </div>
      `}
      ${selCell.z3_model ? `
        <div class="mono" style="font-size:9.5px;color:var(--ink-muted);margin-top:5px;">Z3 SAT MODEL ASSIGNMENT</div>
        <pre class="z3-witness-model">${escapeHtml(formatZ3Model(selCell.z3_model))}</pre>
      ` : ''}
      ${(selCell.formal_theorems || []).length > 0 ? `
        <div class="mono" style="font-size:9.5px;color:var(--ink-muted);margin-top:6px;">LINKED THEOREMS: ${escapeHtml(selCell.formal_theorems.join(' · '))}</div>
      ` : ''}
    </div>
  ` : '<div style="color:var(--ink-muted);font-size:12px;">Click any exploit class to inspect its Z3 proof or attack witness.</div>';

  container.innerHTML = `
    <div class="z3-lab-header">
      <div class="z3-lab-title-group">
        <h3 class="z3-lab-title">Bret Victor Explorable Hardening Lab</h3>
        <span class="z3-lab-subtitle">Live ${escapeHtml(z3Matrix.solver_version)} · 1024-State SMT Matrix · <strong style="color:var(--status-unsat);">UNSAT ${unsatCount}</strong> · <strong style="color:var(--status-prob);">PROB ${probCount}</strong> · <strong style="color:var(--status-sat);">SAT ${satCount}</strong></span>
      </div>
      <div class="z3-preset-row">
        ${quickButtonsHtml}
        <select class="z3-preset-select" id="z3-preset-select" aria-label="Select historical OS preset">
          ${presetOptionsHtml}
        </select>
        <button type="button" class="ctrl-chip" data-clear-mask>Clear</button>
        <button type="button" class="panel-close" data-close-lab>Close ×</button>
      </div>
    </div>

    <div class="z3-lab-grid">
      <div class="z3-col">
        <div class="z3-col-head">
          <span>1. Toggle Hardware &amp; OS Primitives</span>
          <span>Mask 0x${mask.toString(16).padStart(3, '0')}</span>
        </div>
        <div class="primitive-toggle-grid">
          ${togglesHtml}
        </div>
        ${activePreset?.note ? `<div style="margin-top:7px;font-size:10.5px;color:var(--ink-secondary);line-height:1.35;"><strong>Preset note:</strong> ${escapeHtml(activePreset.note)}</div>` : ''}
      </div>

      <div class="z3-col">
        <div class="z3-col-head">
          <span>2. Live Z3 Exploit-Class Survivability (8 Classes)</span>
          <span>Click any class for witness →</span>
        </div>
        <div class="z3-matrix-list">
          ${outcomeCardsHtml}
        </div>
      </div>

      <div class="z3-col">
        <div class="z3-col-head">
          <span>3. Formal Z3 Witness / Proof Inspector</span>
          <span>SMT-Verified</span>
        </div>
        ${witnessHtml}
      </div>
    </div>
  `;

  container.querySelector('[data-close-lab]')?.addEventListener('click', callbacks.onClose);
  container.querySelector('[data-clear-mask]')?.addEventListener('click', () => callbacks.onSetMask(0, null));
  container.querySelector('#z3-preset-select')?.addEventListener('change', (ev) => {
    const pid = ev.target.value;
    const found = z3Matrix.presets.find((p) => p.id === pid);
    if (found) callbacks.onSetMask(found.mask, found.id);
  });

  container.addEventListener('click', (ev) => {
    const bitBtn = ev.target.closest('[data-toggle-bit]');
    if (bitBtn) {
      const bit = Number(bitBtn.getAttribute('data-toggle-bit'));
      callbacks.onSetMask(mask ^ (1 << bit), null);
      return;
    }
    const presetBtn = ev.target.closest('[data-preset-id]');
    if (presetBtn) {
      const pid = presetBtn.getAttribute('data-preset-id');
      const found = z3Matrix.presets.find((p) => p.id === pid);
      if (found) callbacks.onSetMask(found.mask, found.id);
      return;
    }
    const ecBtn = ev.target.closest('[data-select-ec]');
    if (ecBtn) {
      callbacks.onSelectExploitClass(ecBtn.getAttribute('data-select-ec'));
    }
  });
}

function selectQuickPresets(presets) {
  if (!presets || presets.length === 0) return [];
  const wanted = [/^unix_1995$/, /^xnu_2026$/, /^linux_kspp_2024$/, /^android_pkvm_2026$/, /^windows_2026$/, /^cheribsd_2026$/, /^cheriot_2026$/, /^synthesis_future$/];
  const picked = [];
  for (const rx of wanted) {
    const hit = presets.find((p) => rx.test(p.id) && !picked.includes(p));
    if (hit) picked.push(hit);
    if (picked.length >= 5) break;
  }
  if (picked.length < 4) {
    for (const p of presets) {
      if (!picked.includes(p)) picked.push(p);
      if (picked.length >= 4) break;
    }
  }
  return picked;
}

function shortenPresetLabel(lbl) {
  const s = String(lbl || '');
  if (/1995/.test(s)) return '1995 UNIX';
  if (/XNU.*2026|2026 XNU/i.test(s)) return '2026 XNU+MIE';
  if (/Android.*pKVM|pKVM/i.test(s)) return '2026 pKVM+MTE';
  if (/Linux.*KSPP|2024 Linux/i.test(s)) return '2024 Linux+Rust';
  if (/Windows.*2026|2026 Windows/i.test(s)) return '2026 Win VBS';
  if (/Fuchsia|Zircon/i.test(s)) return '2026 Fuchsia';
  if (/seL4|KataOS/i.test(s)) return '2026 seL4/KataOS';
  if (/Xous/i.test(s)) return '2026 Xous (Rust)';
  if (/CHERIoT/i.test(s)) return '2026 CHERIoT';
  if (/CheriBSD/i.test(s)) return '2026 CheriBSD';
  if (/Synthesis/i.test(s)) return 'Synthesis (All)';
  return s.replace(/\s*\([^)]*\)/g, '').slice(0, 18);
}

function formatZ3Model(model) {
  if (typeof model === 'string') return model;
  if (Array.isArray(model)) return model.join('\n');
  if (model && typeof model === 'object') {
    return Object.entries(model)
      .map(([k, v]) => `${k} = ${typeof v === 'object' ? JSON.stringify(v) : String(v)}`)
      .join('\n');
  }
  return String(model);
}
