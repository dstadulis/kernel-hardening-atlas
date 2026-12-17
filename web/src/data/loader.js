// SPDX-License-Identifier: Apache-2.0
/* Kernel Hardening Atlas — Corpus & Z3 Formal Matrix Loader */

const CORPUS_CANDIDATES = [
  './data/corpus.json',
  '../data/corpus.json',
  '/data/corpus.json',
];

const Z3_CANDIDATES = [
  './data/z3_exploit_matrix.json',
  '../data/z3_exploit_matrix.json',
  '/data/z3_exploit_matrix.json',
];

async function fetchFirstJson(candidates) {
  const errors = [];
  for (const url of candidates) {
    try {
      const res = await fetch(url, { cache: 'no-cache' });
      if (res.ok) {
        const json = await res.json();
        return { ok: true, url, data: json };
      }
      errors.push(`${url} (${res.status})`);
    } catch (err) {
      errors.push(`${url} (${err.message})`);
    }
  }
  return { ok: false, errors, data: null };
}

/**
 * Normalizes z3_exploit_matrix.json so both array-indexed combinations[mask]
 * and object-keyed combinations[String(mask)] work seamlessly, along with
 * any minor key-name variations between generator revisions.
 */
export function normalizeZ3Matrix(raw) {
  if (!raw || typeof raw !== 'object') return null;

  const primitives = (raw.primitives || []).map((p, idx) => ({
    id: p.id,
    bit: typeof p.bit === 'number' ? p.bit : idx,
    label: p.label || p.name || p.id,
    short_label: p.short_label || p.label || p.id,
    hardware_tier: p.hardware_tier || p.coupling_tier || 'commodity_isa',
    description: p.description || '',
  }));

  const exploitClasses = (raw.exploit_classes || []).map((ec) => ({
    id: ec.id,
    label: ec.label || ec.name || ec.id,
    category: ec.category || ec.id,
  }));

  const presets = (raw.presets || []).map((pr) => ({
    id: pr.id,
    label: pr.label || pr.name || pr.id,
    os_lineage: pr.os_lineage || 'linux',
    year: pr.year || 2026,
    mask: typeof pr.mask === 'number' ? pr.mask : computeMaskFromList(pr.enabled_primitives || [], primitives),
    enabled_primitives: pr.enabled_primitives || decodeMaskToList(pr.mask || 0, primitives),
    note: pr.note || pr.description || '',
  }));

  const witnessCatalog = raw.witness_catalog || {};
  const combinations = raw.combinations || [];
  const formalCatalog = Array.isArray(raw.formal_catalog) ? raw.formal_catalog : [];

  function lookupMask(mask) {
    const entry = Array.isArray(combinations) ? combinations[mask] : combinations[String(mask)];
    if (!entry) return null;

    // Support either { [exploitClassId]: { status, witness_key } } or array aligned with exploitClasses
    const resolved = {};
    if (Array.isArray(entry)) {
      exploitClasses.forEach((ec, i) => {
        const cell = entry[i];
        if (cell) resolved[ec.id] = resolveCell(cell, witnessCatalog);
      });
    } else if (entry.results && typeof entry.results === 'object') {
      for (const ec of exploitClasses) {
        const cell = entry.results[ec.id];
        if (cell) resolved[ec.id] = resolveCell(cell, witnessCatalog);
      }
    } else {
      for (const ec of exploitClasses) {
        const cell = entry[ec.id];
        if (cell) resolved[ec.id] = resolveCell(cell, witnessCatalog);
      }
    }
    return resolved;
  }

  return {
    raw,
    schema_version: raw.schema_version || '1.0.0',
    solver_version: raw.z3_version ? `Z3 ${raw.z3_version}` : (raw.solver_version || 'Z3 5.5.0'),
    stats: raw.stats || null,
    primitives,
    exploit_classes: exploitClasses,
    presets,
    witness_catalog: witnessCatalog,
    combinations,
    formal_catalog: formalCatalog,
    lookupMask,
  };
}

function resolveCell(cell, catalog) {
  if (typeof cell === 'string') {
    const w = catalog[cell] || {};
    return {
      status: w.status || 'SAT_RESIDUAL_ATTACK',
      witness_key: cell,
      summary: w.summary || '',
      attack_path: w.attack_path || [],
      z3_model: w.z3_model || null,
      unsat_rationale: w.unsat_rationale || '',
      formal_theorems: w.formal_theorems || [],
    };
  }
  const wKey = cell.witness_key || cell.witness || cell.key || '';
  const w = (wKey && catalog[wKey]) || {};
  return {
    status: cell.status || w.status || 'SAT_RESIDUAL_ATTACK',
    witness_key: wKey,
    summary: cell.summary || w.summary || '',
    attack_path: cell.attack_path || w.attack_path || [],
    z3_model: cell.z3_model || w.z3_model || null,
    unsat_rationale: cell.unsat_rationale || w.unsat_rationale || '',
    formal_theorems: cell.formal_theorems || w.formal_theorems || [],
  };
}

export function computeMaskFromList(enabledIds, primitives) {
  const set = new Set(enabledIds || []);
  let mask = 0;
  for (const p of primitives) {
    if (set.has(p.id)) {
      mask |= (1 << p.bit);
    }
  }
  return mask;
}

export function decodeMaskToList(mask, primitives) {
  const list = [];
  for (const p of primitives) {
    if ((mask & (1 << p.bit)) !== 0) {
      list.push(p.id);
    }
  }
  return list;
}

export async function loadAtlasData() {
  const [corpusRes, z3Res] = await Promise.all([
    fetchFirstJson(CORPUS_CANDIDATES),
    fetchFirstJson(Z3_CANDIDATES),
  ]);

  if (!corpusRes.ok || !corpusRes.data) {
    throw new Error(
      `Unable to load merged knowledge graph data/corpus.json. Tried: ${corpusRes.errors.join(', ')}. ` +
      'Run `make verify-web` or `node web/build.mjs` and serve via `bin/kha-atlas serve` or `python3 -m http.server`.'
    );
  }

  return {
    corpus: corpusRes.data,
    corpusUrl: corpusRes.url,
    z3Matrix: z3Res.ok ? normalizeZ3Matrix(z3Res.data) : null,
    z3Url: z3Res.ok ? z3Res.url : null,
  };
}
