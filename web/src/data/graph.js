// SPDX-License-Identifier: Apache-2.0
/* Kernel Hardening Atlas — Knowledge Graph Indexer, Semi-Lattice & Search Engine */

import { OS_LINEAGES, EXPLOIT_CATEGORIES, getLineage, getCategoryLabel } from '../visuals/semiotics.js';

/**
 * Detects whether a Linux node belongs to the PaX / grsecurity catalyst sub-lineage
 * so Small Multiples and the Time DAG can distinguish PaX/grsec from mainline KSPP clearly.
 */
export function isLinuxPaxNode(node) {
  if (!node || node.os_lineage !== 'linux') return false;
  if (String(node.id || '').startsWith('pax_')) return true;
  const title = `${node.name || ''} ${node.short_label || ''}`.toLowerCase();
  return /^(pax|grsec|grsecurity)\b/.test(title);
}

/**
 * Detects whether a node belongs to the greenfield Xous / Baochip-1x pure-Rust lineage.
 */
export function isXousNode(node) {
  return Boolean(node && node.os_lineage === 'xous');
}

/**
 * Indexes the merged corpus + Z3 formal catalog for O(1) lookups across all 12 masters.
 */
export function buildGraphIndex(corpus, z3Matrix = null) {
  const eras = [...(corpus.eras || [])].sort((a, b) => a.start_year - b.start_year);
  const eraById = new Map(eras.map((e) => [e.id, e]));

  const hwPrimitives = corpus.hardware_primitives || [];
  const hwById = new Map(hwPrimitives.map((h) => [h.id, h]));

  const exploitClasses = corpus.exploit_classes || [];
  const exploitClassById = new Map(exploitClasses.map((e) => [e.id, e]));

  const sources = corpus.sources || [];
  const sourceById = new Map(sources.map((s) => [s.id, s]));

  const claims = corpus.claims || [];
  const claimById = new Map(claims.map((c) => [c.id, c]));

  const nodes = [...(corpus.nodes || [])].sort((a, b) => {
    const la = getLineage(a.os_lineage).order;
    const lb = getLineage(b.os_lineage).order;
    if (la !== lb) return la - lb;
    if (a.year !== b.year) return a.year - b.year;
    return a.id.localeCompare(b.id);
  });
  const nodeById = new Map(nodes.map((n) => [n.id, n]));

  const edges = (corpus.edges || []).filter((e) => nodeById.has(e.from_node) && nodeById.has(e.to_node));
  const crossLinks = (corpus.cross_links || []).filter((c) => nodeById.has(c.from_node) && nodeById.has(c.to_node));

  const outEdges = new Map();
  const inEdges = new Map();
  const nodeCrossLinks = new Map();
  const claimsByNode = new Map();

  for (const n of nodes) {
    outEdges.set(n.id, []);
    inEdges.set(n.id, []);
    nodeCrossLinks.set(n.id, []);
    claimsByNode.set(n.id, []);
  }

  for (const e of edges) {
    outEdges.get(e.from_node).push(e);
    inEdges.get(e.to_node).push(e);
  }

  for (const cl of crossLinks) {
    nodeCrossLinks.get(cl.from_node).push(cl);
    nodeCrossLinks.get(cl.to_node).push(cl);
  }

  for (const c of claims) {
    if (claimsByNode.has(c.node_id)) {
      claimsByNode.get(c.node_id).push(c);
    }
  }

  // Formal theorems catalog (from z3_exploit_matrix.json if available, plus fallback refs from nodes)
  const formalCatalog = Array.isArray(z3Matrix?.formal_catalog) ? z3Matrix.formal_catalog : [];

  function getAncestorsAndDescendants(nodeId) {
    const ancestors = new Set();
    const descendants = new Set();
    const edgeIds = new Set();

    const upQueue = [nodeId];
    while (upQueue.length > 0) {
      const cur = upQueue.shift();
      for (const e of inEdges.get(cur) || []) {
        edgeIds.add(e.id);
        if (!ancestors.has(e.from_node)) {
          ancestors.add(e.from_node);
          upQueue.push(e.from_node);
        }
      }
    }

    const downQueue = [nodeId];
    while (downQueue.length > 0) {
      const cur = downQueue.shift();
      for (const e of outEdges.get(cur) || []) {
        edgeIds.add(e.id);
        if (!descendants.has(e.to_node)) {
          descendants.add(e.to_node);
          downQueue.push(e.to_node);
        }
      }
    }

    const peerCrossLinkIds = new Set();
    const peerNodes = new Set();
    for (const cl of nodeCrossLinks.get(nodeId) || []) {
      peerCrossLinkIds.add(cl.id);
      peerNodes.add(cl.from_node === nodeId ? cl.to_node : cl.from_node);
    }

    return { ancestors, descendants, edgeIds, peerCrossLinkIds, peerNodes };
  }

  /**
   * Christopher Alexander Semi-Lattice Membership:
   * Returns every overlapping security domain, hardware primitive, stack stratum,
   * and cross-lineage peer that a node belongs to simultaneously.
   */
  function getSemiLatticeMembership(nodeId) {
    const node = nodeById.get(nodeId);
    if (!node) return null;
    const hwObjects = (node.hardware_deps || []).map((id) => hwById.get(id)).filter(Boolean);
    const ecObjects = (node.mitigated_exploit_class_ids || []).map((id) => exploitClassById.get(id)).filter(Boolean);
    const clPeers = (nodeCrossLinks.get(nodeId) || []).map((cl) => {
      const otherId = cl.from_node === nodeId ? cl.to_node : cl.from_node;
      return {
        crossLink: cl,
        direction: cl.from_node === nodeId ? 'out' : 'in',
        peer: nodeById.get(otherId),
      };
    }).filter((p) => p.peer);

    return {
      node,
      lineage: getLineage(node.os_lineage),
      era: eraById.get(node.era_id) || null,
      categories: (node.categories || []).map((id) => ({ id, label: getCategoryLabel(id) })),
      hardwarePrimitives: hwObjects,
      mitigatedClasses: ecObjects,
      crossLinkPeers: clPeers,
      formalTheorems: getTheoremsForNode(node),
    };
  }

  function getTheoremsForNode(node) {
    if (!node) return [];
    const matched = [];
    const seen = new Set();

    // 1. Explicit formal_theorem_refs on the node
    for (const ref of node.formal_theorem_refs || []) {
      const found = formalCatalog.find((t) => t.theorem === ref || `${t.module}.${t.theorem}` === ref || t.id === ref);
      if (found) {
        const key = `${found.engine}:${found.theorem}`;
        if (!seen.has(key)) {
          seen.add(key);
          matched.push(found);
        }
      } else {
        const key = `ref:${ref}`;
        if (!seen.has(key)) {
          seen.add(key);
          matched.push({
            engine: inferEngineFromRef(ref),
            module: 'KernelHardening',
            theorem: ref,
            statement: 'Directly linked formal theorem reference from knowledge graph.',
          });
        }
      }
    }

    // 2. Semantic match from formal_catalog by lineage + category + hardware overlap
    const nodeText = `${node.id} ${node.name} ${(node.hardware_deps || []).join(' ')}`.toLowerCase();
    for (const th of formalCatalog) {
      const key = `${th.engine}:${th.theorem}`;
      if (seen.has(key)) continue;
      const lineageHit = (th.related_lineages || []).includes(node.os_lineage);
      const catHit = (th.related_categories || []).some((c) => (node.categories || []).includes(c));
      const hwHit = (th.related_hw || []).some((h) => {
        const hl = h.toLowerCase();
        return (node.hardware_deps || []).includes(h)
          || nodeText.includes(hl)
          || (hl === 'cheri_cap' && (node.os_lineage === 'cheri' || node.hardware_coupling_tier === 'hardware_capability'))
          || (hl === 'sptm_gl2' && /sptm|txm|ppl|ktrr|ctrr|gxf|vbs|hvci/.test(nodeText))
          || (hl === 'mte_emte' && /\bmie\b|emte|\bmte\b/.test(nodeText))
          || (hl === 'kalloc_type' && /kalloc_type|zone_sequester|slab_buckets|zalloc_ro/.test(nodeText))
          || (hl === 'rust_safety' && /rust|xous/.test(nodeText))
          || (hl === 'pledge_landlock' && /pledge|unveil|landlock|capsicum|pinsyscalls|seccomp|xous_sid|xous-names/.test(nodeText));
      });
      if ((lineageHit && (catHit || hwHit)) || (hwHit && catHit)) {
        seen.add(key);
        matched.push(th);
      }
    }
    return matched.slice(0, 6);
  }

  /**
   * Filters nodes according to active Bertin/Shneiderman ribbon filters.
   */
  function filterNodes(filters) {
    const activeLineages = filters.lineages;
    const activeTiers = filters.tiers;
    const activeArch = filters.archFamily;
    const leavesOnly = Boolean(filters.leavesOnly);
    const activeCategory = filters.category;

    const visibleIds = new Set();
    for (const node of nodes) {
      if (activeLineages && activeLineages.size > 0 && !activeLineages.has(node.os_lineage)) continue;
      if (activeTiers && activeTiers.size > 0 && !activeTiers.has(node.hardware_coupling_tier)) continue;
      if (leavesOnly && !node.is_leaf) continue;
      if (activeCategory && !(node.categories || []).includes(activeCategory)) continue;
      if (activeArch) {
        const hwArchs = (node.hardware_deps || []).map((id) => hwById.get(id)?.architecture_family);
        const matchesArch = hwArchs.includes(activeArch)
          || (activeArch === 'cheri' && (node.os_lineage === 'cheri' || node.hardware_coupling_tier === 'hardware_capability'))
          || (activeArch === 'apple_silicon' && node.os_lineage === 'xnu_darwin' && node.hardware_coupling_tier === 'custom_silicon_tcb');
        if (!matchesArch) continue;
      }
      visibleIds.add(node.id);
    }
    return visibleIds;
  }

  /**
   * Stuart Card Information-Scent Instant Search across nodes, hardware primitives,
   * exploit classes, and formal theorems.
   */
  function searchAtlas(rawQuery) {
    const q = String(rawQuery || '').trim().toLowerCase();
    const results = [];

    if (!q) {
      // Return 2026 leaves first as high-scent entry points
      for (const n of nodes.filter((x) => x.is_leaf).slice(0, 14)) {
        results.push({
          kind: 'node',
          id: n.id,
          title: n.name,
          meta: `${getLineage(n.os_lineage).shortLabel} · ${n.year} · ${(n.scent_tags || []).slice(0, 3).join(' · ')}`,
          score: 100,
          item: n,
        });
      }
      return results;
    }

    for (const n of nodes) {
      let score = 0;
      const nameL = n.name.toLowerCase();
      const shortL = n.short_label.toLowerCase();
      const tagsL = (n.scent_tags || []).join(' ').toLowerCase();
      const sumL = (n.summary || '').toLowerCase();
      const anchorsL = (n.reconstruction_spec?.source_code_anchors || []).join(' ').toLowerCase();

      if (shortL === q || n.id === q) score += 120;
      else if (nameL.includes(q) || shortL.includes(q)) score += 80;
      if (tagsL.includes(q)) score += 50;
      if (anchorsL.includes(q)) score += 40;
      if (sumL.includes(q) || (n.divergence_note || '').toLowerCase().includes(q)) score += 20;
      if (String(n.year) === q) score += 35;
      if (n.is_leaf && score > 0) score += 10;

      if (score > 0) {
        results.push({
          kind: 'node',
          id: n.id,
          title: n.name,
          meta: `${getLineage(n.os_lineage).shortLabel} · ${n.year}${n.is_leaf ? ' · 2026 LEAF' : ''} · ${(n.scent_tags || []).slice(0, 3).join(' · ')}`,
          score,
          item: n,
        });
      }
    }

    for (const hw of hwPrimitives) {
      const hay = `${hw.id} ${hw.name} ${hw.architecture_family} ${(hw.registers_and_instructions || []).join(' ')} ${hw.isa_contract}`.toLowerCase();
      if (hay.includes(q)) {
        results.push({
          kind: 'hardware',
          id: hw.id,
          title: hw.name,
          meta: `Hardware Primitive · ${hw.architecture_family} · ${hw.introduced_year}`,
          score: hw.name.toLowerCase().includes(q) ? 70 : 30,
          item: hw,
        });
      }
    }

    for (const th of formalCatalog) {
      const hay = `${th.engine} ${th.module} ${th.theorem} ${th.statement}`.toLowerCase();
      if (hay.includes(q)) {
        results.push({
          kind: 'theorem',
          id: `${th.engine}:${th.theorem}`,
          title: `${th.theorem} (${th.engine})`,
          meta: `${th.module} · ${th.statement.slice(0, 80)}`,
          score: th.theorem.toLowerCase().includes(q) ? 65 : 25,
          item: th,
        });
      }
    }

    results.sort((a, b) => b.score - a.score || a.title.localeCompare(b.title));
    return results.slice(0, 28);
  }

  /**
   * Computes Edward Tufte Small Multiples defense profiles for 10 canonical OS architectures
   * across all 8 exploit categories and 6 historical eras.
   */
  function buildSmallMultiplesProfiles() {
    const isFuchsiaNode = (n) => n.os_lineage === 'microkernel_formal' && /fuchsia|zircon|starnix/i.test(`${n.id} ${n.name}`);
    const isSel4Node = (n) => n.os_lineage === 'microkernel_formal' && !isFuchsiaNode(n);

    const cohorts = [
      {
        id: 'xnu_darwin',
        label: 'XNU / Darwin',
        hue: getLineage('xnu_darwin').hue,
        thesis: 'Vertical silicon TCB: KTRR→PPL→GL2 SPTM, PAC, kalloc_type, MIE & Exclaves.',
        predicate: (n) => n.os_lineage === 'xnu_darwin',
      },
      {
        id: 'linux_mainline',
        label: 'Linux (KSPP / Google / Rust)',
        hue: getLineage('linux').hue,
        thesis: 'Multi-arch KSPP, FineIBT/KCFI, SLAB_BUCKETS/SLAB_VIRTUAL, pKVM, gVisor & Rust.',
        predicate: (n) => n.os_lineage === 'linux' && !isLinuxPaxNode(n),
      },
      {
        id: 'linux_pax',
        label: 'Linux (PaX / grsec)',
        hue: 'var(--hue-linux-pax)',
        thesis: 'Out-of-tree pioneer: ASLR, PAGEEXEC, KERNEXEC, UDEREF, RAP & AUTOSLAB.',
        predicate: (n) => isLinuxPaxNode(n),
      },
      {
        id: 'openbsd',
        label: 'OpenBSD',
        hue: getLineage('openbsd').hue,
        thesis: 'Default-on minimalism: W^X, KARL, pledge/unveil, mimmutable & pinsyscalls.',
        predicate: (n) => n.os_lineage === 'openbsd',
      },
      {
        id: 'freebsd',
        label: 'FreeBSD',
        hue: getLineage('freebsd').hue,
        thesis: 'Composable policy & object confinement: Jails, MAC Framework & Capsicum.',
        predicate: (n) => n.os_lineage === 'freebsd',
      },
      {
        id: 'cheri',
        label: 'CHERI (CheriBSD / CHERIoT)',
        hue: getLineage('cheri').hue,
        thesis: '128+1 & 64+1 hardware-tagged capabilities: spatial safety, compartments & revokers.',
        predicate: (n) => n.os_lineage === 'cheri',
      },
      {
        id: 'sel4_kataos',
        label: 'seL4 / KataOS & OpenTitan',
        hue: getLineage('microkernel_formal').hue,
        thesis: 'Isabelle/HOL verified microkernel, MCS, Microkit/LionsOS, KataOS & OpenTitan/Caliptra RoT.',
        predicate: isSel4Node,
      },
      {
        id: 'fuchsia_zircon',
        label: 'Fuchsia / Zircon (Google)',
        hue: 'var(--hue-fuchsia)',
        thesis: 'Object-capability microkernel, CFv2 routing, DFv2 userspace drivers & Starnix.',
        predicate: isFuchsiaNode,
      },
      {
        id: 'xous_rust',
        label: 'Xous (Greenfield Rust / Baochip-1x)',
        hue: getLineage('xous').hue,
        thesis: 'Greenfield pure-Rust microkernel (zero seL4/C heritage): zero-libc std, Sv32 lending, PDDB & 22nm IRIS silicon.',
        predicate: (n) => n.os_lineage === 'xous',
      },
      {
        id: 'windows_nt',
        label: 'Windows NT / VBS',
        hue: getLineage('windows_nt').hue,
        thesis: 'Hyper-V VTL1 HVCI/KDP, kCFG/kXFG, kCET shadow stack, Segment Heap & Rust in NT.',
        predicate: (n) => n.os_lineage === 'windows_nt',
      },
    ];

    return cohorts.map((c) => {
      const cohortNodes = nodes.filter(c.predicate);
      const leafCount = cohortNodes.filter((n) => n.is_leaf).length;

      // Normalized strength per exploit category (0..5 scale, identically scaled across all 8 multiples!)
      const categoryScores = EXPLOIT_CATEGORIES.map((cat) => {
        const matching = cohortNodes.filter((n) => (n.categories || []).includes(cat.id));
        if (matching.length === 0) return { id: cat.id, shortLabel: cat.shortLabel, score: 0, count: 0, maxTier: null };
        const bestBlast = Math.max(...matching.map((n) => n.blast_radius_reduction || 1));
        const hasHwCap = matching.some((n) => n.hardware_coupling_tier === 'hardware_capability' || n.hardware_coupling_tier === 'formal_proof');
        const hasBelowKernel = matching.some((n) => n.hardware_coupling_tier === 'custom_silicon_tcb');
        const breadthBonus = Math.min(0.6, (matching.length - 1) * 0.15);
        const score = Math.min(5, bestBlast + breadthBonus * 0.4);
        return {
          id: cat.id,
          shortLabel: cat.shortLabel,
          score: Number(score.toFixed(2)),
          count: matching.length,
          maxTier: hasHwCap ? 'hardware_capability' : (hasBelowKernel ? 'custom_silicon_tcb' : matching[0].hardware_coupling_tier),
        };
      });

      // Chronological cumulative hardening sparkline (1995..2026 in 8 bins)
      const years = [1995, 2000, 2005, 2010, 2015, 2020, 2023, 2026];
      const sparkline = years.map((yr) => ({
        year: yr,
        cumulative: cohortNodes.filter((n) => n.year <= yr).length,
      }));

      // Dominant hardware coupling tier distribution
      const hwCounts = {};
      for (const n of cohortNodes) {
        hwCounts[n.hardware_coupling_tier] = (hwCounts[n.hardware_coupling_tier] || 0) + 1;
      }

      return {
        ...c,
        nodes: cohortNodes,
        nodeCount: cohortNodes.length,
        leafCount,
        categoryScores,
        sparkline,
        hwCounts,
      };
    });
  }

  return {
    corpus,
    z3Matrix,
    eras,
    eraById,
    hwPrimitives,
    hwById,
    exploitClasses,
    exploitClassById,
    sources,
    sourceById,
    claims,
    claimById,
    claimsByNode,
    nodes,
    nodeById,
    edges,
    crossLinks,
    outEdges,
    inEdges,
    nodeCrossLinks,
    formalCatalog,
    lineagesPresent: OS_LINEAGES.filter((l) => nodes.some((n) => n.os_lineage === l.id)),
    getAncestorsAndDescendants,
    getSemiLatticeMembership,
    getTheoremsForNode,
    filterNodes,
    searchAtlas,
    buildSmallMultiplesProfiles,
  };
}

function inferEngineFromRef(ref) {
  const s = String(ref || '').toLowerCase();
  if (s.includes('tla') || s.includes('spec') || s.includes('invariant')) return 'TLA+';
  if (s.includes('hol') || s.includes('lcf')) return 'HOL';
  if (s.includes('z3') || s.includes('smt')) return 'Z3';
  return 'Lean 4';
}
