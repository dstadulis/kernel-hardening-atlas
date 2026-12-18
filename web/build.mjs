#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
/* Kernel Hardening Atlas — Zero-Dependency Static Web Builder & Hygiene Auditor
 *
 * Copies web/index.html, web/styles/**, web/src/**, plus merged data/corpus.json
 * and data/z3_exploit_matrix.json into web/dist/ so the site runs 100% offline
 * from any static HTTP server or `bin/kha-atlas serve` with zero CDN dependencies.
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const WEB_DIR = __dirname;
const DIST_DIR = path.join(WEB_DIR, 'dist');
const DATA_DIR = path.join(REPO_ROOT, 'data');

const EXTERNAL_CDN_PATTERN = /https?:\/\/(fonts\.googleapis\.com|fonts\.gstatic\.com|cdn\.jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com)/i;
const PII_PATTERNS = [
  /\/Users\/[A-Za-z0-9._-]+\//,
  /\.gemini\//,
];
const DISALLOWED_TERM_PATTERN = new RegExp('\\b' + 'al' + 'ien\\b', 'i');

function copyRecursive(src, dst) {
  const stat = fs.statSync(src);
  if (stat.isDirectory()) {
    fs.mkdirSync(dst, { recursive: true });
    for (const entry of fs.readdirSync(src)) {
      copyRecursive(path.join(src, entry), path.join(dst, entry));
    }
  } else {
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    fs.copyFileSync(src, dst);
  }
}

function collectFiles(dir, acc = []) {
  if (!fs.existsSync(dir)) return acc;
  for (const entry of fs.readdirSync(dir)) {
    const full = path.join(dir, entry);
    if (fs.statSync(full).isDirectory()) collectFiles(full, acc);
    else acc.push(full);
  }
  return acc;
}

function main() {
  // 1. Clean and rebuild web/dist/
  fs.rmSync(DIST_DIR, { recursive: true, force: true });
  fs.mkdirSync(DIST_DIR, { recursive: true });

  fs.copyFileSync(path.join(WEB_DIR, 'index.html'), path.join(DIST_DIR, 'index.html'));
  copyRecursive(path.join(WEB_DIR, 'styles'), path.join(DIST_DIR, 'styles'));
  copyRecursive(path.join(WEB_DIR, 'src'), path.join(DIST_DIR, 'src'));

  // 2. Copy live corpus & Z3 exploit matrix when present
  const distDataDir = path.join(DIST_DIR, 'data');
  fs.mkdirSync(distDataDir, { recursive: true });

  const dataFiles = ['corpus.json', 'z3_exploit_matrix.json'];
  const copiedData = [];
  for (const fname of dataFiles) {
    const srcPath = path.join(DATA_DIR, fname);
    if (fs.existsSync(srcPath)) {
      const raw = fs.readFileSync(srcPath, 'utf8');
      // Validate valid JSON during build
      JSON.parse(raw);
      fs.copyFileSync(srcPath, path.join(distDataDir, fname));
      copiedData.push(fname);
    }
  }

  // 3. Syntax-check every JS module with Node
  const distFiles = collectFiles(DIST_DIR);
  let jsChecked = 0;
  for (const file of distFiles) {
    if (file.endsWith('.js') || file.endsWith('.mjs')) {
      execFileSync(process.execPath, ['--check', file], { stdio: 'pipe' });
      jsChecked += 1;
    }
  }

  // 4. Hygiene check: zero external CDN links & zero PII in web source assets
  for (const file of distFiles) {
    if (file.startsWith(distDataDir)) continue; // Data JSON legitimately holds archival source URLs
    const text = fs.readFileSync(file, 'utf8');
    if (EXTERNAL_CDN_PATTERN.test(text)) {
      throw new Error(`External CDN dependency detected in ${path.relative(REPO_ROOT, file)}`);
    }
    for (const rx of PII_PATTERNS) {
      if (rx.test(text)) {
        throw new Error(`Workstation path/PII pattern ${rx} detected in ${path.relative(REPO_ROOT, file)}`);
      }
    }
    if (DISALLOWED_TERM_PATTERN.test(text)) {
      throw new Error(`Deprecated terminology detected in ${path.relative(REPO_ROOT, file)}`);
    }
  }

  // 5. Write deterministic manifest for verification
  const manifest = {
    built_files: distFiles.map((f) => path.relative(DIST_DIR, f)).sort(),
    js_modules_checked: jsChecked,
    bundled_data: copiedData,
  };
  fs.writeFileSync(path.join(DIST_DIR, 'build_manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`);

  console.log(
    `[web/build] OK: ${manifest.built_files.length} files -> web/dist/ ` +
    `(${jsChecked} JS modules syntax-checked; data bundled: ${copiedData.join(', ') || 'none yet'})`
  );

  // 6. Run automated geometry, semiotics, and live corpus smoke tests unless nested
  if (process.env.KHA_WEB_BUILDING !== '1') {
    const testFile = path.join(WEB_DIR, 'test', 'smoke.test.mjs');
    if (fs.existsSync(testFile)) {
      execFileSync(process.execPath, ['--test', testFile], {
        stdio: 'inherit',
        env: { ...process.env, KHA_WEB_BUILDING: '1' },
      });
    }
  }
}

main();
