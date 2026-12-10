import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { AI_SUMMARY_PROMPT, DEMO_SOURCE, DEMO_STAGES, PRESENTATION_SLIDES } from '../src/presentationContent.js';

test('interactive presentation contains six ordered slides', () => {
  assert.equal(PRESENTATION_SLIDES.length, 6);
  assert.equal(PRESENTATION_SLIDES[0].eyebrow, 'INTRODUCTION');
  assert.equal(PRESENTATION_SLIDES.at(-1).eyebrow, '05 / TRUST BOUNDARIES');
});

test('live demonstration fixture covers all eight custom security rule families', () => {
  const patterns = [
    /API_KEY\s*=\s*['"]SENTINEL_DEMO_ONLY_NOT_A_REAL_SECRET['"]/, // PY-SEC-001
    /eval\(/, // PY-SEC-002
    /shell=True/, // PY-SEC-003
    /pickle\.loads\(/, // PY-SEC-004
    /cursor\.execute\(query\)/, // PY-SEC-005
    /yaml\.load\(/, // PY-SEC-006
    /hashlib\.md5\(/, // PY-SEC-007
    /verify=False/, // PY-SEC-008
  ];
  for (const pattern of patterns) assert.match(DEMO_SOURCE, pattern);
});

test('live demonstration stages explain the real analysis workflow', () => {
  assert.equal(DEMO_STAGES.length, 5);
  assert.match(DEMO_STAGES[1].detail, /without importing or executing/i);
  assert.match(DEMO_STAGES[3].detail, /separate/i);
  assert.match(DEMO_STAGES[4].detail, /SQLite/i);
});


test('architecture slide only references imported Lucide icons', () => {
  const source = readFileSync(new URL('../src/PresentationMode.jsx', import.meta.url), 'utf8');
  const importBlock = source.match(/import\s*\{([^}]*)\}\s*from\s*'lucide-react';/);
  assert.ok(importBlock, 'Lucide icon import block should exist');
  const imported = new Set(importBlock[1].split(',').map((name) => name.trim()).filter(Boolean));
  const architectureIcons = [...source.matchAll(/\{\s*icon:\s*([A-Z][A-Za-z0-9_]*)/g)].map((match) => match[1]);
  assert.deepEqual(architectureIcons.filter((name) => !imported.has(name)), []);
});

test('AI summary prompt requests grounded executive risk and remediation sections', () => {
  assert.match(AI_SUMMARY_PROMPT, /EXECUTIVE SUMMARY/);
  assert.match(AI_SUMMARY_PROMPT, /RISK OVERVIEW/);
  assert.match(AI_SUMMARY_PROMPT, /TOP PRIORITIES/);
  assert.match(AI_SUMMARY_PROMPT, /RECOMMENDED ACTION PLAN/);
  assert.match(AI_SUMMARY_PROMPT, /LIMITATIONS/);
  assert.ok(AI_SUMMARY_PROMPT.length < 700);
});

test('presentation requests explicit consent before NVIDIA scan summaries', () => {
  const source = readFileSync(new URL('../src/PresentationMode.jsx', import.meta.url), 'utf8');
  assert.match(source, /setAiConsentOpen\(true\)/);
  assert.match(source, /Send to NVIDIA/);
  assert.match(source, /consent: aiMode === 'nvidia' && consentGranted/);
});
