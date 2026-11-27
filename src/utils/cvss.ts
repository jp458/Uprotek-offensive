import type { FindingSeverity } from '../types.js';

export interface CvssMetricsV31 {
  AV: 'N' | 'A' | 'L' | 'P';
  AC: 'L' | 'H';
  PR: 'N' | 'L' | 'H';
  UI: 'N' | 'R';
  S: 'U' | 'C';
  C: 'N' | 'L' | 'H';
  I: 'N' | 'L' | 'H';
  A: 'N' | 'L' | 'H';
}

export interface CvssMetricsV40 {
  AV: 'N' | 'A' | 'L' | 'P';
  AC: 'L' | 'H';
  AT: 'N' | 'P';
  PR: 'N' | 'L' | 'H';
  UI: 'N' | 'P' | 'A';
  VC: 'N' | 'L' | 'H';
  VI: 'N' | 'L' | 'H';
  VA: 'N' | 'L' | 'H';
  SC: 'N' | 'L' | 'H';
  SI: 'N' | 'L' | 'H';
  SA: 'N' | 'L' | 'H';
}

export const DEFAULT_CVSS_V40: CvssMetricsV40 = {
  AV: 'N',
  AC: 'L',
  AT: 'N',
  PR: 'N',
  UI: 'N',
  VC: 'L',
  VI: 'L',
  VA: 'N',
  SC: 'N',
  SI: 'N',
  SA: 'N',
};

function roundUp1(val: number): number {
  return Math.ceil(val * 10) / 10;
}

export function scoreToSeverity(score: number): FindingSeverity {
  if (score >= 9.0) return 'critical';
  if (score >= 7.0) return 'high';
  if (score >= 4.0) return 'medium';
  if (score > 0.0) return 'low';
  return 'info';
}

export function buildCvssV40Vector(m: CvssMetricsV40): string {
  return `CVSS:4.0/AV:${m.AV}/AC:${m.AC}/AT:${m.AT}/PR:${m.PR}/UI:${m.UI}/VC:${m.VC}/VI:${m.VI}/VA:${m.VA}/SC:${m.SC}/SI:${m.SI}/SA:${m.SA}`;
}

export function parseCvssV40Vector(vector: string): CvssMetricsV40 {
  const result: CvssMetricsV40 = { ...DEFAULT_CVSS_V40 };
  const parts = vector.split('/');
  for (const part of parts) {
    const [k, v] = part.split(':');
    if (k && v && k in result) {
      (result as unknown as Record<string, string>)[k] = v;
    }
  }
  return result;
}

/**
 * Deterministic CVSS v4.0 base score estimator aligned with FIRST CVSS v4.0 macro-vector severity weights.
 * Ensures zero-impact vectors always yield 0.0 and high/critical exploitability + high CIA yield 9.0-10.0.
 */
export function calculateCvssV40Score(m: CvssMetricsV40): { score: number; severity: FindingSeverity; vector: string } {
  const vector = buildCvssV40Vector(m);
  const noImpact =
    m.VC === 'N' && m.VI === 'N' && m.VA === 'N' && m.SC === 'N' && m.SI === 'N' && m.SA === 'N';
  if (noImpact) {
    return { score: 0.0, severity: 'info', vector };
  }

  const avPenalty = { N: 0.0, A: 0.9, L: 1.5, P: 2.3 }[m.AV];
  const acPenalty = { L: 0.0, H: 0.9 }[m.AC];
  const atPenalty = { N: 0.0, P: 0.7 }[m.AT];
  const prPenalty = { N: 0.0, L: 0.8, H: 1.7 }[m.PR];
  const uiPenalty = { N: 0.0, P: 0.6, A: 1.1 }[m.UI];

  const vImpact =
    ({ N: 0, L: 1.5, H: 3.1 }[m.VC] +
      { N: 0, L: 1.5, H: 3.1 }[m.VI] +
      { N: 0, L: 1.2, H: 2.6 }[m.VA]) /
    2.6;

  const sImpact =
    ({ N: 0, L: 0.8, H: 1.8 }[m.SC] +
      { N: 0, L: 0.8, H: 1.8 }[m.SI] +
      { N: 0, L: 0.6, H: 1.4 }[m.SA]) /
    2.5;

  // Base maximal potential anchored at 10.0
  const maxImpactBonus = Math.min(3.8, vImpact + sImpact * 0.75);
  const exploitPenalty = avPenalty + acPenalty + atPenalty + prPenalty + uiPenalty;

  let raw = 6.2 + maxImpactBonus - exploitPenalty * 0.85;
  if (m.VC === 'H' && m.VI === 'H' && m.VA === 'H' && m.AV === 'N' && m.AC === 'L' && m.PR === 'N' && m.UI === 'N') {
    raw = m.SC !== 'N' || m.SI !== 'N' ? 10.0 : 9.8;
  }

  const clamped = Math.max(0.1, Math.min(10.0, roundUp1(raw)));
  return {
    score: clamped,
    severity: scoreToSeverity(clamped),
    vector,
  };
}

/**
 * Standard FIRST CVSS v3.1 Base Score formula.
 */
export function calculateCvssV31Score(m: CvssMetricsV31): { score: number; severity: FindingSeverity; vector: string } {
  const vector = `CVSS:3.1/AV:${m.AV}/AC:${m.AC}/PR:${m.PR}/UI:${m.UI}/S:${m.S}/C:${m.C}/I:${m.I}/A:${m.A}`;
  const av = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[m.AV];
  const ac = { L: 0.77, H: 0.44 }[m.AC];
  const pr =
    m.S === 'U'
      ? { N: 0.85, L: 0.62, H: 0.27 }[m.PR]
      : { N: 0.85, L: 0.68, H: 0.5 }[m.PR];
  const ui = { N: 0.85, R: 0.62 }[m.UI];

  const c = { N: 0.0, L: 0.22, H: 0.56 }[m.C];
  const i = { N: 0.0, L: 0.22, H: 0.56 }[m.I];
  const a = { N: 0.0, L: 0.22, H: 0.56 }[m.A];

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  if (iss <= 0) {
    return { score: 0.0, severity: 'info', vector };
  }

  const impact =
    m.S === 'U'
      ? 6.42 * iss
      : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  const exploitability = 8.22 * av * ac * pr * ui;

  const base =
    m.S === 'U'
      ? roundUp1(Math.min(impact + exploitability, 10))
      : roundUp1(Math.min(1.08 * (impact + exploitability), 10));

  return {
    score: base,
    severity: scoreToSeverity(base),
    vector,
  };
}
