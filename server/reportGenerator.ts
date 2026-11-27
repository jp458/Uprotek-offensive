import { Document, HeadingLevel, Packer, Paragraph, TextRun } from 'docx';
import { jsPDF } from 'jspdf';
import type {
  AuditLogEntry,
  ClientWorkspace,
  Finding,
  Language,
  Mission,
  PublishedReport,
} from '../src/types.js';

interface ReportBundle {
  workspace: ClientWorkspace;
  mission: Mission;
  findings: Finding[];
  auditLogs: AuditLogEntry[];
  report: PublishedReport;
  language: Language;
}

const SEVERITY_ORDER: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

function getConfirmedFindings(findings: Finding[]): Finding[] {
  return [...findings]
    .filter((f) => f.status !== 'false_positive' && (f.confidence === 'confirmed' || Boolean(f.humanValidatedBy)))
    .sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9));
}

function getReviewWatermark(report: PublishedReport, lang: Language): string | null {
  if (report.reviewStatus === 'approved') return null;
  return lang === 'fr' ? 'BROUILLON — NON VALIDÉ EN RELECTURE' : 'DRAFT — PENDING PEER REVIEW';
}

export function generatePdfBuffer(bundle: ReportBundle): Buffer {
  const { workspace, mission, findings, auditLogs, report, language } = bundle;
  const isFr = language === 'fr';
  const confirmed = getConfirmedFindings(findings);
  const watermark = getReviewWatermark(report, language);

  const doc = new jsPDF({ unit: 'pt', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const margin = 48;
  const maxWidth = pageWidth - margin * 2;
  let y = 60;

  const addWatermarkIfDraft = () => {
    if (!watermark) return;
    doc.saveGraphicsState();
    doc.setTextColor(220, 38, 38);
    doc.setFontSize(22);
    doc.text(watermark, pageWidth / 2, 34, { align: 'center' });
    doc.restoreGraphicsState();
    doc.setTextColor(15, 23, 42);
  };

  const ensureSpace = (needed = 48) => {
    if (y + needed > pageHeight - 54) {
      doc.addPage();
      y = 64;
      addWatermarkIfDraft();
    }
  };

  const writeHeading = (text: string) => {
    ensureSpace(44);
    y += 10;
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(13);
    doc.setTextColor(14, 116, 144);
    doc.text(text, margin, y);
    y += 18;
    doc.setTextColor(15, 23, 42);
  };

  const writeBody = (text: string, bold = false, size = 10) => {
    doc.setFont('helvetica', bold ? 'bold' : 'normal');
    doc.setFontSize(size);
    const lines = doc.splitTextToSize(text, maxWidth) as string[];
    for (const line of lines) {
      ensureSpace(16);
      doc.text(line, margin, y);
      y += 14;
    }
  };

  // 1. Cover & Classification
  addWatermarkIfDraft();
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(20);
  doc.setTextColor(15, 23, 42);
  doc.text('uProtek', margin, y);
  y += 26;
  doc.setFontSize(16);
  doc.text(
    isFr ? "Rapport de Test d'Intrusion" : 'Penetration Testing Report',
    margin,
    y
  );
  y += 22;
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(11);
  doc.text(`${workspace.name} — ${mission.title} (${mission.code})`, margin, y);
  y += 16;
  doc.setFontSize(9.5);
  doc.text(
    `${isFr ? 'Classification : Confidentiel' : 'Classification: Confidential'} | Version ${report.version} | ${new Date(report.publishedAt).toISOString().slice(0, 10)}`,
    margin,
    y
  );
  y += 24;

  // 2. Authorization & Scope Statement
  writeHeading(
    isFr
      ? "2. Déclaration d'autorisation et de périmètre"
      : '2. Authorization and Scope Statement'
  );
  if (mission.authorization) {
    const a = mission.authorization;
    writeBody(`${isFr ? 'Client' : 'Client'}: ${a.clientLegalName} (${a.clientLegalContact})`);
    writeBody(`${isFr ? 'Prestataire / Testeur' : 'Provider / Tester'}: ${a.providerName} / ${a.testerName}`);
    writeBody(`${isFr ? 'Niveau d’intrusion' : 'Intrusion Level'}: ${mission.intrusionLevel}/4`);
    writeBody(`${isFr ? 'Fenêtre autorisée' : 'Authorized Window'}: ${a.windowStart} -> ${a.windowEnd}`);
    writeBody(`${isFr ? 'Périmètre inclus' : 'In-Scope Targets'}: ${[...a.allowedDomains, ...a.allowedIps, ...a.allowedMobileIds].join(', ') || 'Sandbox'}`);
    writeBody(`${isFr ? 'Exclusions explicites' : 'Explicit Exclusions'}: ${a.exclusions.join(', ') || '-'}`);
    writeBody(`${isFr ? 'Document de référence' : 'Authorization Document'}: ${a.documentFileName} (SHA-256: ${a.documentHashSha256.slice(0, 16)}...)`);
  }

  // 3. Executive Summary
  writeHeading(isFr ? '3. Synthèse de direction' : '3. Executive Summary');
  writeBody(isFr ? report.executiveSummaryFr : report.executiveSummaryEn);

  // 4. Methodology & Standards
  writeHeading(isFr ? '4. Méthodologie et référentiels' : '4. Methodology and Standards');
  const testedCount = mission.playbookChecks.filter((p) => p.status !== 'not_tested').length;
  const totalCount = mission.playbookChecks.length || 1;
  const covPct = Math.round((testedCount / totalCount) * 100);
  writeBody(
    `${isFr ? 'Référentiels' : 'Standards'}: OWASP WSTG v4.2, OWASP MASVS v2 / MASTG, OWASP API Top 10 (2023), PTES, NIST SP 800-115, CVSS v4.0, ISO/IEC 27001:2022.`
  );
  writeBody(
    `${isFr ? 'Couverture réelle du playbook uProtek' : 'Actual Playbook Coverage'}: ${testedCount}/${totalCount} (${covPct}%)`
  );

  // 5. Quantitative Summary
  writeHeading(isFr ? '5. Résumé chiffré' : '5. Quantitative Summary');
  const counts = confirmed.reduce(
    (acc, f) => {
      acc[f.severity] = (acc[f.severity] || 0) + 1;
      return acc;
    },
    { critical: 0, high: 0, medium: 0, low: 0, info: 0 } as Record<string, number>
  );
  writeBody(
    `Critical: ${counts.critical} | High: ${counts.high} | Medium: ${counts.medium} | Low: ${counts.low} | Info: ${counts.info}`
  );

  // 6. Detailed Findings
  writeHeading(isFr ? '6. Constats détaillés' : '6. Detailed Findings');
  if (confirmed.length === 0) {
    writeBody(isFr ? 'Aucun constat confirmé ou validé.' : 'No confirmed or validated findings.');
  }
  for (const f of confirmed) {
    ensureSpace(90);
    writeBody(
      `[${f.referenceCode}] ${isFr ? f.title : f.titleEn || f.title} — ${f.severity.toUpperCase()} (CVSS ${f.cvssScore})`,
      true,
      11
    );
    writeBody(
      `${isFr ? 'Actif' : 'Asset'}: ${f.affectedAsset} | ${f.cweId} | ${f.owaspCategory}${f.masvsControl ? ` | ${f.masvsControl}` : ''} | ISO 27001: ${f.iso27001Controls.join(', ')}`
    );
    writeBody(`${isFr ? 'Vecteur' : 'Vector'}: ${f.cvssVector}`);
    writeBody(`${isFr ? 'Description' : 'Description'}: ${isFr ? f.technicalDescription : f.technicalDescriptionEn || f.technicalDescription}`);
    writeBody(`${isFr ? 'Preuve' : 'Evidence'}: ${f.evidenceSummary}`);
    writeBody(`${isFr ? 'Recommandation' : 'Recommendation'}: ${isFr ? f.recommendation : f.recommendationEn || f.recommendation}`);
    y += 6;
  }

  // 7. Attack Chains
  writeHeading(isFr ? "7. Chaînes d'attaque identifiées" : '7. Identified Attack Chains');
  if (mission.attackChains.length === 0) {
    writeBody(isFr ? "Aucune chaîne d'attaque composite modélisée." : 'No composite attack chains modeled.');
  } else {
    for (const c of mission.attackChains) {
      writeBody(`${c.title} (${c.findingIds.length} constats) — ${c.resultingImpact}`, true);
      writeBody(c.description);
    }
  }

  // 8. Remediation Plan
  writeHeading(isFr ? '8. Plan de remédiation priorisé' : '8. Prioritized Remediation Plan');
  const quickWins = confirmed.filter((f) => f.remediationEffort === 'quick_win');
  const shortTerm = confirmed.filter((f) => f.remediationEffort === 'short_term');
  const longTerm = confirmed.filter((f) => f.remediationEffort === 'long_term');
  writeBody(`Quick Wins (${quickWins.length}): ${quickWins.map((f) => f.referenceCode).join(', ') || '-'}`);
  writeBody(`${isFr ? 'Court terme' : 'Short Term'} (${shortTerm.length}): ${shortTerm.map((f) => f.referenceCode).join(', ') || '-'}`);
  writeBody(`${isFr ? 'Long terme' : 'Long Term'} (${longTerm.length}): ${longTerm.map((f) => f.referenceCode).join(', ') || '-'}`);

  // 9. Positive Observations
  writeHeading(isFr ? '9. Points positifs observés' : '9. Positive Security Observations');
  const positives = isFr ? report.positivePointsFr : report.positivePointsEn;
  for (const p of positives) writeBody(`- ${p}`);

  // 10. Test Limitations
  writeHeading(isFr ? '10. Limites du test' : '10. Assessment Limitations');
  const limits = isFr ? report.limitationsFr : report.limitationsEn;
  for (const l of limits) writeBody(`- ${l}`);

  // 11. Appendix: Audit Log
  writeHeading(isFr ? "11. Annexe — Journal d'audit horodaté" : '11. Appendix — Timestamped Audit Log');
  for (const log of auditLogs.slice(-25)) {
    writeBody(`${log.timestamp} | ${log.actorName} | ${log.action} | ${log.target} | ${log.result}`, false, 8.5);
  }

  const arrayBuffer = doc.output('arraybuffer');
  return Buffer.from(arrayBuffer);
}

export async function generateDocxBuffer(bundle: ReportBundle): Promise<Buffer> {
  const { workspace, mission, findings, auditLogs, report, language } = bundle;
  const isFr = language === 'fr';
  const confirmed = getConfirmedFindings(findings);
  const watermark = getReviewWatermark(report, language);

  const children: Paragraph[] = [];

  if (watermark) {
    children.push(
      new Paragraph({
        children: [new TextRun({ text: watermark, bold: true, color: 'DC2626', size: 28 })],
      })
    );
  }

  children.push(
    new Paragraph({
      text: `uProtek — ${isFr ? "Rapport de Test d'Intrusion" : 'Penetration Testing Report'}`,
      heading: HeadingLevel.TITLE,
    }),
    new Paragraph({
      text: `${workspace.name} · ${mission.title} (${mission.code}) · v${report.version}`,
    }),
    new Paragraph({
      text: isFr ? "2. Déclaration d'autorisation et de périmètre" : '2. Authorization & Scope Statement',
      heading: HeadingLevel.HEADING_1,
    }),
    new Paragraph({
      text: mission.authorization
        ? `${mission.authorization.clientLegalName} | ${mission.authorization.windowStart} -> ${mission.authorization.windowEnd} | Scope: ${[...mission.authorization.allowedDomains, ...mission.authorization.allowedMobileIds].join(', ')}`
        : '-',
    }),
    new Paragraph({
      text: isFr ? '3. Synthèse de direction' : '3. Executive Summary',
      heading: HeadingLevel.HEADING_1,
    }),
    new Paragraph({ text: isFr ? report.executiveSummaryFr : report.executiveSummaryEn }),
    new Paragraph({
      text: isFr ? '6. Constats détaillés' : '6. Detailed Findings',
      heading: HeadingLevel.HEADING_1,
    })
  );

  for (const f of confirmed) {
    children.push(
      new Paragraph({
        text: `[${f.referenceCode}] ${isFr ? f.title : f.titleEn || f.title} (${f.severity.toUpperCase()} — CVSS ${f.cvssScore})`,
        heading: HeadingLevel.HEADING_2,
      }),
      new Paragraph({
        text: `${f.cweId} | ${f.owaspCategory}${f.masvsControl ? ` | ${f.masvsControl}` : ''} | ISO 27001: ${f.iso27001Controls.join(', ')}`,
      }),
      new Paragraph({
        text: `${isFr ? 'Description' : 'Description'}: ${isFr ? f.technicalDescription : f.technicalDescriptionEn || f.technicalDescription}`,
      }),
      new Paragraph({
        text: `${isFr ? 'Preuve' : 'Evidence'}: ${f.evidenceSummary}`,
      }),
      new Paragraph({
        text: `${isFr ? 'Recommandation' : 'Recommendation'}: ${isFr ? f.recommendation : f.recommendationEn || f.recommendation}`,
      })
    );
  }

  children.push(
    new Paragraph({
      text: isFr ? '9. Points positifs & 10. Limites' : '9. Positive Points & 10. Limitations',
      heading: HeadingLevel.HEADING_1,
    }),
    ...(isFr ? report.positivePointsFr : report.positivePointsEn).map((p) => new Paragraph({ text: `+ ${p}` })),
    ...(isFr ? report.limitationsFr : report.limitationsEn).map((l) => new Paragraph({ text: `- ${l}` })),
    new Paragraph({
      text: isFr ? "11. Annexe — Journal d'audit" : '11. Appendix — Audit Log',
      heading: HeadingLevel.HEADING_1,
    }),
    ...auditLogs.slice(-20).map(
      (a) => new Paragraph({ text: `${a.timestamp} | ${a.actorName} | ${a.action} | ${a.target} | ${a.result}` })
    )
  );

  const doc = new Document({ sections: [{ children }] });
  return Packer.toBuffer(doc);
}

export function generateSarifJson(bundle: ReportBundle): object {
  const confirmed = getConfirmedFindings(bundle.findings);
  return {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'uProtek Offensive',
            informationUri: 'https://uprotek.internal',
            rules: confirmed.map((f) => ({
              id: f.referenceCode,
              name: f.cweId,
              shortDescription: { text: f.title },
              properties: {
                cvssScore: f.cvssScore,
                cvssVector: f.cvssVector,
                owasp: f.owaspCategory,
              },
            })),
          },
        },
        results: confirmed.map((f) => ({
          ruleId: f.referenceCode,
          level: f.severity === 'critical' || f.severity === 'high' ? 'error' : f.severity === 'medium' ? 'warning' : 'note',
          message: { text: `${f.title} — ${f.technicalDescription}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.affectedAsset },
              },
            },
          ],
        })),
      },
    ],
  };
}

export function generateHtmlReport(bundle: ReportBundle): string {
  const { workspace, mission, findings, report, language } = bundle;
  const isFr = language === 'fr';
  const confirmed = getConfirmedFindings(findings);
  const watermark = getReviewWatermark(report, language);
  const escapeHtml = (s: string) =>
    s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

  return `<!doctype html>
<html lang="${language}">
<head>
<meta charset="utf-8" />
<title>${escapeHtml(workspace.name)} — ${escapeHtml(mission.title)}</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; max-width: 960px; margin: 40px auto; padding: 0 24px; color: #0f172a; line-height: 1.6; }
  .watermark { background: #fef2f2; color: #b91c1c; border: 1px solid #fecaca; padding: 10px 14px; font-weight: 700; margin-bottom: 24px; }
  .section { margin-top: 32px; border-top: 1px solid #e2e8f0; padding-top: 18px; }
  .finding { border: 1px solid #cbd5e1; border-radius: 6px; padding: 16px; margin-bottom: 16px; }
  code, pre { font-family: ui-monospace, monospace; background: #f8fafc; padding: 2px 5px; border-radius: 4px; font-size: 13px; }
  pre { padding: 12px; overflow-x: auto; }
</style>
</head>
<body>
  ${watermark ? `<div class="watermark">${escapeHtml(watermark)}</div>` : ''}
  <h1>uProtek — ${isFr ? "Rapport de Test d'Intrusion" : 'Penetration Testing Report'}</h1>
  <p><strong>${escapeHtml(workspace.name)}</strong> · ${escapeHtml(mission.title)} (${escapeHtml(mission.code)}) · v${escapeHtml(report.version)}</p>
  <div class="section">
    <h2>${isFr ? 'Synthèse de direction' : 'Executive Summary'}</h2>
    <p>${escapeHtml(isFr ? report.executiveSummaryFr : report.executiveSummaryEn)}</p>
  </div>
  <div class="section">
    <h2>${isFr ? 'Constats détaillés' : 'Detailed Findings'} (${confirmed.length})</h2>
    ${confirmed
      .map(
        (f) => `<div class="finding">
      <h3>[${escapeHtml(f.referenceCode)}] ${escapeHtml(isFr ? f.title : f.titleEn || f.title)}</h3>
      <p><strong>${escapeHtml(f.severity.toUpperCase())}</strong> · CVSS ${f.cvssScore} · <code>${escapeHtml(f.cweId)}</code> · ${escapeHtml(f.owaspCategory)}</p>
      <p>${escapeHtml(isFr ? f.technicalDescription : f.technicalDescriptionEn || f.technicalDescription)}</p>
      <pre>${escapeHtml(f.evidenceSummary)}</pre>
      <p><strong>${isFr ? 'Recommandation' : 'Recommendation'}:</strong> ${escapeHtml(isFr ? f.recommendation : f.recommendationEn || f.recommendation)}</p>
    </div>`
      )
      .join('')}
  </div>
</body>
</html>`;
}
