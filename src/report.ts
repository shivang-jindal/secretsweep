import { ruleById, type Rule } from "./rules.ts";
import { SEVERITIES, type Finding, type ScanResult, type Severity } from "./types.ts";
import { VERSION } from "./version.ts";

const SARIF_LEVEL: Record<Severity, "error" | "warning" | "note"> = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
};

/** GitHub code scanning shows this as the CVSS-like severity of a rule. */
const SECURITY_SEVERITY: Record<Severity, string> = {
  critical: "9.5",
  high: "8.0",
  medium: "5.5",
  low: "3.0",
};

function countBySeverity(findings: readonly Finding[]): Record<Severity, number> {
  const counts: Record<Severity, number> = { low: 0, medium: 0, high: 0, critical: 0 };
  for (const finding of findings) counts[finding.severity] += 1;
  return counts;
}

function summaryLine(result: ScanResult): string {
  const counts = countBySeverity(result.findings);
  const parts = SEVERITIES.filter((severity) => counts[severity] > 0)
    .reverse()
    .map((severity) => `${counts[severity]} ${severity}`);
  const fileWord = result.filesScanned === 1 ? "file" : "files";
  const suppressed = result.suppressed > 0 ? `, ${result.suppressed} suppressed by baseline` : "";
  const ignored = result.ignored > 0 ? `, ${result.ignored} ignored by ignore file` : "";
  if (result.findings.length === 0) {
    return `No findings in ${result.filesScanned} ${fileWord} scanned${suppressed}${ignored}.`;
  }
  return `${result.findings.length} finding(s) (${parts.join(", ")}) in ${result.filesScanned} ${fileWord} scanned${suppressed}${ignored}.`;
}

export function formatText(result: ScanResult): string {
  const lines: string[] = [];
  for (const finding of result.findings) {
    lines.push(
      `${finding.file}:${finding.line}:${finding.column}  ${finding.severity.padEnd(8)}  ${finding.rule.padEnd(22)}  ${finding.masked}`,
    );
    lines.push(`    fix: ${finding.fix}`);
  }
  lines.push(summaryLine(result));
  return lines.join("\n");
}

export function formatJson(result: ScanResult): string {
  return JSON.stringify(
    {
      tool: "secretsweep",
      version: VERSION,
      findings: result.findings,
      summary: {
        filesScanned: result.filesScanned,
        filesSkipped: result.filesSkipped,
        findings: result.findings.length,
        suppressed: result.suppressed,
        ignored: result.ignored,
        bySeverity: countBySeverity(result.findings),
      },
    },
    null,
    2,
  );
}

export function formatSarif(result: ScanResult): string {
  const usedRules = new Map<string, Rule>();
  for (const finding of result.findings) {
    const rule = ruleById(finding.rule);
    if (rule !== undefined && !usedRules.has(rule.id)) usedRules.set(rule.id, rule);
  }
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "secretsweep",
            informationUri: "https://github.com/shivang-jindal/secretsweep",
            version: VERSION,
            rules: [...usedRules.values()].map((rule) => ({
              id: rule.id,
              name: rule.title,
              shortDescription: { text: rule.title },
              help: { text: rule.fix },
              defaultConfiguration: { level: SARIF_LEVEL[rule.severity] },
              properties: {
                "security-severity": SECURITY_SEVERITY[rule.severity],
                tags: ["security", "secret"],
              },
            })),
          },
        },
        results: result.findings.map((finding) => ({
          ruleId: finding.rule,
          level: SARIF_LEVEL[finding.severity],
          message: { text: `${finding.rule}: ${finding.masked}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: finding.file, uriBaseId: "%SRCROOT%" },
                region: { startLine: finding.line, startColumn: finding.column },
              },
            },
          ],
          partialFingerprints: {
            "secretsweepFingerprint/v1": `${finding.rule}|${finding.file}|${finding.masked}`,
          },
        })),
        properties: {
          filesScanned: result.filesScanned,
          suppressed: result.suppressed,
          ignored: result.ignored,
        },
      },
    ],
  };
  return JSON.stringify(sarif, null, 2);
}
