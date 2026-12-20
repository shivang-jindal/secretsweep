export type Severity = "low" | "medium" | "high" | "critical";

export const SEVERITIES: readonly Severity[] = ["low", "medium", "high", "critical"];

export const SEVERITY_RANK: Record<Severity, number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export interface Finding {
  rule: string;
  severity: Severity;
  /** Path relative to the scan root, always with forward slashes. */
  file: string;
  /** 1-based line number. */
  line: number;
  /** 1-based column of the secret. */
  column: number;
  /** Snippet with the middle of the secret replaced by asterisks. */
  masked: string;
  /** What to do about it: rotate, then purge history. */
  fix: string;
}

export interface ScanResult {
  findings: readonly Finding[];
  filesScanned: number;
  filesSkipped: number;
  /** Findings hidden by the baseline file (accepted). */
  suppressed: number;
  /** Findings hidden by the ignore file (not accepted, just ignored). */
  ignored: number;
}
