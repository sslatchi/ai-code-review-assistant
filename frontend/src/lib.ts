import type { Finding, Severity } from "./types";

export const SEVERITY_ORDER: Record<Severity, number> = { high: 0, medium: 1, low: 2 };

export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort(
    (a, b) =>
      SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] ||
      a.file.localeCompare(b.file) ||
      a.line - b.line,
  );
}

export function groupByFile(findings: Finding[]): [string, Finding[]][] {
  const groups = new Map<string, Finding[]>();
  for (const f of sortFindings(findings)) {
    const list = groups.get(f.file) ?? [];
    list.push(f);
    groups.set(f.file, list);
  }
  return [...groups.entries()];
}

/** The most severe finding on each line, for highlighting the code view. */
export function worstByLine(findings: Finding[]): Map<number, Severity> {
  const out = new Map<number, Severity>();
  for (const f of findings) {
    const cur = out.get(f.line);
    if (!cur || SEVERITY_ORDER[f.severity] < SEVERITY_ORDER[cur]) out.set(f.line, f.severity);
  }
  return out;
}

export function findingKey(f: Finding): string {
  return `${f.file}:${f.line}:${f.rule_id}:${f.title}`;
}

export function pluralize(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? "" : "s"}`;
}
