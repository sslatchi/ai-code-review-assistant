export type Severity = "high" | "medium" | "low";
export type Language = "auto" | "python" | "javascript" | "typescript";

export interface ReviewRequest {
  code?: string;
  diff?: string;
  filename?: string;
  language: Language;
  llm: boolean;
}

export interface Finding {
  rule_id: string;
  source: "rule" | "llm";
  severity: Severity;
  title: string;
  message: string;
  fix: string | null;
  cwe: string | null;
  file: string;
  line: number;
  snippet: string;
}

export interface ReviewReport {
  summary: { total: number; high: number; medium: number; low: number; files: number };
  findings: Finding[];
  llm: {
    enabled: boolean;
    status: "ok" | "skipped" | "not_configured" | "error";
    model: string | null;
    detail: string | null;
  };
}
