import type { Finding } from "../types";

interface Props {
  finding: Finding;
  selected: boolean;
  onSelect: () => void;
}

export function FindingCard({ finding: f, selected, onSelect }: Props) {
  return (
    <li className={`finding${selected ? " is-selected" : ""}`}>
      <button type="button" className="finding-head" onClick={onSelect} aria-pressed={selected}>
        <span className={`sev sev-${f.severity}`}>{f.severity}</span>
        <span className="finding-title">{f.title}</span>
        <span className="finding-where">line {f.line}</span>
      </button>
      <p className="finding-msg">{f.message}</p>
      {f.snippet && <pre className="snippet snippet-bad">{f.snippet}</pre>}
      {f.fix && (
        <>
          <p className="fix-label">Suggested fix</p>
          <pre className="snippet snippet-fix">{f.fix}</pre>
        </>
      )}
      <p className="finding-meta">
        {f.source === "llm" ? "AI review" : `Rule ${f.rule_id}`}
        {f.cwe && (
          <>
            {" "}
            ·{" "}
            <a href={`https://cwe.mitre.org/data/definitions/${f.cwe.replace("CWE-", "")}.html`} target="_blank" rel="noreferrer">
              {f.cwe}
            </a>
          </>
        )}
      </p>
    </li>
  );
}
