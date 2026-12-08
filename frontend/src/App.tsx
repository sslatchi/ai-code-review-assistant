import { useMemo, useRef, useState } from "react";
import { ApiError, requestReview } from "./api";
import { CodeView } from "./components/CodeView";
import { FindingCard } from "./components/FindingCard";
import { findingKey, groupByFile, pluralize, worstByLine } from "./lib";
import { SAMPLE_CODE, SAMPLE_DIFF } from "./samples";
import type { Language, ReviewReport } from "./types";

type Mode = "code" | "diff";

const LLM_NOTES: Record<ReviewReport["llm"]["status"], string> = {
  ok: "AI review included",
  skipped: "AI review off",
  not_configured: "AI review not set up on the server",
  error: "AI review failed; showing rule results",
};

export default function App() {
  const [mode, setMode] = useState<Mode>("code");
  const [code, setCode] = useState(SAMPLE_CODE);
  const [diff, setDiff] = useState(SAMPLE_DIFF);
  const [filename, setFilename] = useState("app.py");
  const [language, setLanguage] = useState<Language>("auto");
  const [useLlm, setUseLlm] = useState(true);
  const [report, setReport] = useState<ReviewReport | null>(null);
  const [reviewedCode, setReviewedCode] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const inflight = useRef<AbortController | null>(null);

  const input = mode === "code" ? code : diff;

  async function review() {
    inflight.current?.abort();
    const ctrl = new AbortController();
    inflight.current = ctrl;
    setLoading(true);
    setError(null);
    setSelected(null);
    try {
      const body =
        mode === "code"
          ? { code, filename: filename || undefined, language, llm: useLlm }
          : { diff, language, llm: useLlm };
      const result = await requestReview(body, ctrl.signal);
      setReport(result);
      setReviewedCode(mode === "code" ? code : null);
    } catch (err) {
      if ((err as Error).name === "AbortError") return;
      setError(err instanceof ApiError ? err.message : "Something went wrong. Try again.");
    } finally {
      if (inflight.current === ctrl) setLoading(false);
    }
  }

  const groups = useMemo(() => (report ? groupByFile(report.findings) : []), [report]);
  const marks = useMemo(() => worstByLine(report?.findings ?? []), [report]);
  const selectedFinding = report?.findings.find((f) => findingKey(f) === selected) ?? null;

  return (
    <div className="app">
      <header className="top">
        <h1>Code Review Assistant</h1>
        <p>Static security rules plus an AI review pass, merged into one report.</p>
      </header>

      <main className="panes">
        <section className="pane input-pane" aria-label="Code to review">
          <div className="tabs" role="tablist">
            {(["code", "diff"] as const).map((m) => (
              <button key={m} role="tab" aria-selected={mode === m} className="tab" onClick={() => setMode(m)}>
                {m === "code" ? "Whole file" : "Git diff"}
              </button>
            ))}
          </div>

          <div className="fields">
            {mode === "code" && (
              <label className="field">
                File name
                <input id="filename" value={filename} onChange={(e) => setFilename(e.target.value)} placeholder="app.py" />
              </label>
            )}
            <label className="field">
              Language
              <select id="language" value={language} onChange={(e) => setLanguage(e.target.value as Language)}>
                <option value="auto">Detect</option>
                <option value="python">Python</option>
                <option value="javascript">JavaScript</option>
                <option value="typescript">TypeScript</option>
              </select>
            </label>
          </div>

          <textarea
            id="source"
            className="editor"
            spellCheck={false}
            value={input}
            onChange={(e) => (mode === "code" ? setCode(e.target.value) : setDiff(e.target.value))}
            onKeyDown={(e) => {
              if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) {
                e.preventDefault();
                review();
              }
            }}
            placeholder={mode === "code" ? "Paste a Python, JavaScript or TypeScript file" : "Paste the output of git diff"}
          />

          <div className="actions">
            <label className="check">
              <input id="use-llm" type="checkbox" checked={useLlm} onChange={(e) => setUseLlm(e.target.checked)} />
              Include AI review
            </label>
            <button
              type="button"
              className="ghost"
              onClick={() => (mode === "code" ? setCode(SAMPLE_CODE) : setDiff(SAMPLE_DIFF))}
            >
              Load sample
            </button>
            <button type="button" className="primary" onClick={review} disabled={loading || !input.trim()}>
              {loading ? "Reviewing…" : "Review code"}
            </button>
          </div>
        </section>

        <section className="pane results-pane" aria-label="Review results" aria-busy={loading}>
          {error && <p className="error" role="alert">{error}</p>}

          {!report && !error && (
            <div className="empty">
              <p>Paste code or a diff and press Review code. Ctrl+Enter works too.</p>
            </div>
          )}

          {report && (
            <>
              <div className="summary">
                <p className="summary-total">
                  {report.summary.total === 0 ? "No findings" : pluralize(report.summary.total, "finding")}
                </p>
                <div className="counts">
                  {(["high", "medium", "low"] as const).map((s) => (
                    <span key={s} className={`count sev-${s}`}>
                      {report.summary[s]} {s}
                    </span>
                  ))}
                </div>
                <p className={`llm-note llm-${report.llm.status}`} title={report.llm.detail ?? undefined}>
                  {LLM_NOTES[report.llm.status]}
                  {report.llm.model && report.llm.status === "ok" ? ` (${report.llm.model})` : ""}
                </p>
              </div>

              {reviewedCode !== null && report.findings.length > 0 && (
                <CodeView
                  code={reviewedCode}
                  marks={marks}
                  activeLine={selectedFinding?.line ?? null}
                  onLineClick={(line) => {
                    const hit = report.findings.find((f) => f.line === line);
                    if (hit) setSelected(findingKey(hit));
                  }}
                />
              )}

              {groups.map(([file, list]) => (
                <div key={file} className="file-group">
                  <h2 className="file-name">{file}</h2>
                  <ul className="findings">
                    {list.map((f) => (
                      <FindingCard
                        key={findingKey(f)}
                        finding={f}
                        selected={findingKey(f) === selected}
                        onSelect={() => setSelected(findingKey(f) === selected ? null : findingKey(f))}
                      />
                    ))}
                  </ul>
                </div>
              ))}

              {report.findings.length === 0 && (
                <p className="empty">Nothing flagged. The rules and the AI pass found no problems in this input.</p>
              )}
            </>
          )}
        </section>
      </main>
    </div>
  );
}
