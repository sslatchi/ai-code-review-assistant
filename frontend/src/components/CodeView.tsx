import { useEffect, useRef } from "react";
import type { Severity } from "../types";

interface Props {
  code: string;
  marks: Map<number, Severity>;
  activeLine: number | null;
  onLineClick: (line: number) => void;
}

/** Read-only code with line numbers; flagged lines are tinted by their worst severity. */
export function CodeView({ code, marks, activeLine, onLineClick }: Props) {
  const activeRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    activeRef.current?.scrollIntoView({ block: "center", behavior: "smooth" });
  }, [activeLine]);

  const lines = code.replace(/\n$/, "").split("\n");
  return (
    <div className="codeview" role="list" aria-label="Reviewed code">
      {lines.map((text, i) => {
        const n = i + 1;
        const sev = marks.get(n);
        const active = n === activeLine;
        return (
          <div
            key={n}
            role="listitem"
            ref={active ? activeRef : undefined}
            className={`cl${sev ? ` cl-${sev}` : ""}${active ? " cl-active" : ""}`}
            onClick={sev ? () => onLineClick(n) : undefined}
          >
            <span className="ln">{n}</span>
            <code>{text || " "}</code>
          </div>
        );
      })}
    </div>
  );
}
