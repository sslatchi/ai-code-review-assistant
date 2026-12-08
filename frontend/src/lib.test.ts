import { describe, expect, it } from "vitest";
import { groupByFile, pluralize, sortFindings, worstByLine } from "./lib";
import type { Finding } from "./types";

const f = (file: string, line: number, severity: Finding["severity"], rule_id = "X"): Finding => ({
  rule_id,
  source: "rule",
  severity,
  title: rule_id,
  message: "",
  fix: null,
  cwe: null,
  file,
  line,
  snippet: "",
});

describe("sortFindings", () => {
  it("orders by severity, then file, then line", () => {
    const sorted = sortFindings([f("b.py", 1, "low"), f("a.py", 9, "high"), f("a.py", 2, "high"), f("a.py", 1, "medium")]);
    expect(sorted.map((x) => `${x.severity}:${x.file}:${x.line}`)).toEqual([
      "high:a.py:2",
      "high:a.py:9",
      "medium:a.py:1",
      "low:b.py:1",
    ]);
  });

  it("does not mutate its input", () => {
    const input = [f("a", 2, "low"), f("a", 1, "high")];
    sortFindings(input);
    expect(input[0].line).toBe(2);
  });
});

describe("groupByFile", () => {
  it("groups findings under each file", () => {
    const groups = groupByFile([f("a.py", 1, "low"), f("b.js", 1, "high"), f("a.py", 3, "high")]);
    expect(groups.map(([file, list]) => [file, list.length])).toEqual([
      ["a.py", 2],
      ["b.js", 1],
    ]);
  });
});

describe("worstByLine", () => {
  it("keeps the most severe finding per line", () => {
    const m = worstByLine([f("a", 4, "low"), f("a", 4, "high"), f("a", 4, "medium"), f("a", 7, "medium")]);
    expect(m.get(4)).toBe("high");
    expect(m.get(7)).toBe("medium");
  });
});

it("pluralizes", () => {
  expect(pluralize(1, "finding")).toBe("1 finding");
  expect(pluralize(3, "finding")).toBe("3 findings");
});
