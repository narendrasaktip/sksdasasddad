import assert from "node:assert/strict";
import test from "node:test";

const { combineTaskReports, combinedReportFilename } = await import("./combined-report.ts");

test("combineTaskReports merges tasks into one Markdown document with clear task headings", () => {
  const at = new Date("2026-12-22T08:00:00.000Z");
  const md = combineTaskReports(
    [
      { task: { id: "8", name: "bangjeff", goal: "Assess www.bangjeff.com" }, markdown: "# Findings\n\n- one" },
      { task: { id: "7", name: "ourastore", goal: "Assess ourastore" }, markdown: "# Findings\n\n- two\n" },
    ],
    "full",
    at,
  );
  assert.match(md, /^# Combined Penetration Test Report/);
  assert.match(md, /Mode: Full report/);
  assert.match(md, /Tasks: 2/);
  assert.match(md, /Generated: 2026-12-22T08:00:00.000Z/);
  assert.match(md, /## Task #8 — bangjeff/);
  assert.match(md, /## Task #7 — ourastore/);
  assert.match(md, /Goal: Assess www\.bangjeff\.com/);
  assert.ok(md.indexOf("- one") < md.indexOf("- two"));
  assert.ok(md.endsWith("\n"));
  assert.ok(!md.endsWith("\n\n"));
});

test("combinedReportFilename encodes mode, count and date", () => {
  const at = new Date("2026-12-22T08:00:00.000Z");
  assert.equal(combinedReportFilename("finding", 6, at), "artex-findings-report-6-tasks-2026-12-22.md");
  assert.equal(combinedReportFilename("full", 2, at), "artex-full-report-2-tasks-2026-12-22.md");
});
