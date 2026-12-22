// Combined multi-task report helpers for the task list bulk action.

export type TaskReportMode = "finding" | "full";

export interface CombinedReportEntry {
  task: { id: string; name?: string; goal?: string };
  markdown: string;
}

function oneLine(value?: string): string {
  return (value ?? "").replace(/\s+/g, " ").trim();
}

// combineTaskReports concatenates per-task reports into one Markdown document.
// Each task is separated and headed so the origin of every finding stays clear.
export function combineTaskReports(
  entries: CombinedReportEntry[],
  mode: TaskReportMode,
  generatedAt: Date = new Date(),
): string {
  const modeLabel = mode === "full" ? "Full report" : "Findings report";
  const parts = [
    "# Combined Penetration Test Report",
    "",
    `- Mode: ${modeLabel}`,
    `- Tasks: ${entries.length}`,
    `- Generated: ${generatedAt.toISOString()}`,
    "",
  ];
  for (const entry of entries) {
    const id = oneLine(entry.task.id);
    const name = oneLine(entry.task.name);
    const heading = name ? `## Task #${id} — ${name}` : `## Task #${id}`;
    parts.push("---", "", heading, "");
    const goal = oneLine(entry.task.goal);
    if (goal) {
      parts.push(`Goal: ${goal}`, "");
    }
    parts.push(entry.markdown.trim(), "");
  }
  return `${parts.join("\n").trimEnd()}\n`;
}

export function combinedReportFilename(
  mode: TaskReportMode,
  taskCount: number,
  generatedAt: Date = new Date(),
): string {
  const date = generatedAt.toISOString().slice(0, 10);
  return `artex-${mode === "full" ? "full" : "findings"}-report-${taskCount}-tasks-${date}.md`;
}
