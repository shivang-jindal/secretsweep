import { execFileSync } from "node:child_process";

export interface DiffLine {
  /** File the line belongs to, relative to the repository root. */
  file: string;
  /** Line number in the new version of the file. */
  line: number;
  /** The added line, without the leading "+". */
  text: string;
}

/**
 * Extract the added lines from `git diff` output, with the line numbers they
 * have in the new file. Removed and context lines are ignored: a secret that
 * was just deleted is not a new leak.
 */
export function parseUnifiedDiff(diff: string): DiffLine[] {
  const added: DiffLine[] = [];
  let file: string | null = null;
  let newLine = 0;
  let inHunk = false;

  for (const line of diff.split(/\r?\n/)) {
    if (inHunk) {
      if (line.startsWith("+")) {
        added.push({ file: file as string, line: newLine, text: line.slice(1) });
        newLine += 1;
        continue;
      }
      if (line.startsWith("-")) continue;
      if (line.startsWith(" ")) {
        newLine += 1;
        continue;
      }
      if (line.startsWith("\\")) continue; // "\ No newline at end of file"
      inHunk = false; // any other line closes the hunk
    }
    if (line.startsWith("diff --git ")) {
      file = null;
      inHunk = false;
      continue;
    }
    if (line.startsWith("+++ ")) {
      const target = line.slice(4).split("\t")[0] ?? "";
      const unquoted =
        target.startsWith('"') && target.endsWith('"')
          ? target.slice(1, -1).replace(/\\(.)/g, "$1")
          : target;
      file = unquoted === "/dev/null" ? null : unquoted.replace(/^b\//, "");
      continue;
    }
    const hunk = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(line);
    if (hunk !== null) {
      newLine = Number(hunk[1]);
      inHunk = true;
    }
  }
  return added;
}

/**
 * Run git diff for `root` and return its unified output. `args` is either
 * ["--cached"] for staged changes or a range such as ["main...HEAD"].
 */
export function gitDiff(root: string, args: readonly string[]): string {
  return execFileSync("git", ["-C", root, "diff", "--no-color", "--no-ext-diff", "--unified=0", ...args], {
    encoding: "utf8",
    maxBuffer: 256 * 1024 * 1024,
  });
}
