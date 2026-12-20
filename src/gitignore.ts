/**
 * Minimal .gitignore support: comments, negation, anchoring, directory-only
 * patterns and the * / ** / ? globs. Patterns are evaluated in the order the
 * files are discovered (root .gitignore first, nested ones after), and the
 * last matching pattern wins, which is what git does.
 */

export interface IgnorePattern {
  /** Directory the .gitignore lives in, relative to the scan root ("" = root). */
  base: string;
  regex: RegExp;
  negate: boolean;
  dirOnly: boolean;
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** Convert a gitignore glob into a regular expression fragment. */
export function globToRegExp(glob: string): string {
  let out = "";
  let index = 0;
  while (index < glob.length) {
    const char = glob[index];
    if (char === "*") {
      if (glob[index + 1] === "*") {
        while (glob[index] === "*") index += 1;
        if (glob[index] === "/") {
          out += "(?:.*/)?";
          index += 1;
        } else {
          out += ".*";
        }
        continue;
      }
      out += "[^/]*";
      index += 1;
      continue;
    }
    if (char === "?") {
      out += "[^/]";
      index += 1;
      continue;
    }
    if (char === "[") {
      const end = glob.indexOf("]", index + 1);
      if (end !== -1) {
        let body = glob.slice(index + 1, end);
        if (body.startsWith("!")) body = `^${body.slice(1)}`;
        out += `[${body.replace(/\\/g, "\\\\")}]`;
        index = end + 1;
        continue;
      }
    }
    out += escapeRegExp(char);
    index += 1;
  }
  return out;
}

export function parseGitignore(content: string, base: string): IgnorePattern[] {
  const patterns: IgnorePattern[] = [];
  for (const rawLine of content.split(/\r?\n/)) {
    let line = rawLine.replace(/\s+$/, "");
    if (line === "" || line.startsWith("#")) continue;
    let negate = false;
    if (line.startsWith("!")) {
      negate = true;
      line = line.slice(1);
    } else if (line.startsWith("\\#") || line.startsWith("\\!")) {
      line = line.slice(1);
    }
    let dirOnly = false;
    if (line.endsWith("/")) {
      dirOnly = true;
      line = line.slice(0, -1);
    }
    let anchored = false;
    if (line.startsWith("/")) {
      anchored = true;
      line = line.slice(1);
    }
    if (line === "") continue;
    const prefix = base === "" ? "" : `${escapeRegExp(base)}/`;
    const hasSlash = line.includes("/");
    const start = anchored || hasSlash ? `^${prefix}` : `^${prefix}(?:.*/)?`;
    patterns.push({
      base,
      regex: new RegExp(`${start}${globToRegExp(line)}$`),
      negate,
      dirOnly,
    });
  }
  return patterns;
}

export function isIgnored(
  rules: readonly IgnorePattern[],
  relPath: string,
  isDir: boolean,
): boolean {
  let ignored = false;
  for (const rule of rules) {
    if (rule.dirOnly && !isDir) continue;
    if (rule.regex.test(relPath)) ignored = !rule.negate;
  }
  return ignored;
}
