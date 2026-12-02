// Reports the fork's local dependency patches after an upstream merge. The upstream-cve-fix flow marks a fix upstream
// doesn't have with a "local-patch: <advisory> <package> <version>; ..." line in its pull request description.
// A patch is retired when the merged tree uses upstream's versions of the package: the merge took upstream's
// version, so nothing local is left. Otherwise it stays local and is listed as such.
// Usage: node local-patches.mjs <merged-prs.json> <upstream-ref>
//   merged-prs.json: `gh pr list --state merged --json number,body` output; the working tree is the merged tree.
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

// The lockfiles whose versions are compared, as this repository lays them out.
export const LOCKFILES = ["Cargo.lock", "go.mod", "tools/go.mod", "ui/pnpm-lock.yaml"];
const LINE = /^local-patch:\s+(\S+)\s+(\S+)\s+([^\s;]+)/gmu;

/** The local patches named in merged pull request descriptions, one per advisory and package, newest PR first. */
export function localPatches(pullRequests) {
  const patches = new Map();
  for (const { number, body } of [...pullRequests].sort((left, right) => right.number - left.number)) {
    for (const [, advisory, packageName, version] of (body ?? "").matchAll(LINE)) {
      const key = `${advisory} ${packageName}`;
      if (!patches.has(key)) patches.set(key, { pr: number, advisory, packageName, version });
    }
  }
  return [...patches.values()];
}

const escape = (value) => value.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&");
const sortedUnique = (values) => [...new Set(values)].sort();

/** Every version of `packageName` that a lockfile records. */
export function versionsIn(path, text, packageName) {
  if (!text) return [];
  if (path.endsWith("Cargo.lock")) {
    const pattern = new RegExp(`^name = "${escape(packageName)}"\\nversion = "([^"]+)"`, "gmu");
    return sortedUnique([...text.matchAll(pattern)].map(([, version]) => version));
  }
  if (path.endsWith("go.mod")) {
    const pattern = new RegExp(`^(?:require[ \\t]+|[ \\t]+)${escape(packageName)}[ \\t]+(v\\S+)`, "gmu");
    return sortedUnique([...text.matchAll(pattern)].map(([, version]) => version));
  }
  if (path.endsWith("pnpm-lock.yaml")) {
    // Lockfile version 9 keys each installed package as `name@version:` (quoted when scoped) under `packages:`, and
    // again under `snapshots:`, where a peer suffix in parentheses may follow the version.
    const pattern = new RegExp(`^  '?${escape(packageName)}@([^'():\\s]+)`, "gmu");
    return sortedUnique([...text.matchAll(pattern)].map(([, version]) => version));
  }
  return [];
}

const versionsOf = (files, packageName) => sortedUnique(Object.entries(files)
  .flatMap(([path, text]) => versionsIn(path, text, packageName)));

/** Which patches the merge retired and which stay local, with a Markdown section for the pull request. */
export function patchReport(patches, mergedFiles, upstreamFiles) {
  const retired = [];
  const kept = [];
  for (const patch of patches) {
    const merged = versionsOf(mergedFiles, patch.packageName);
    const upstream = versionsOf(upstreamFiles, patch.packageName);
    const entry = { ...patch, merged, upstream };
    if (upstream.length && JSON.stringify(merged) === JSON.stringify(upstream)) retired.push(entry);
    else kept.push(entry);
  }
  if (!patches.length) return { retired, kept, markdown: "" };
  const list = (entries, line) => entries.length ? entries.map(line).join("\n") : "- none";
  const markdown = [
    "## Local patches",
    "",
    "**Retired** (the merge took upstream's version):",
    list(retired, ({ advisory, packageName, upstream, pr }) =>
      `- ${advisory} ${packageName}: now upstream's ${upstream.join(", ")} (#${pr})`),
    "",
    "**Still local:**",
    list(kept, ({ advisory, packageName, merged, upstream, pr }) =>
      `- ${advisory} ${packageName}: ${merged.join(", ") || "absent"} here; upstream has ${upstream.join(", ") || "none"} (#${pr})`),
  ].join("\n");
  return { retired, kept, markdown };
}

function main([pullRequestsPath, upstreamRef]) {
  if (!pullRequestsPath || !upstreamRef) throw new Error("usage: local-patches.mjs <merged-prs.json> <upstream-ref>");
  const patches = localPatches(JSON.parse(readFileSync(pullRequestsPath, "utf8")));
  const merged = Object.fromEntries(LOCKFILES.map((path) => [path, existsSync(path) ? readFileSync(path, "utf8") : ""]));
  const upstream = Object.fromEntries(LOCKFILES.map((path) => {
    try {
      return [path, execFileSync("git", ["show", `${upstreamRef}:${path}`], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 })];
    } catch {
      return [path, ""];
    }
  }));
  process.stdout.write(patchReport(patches, merged, upstream).markdown);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  try {
    main(process.argv.slice(2));
  } catch (error) {
    console.error(`::error::${error instanceof Error ? error.message : String(error)}`);
    process.exit(1);
  }
}
