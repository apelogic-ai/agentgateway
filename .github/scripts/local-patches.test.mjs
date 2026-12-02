import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { LOCKFILES, localPatches, patchReport, versionsIn } from "./local-patches.mjs";

const CARGO = `[[package]]
name = "rustls"
version = "0.23.45"

[[package]]
name = "rustls"
version = "0.21.12"

[[package]]
name = "rustls-webpki"
version = "0.103.4"
`;
const GOMOD = `module github.com/example/example

go 1.24.0

require (
\tgolang.org/x/net v0.47.0
\tgolang.org/x/text v0.30.0 // indirect
)

require golang.org/x/crypto v0.44.0
`;
// pnpm lockfile version 9, as ui/ lays it out: overrides, importers, packages (name@version) and snapshots (with
// peer suffixes). Only the package entries and snapshots name installed versions.
const PNPM = `lockfileVersion: '9.0'

overrides:
  ajv>fast-uri: 3.1.9

importers:

  .:
    dependencies:
      nanoid:
        specifier: '=3.3.18'
        version: 3.3.18

packages:

  '@babel/traverse@7.29.0':
    resolution: {integrity: sha512-x}

  fast-uri@3.0.1:
    resolution: {integrity: sha512-y}

  fast-uri@3.1.9:
    resolution: {integrity: sha512-z}

  fast-uri-extra@9.9.9:
    resolution: {integrity: sha512-w}

  nanoid@3.3.18:
    resolution: {integrity: sha512-v}

snapshots:

  '@babel/traverse@7.29.0': {}

  fast-uri@3.1.9: {}

  '@vitejs/plugin-react@6.1.2(vite@8.3.4(fast-uri@1.0.0))': {}
`;

describe("reading local patches from pull request descriptions", () => {
  it("reads every local-patch line, one per advisory, newest first", () => {
    const patches = localPatches([
      { number: 12, body: "Fixes it.\nlocal-patch: RUSTSEC-2026-0285 rustls 0.23.45; upstream agentgateway/agentgateway has 0.23.43 (not fixed)\nFixes #3" },
      { number: 9, body: "local-patch: RUSTSEC-2026-0285 rustls 0.23.44; upstream has 0.23.43 (not fixed)" },
      { number: 7, body: "local-patch: GHSA-v2hh-gcrm-f6hx fast-uri 3.1.4; upstream has 3.1.3\nlocal-patch: GO-2026-5026 golang.org/x/net v0.47.0; upstream has v0.46.0" },
      { number: 5, body: "Upstream: fixed in agentgateway/agentgateway at 1.2.3" },
      { number: 4, body: null },
    ]);
    assert.deepEqual(patches, [
      { pr: 12, advisory: "RUSTSEC-2026-0285", packageName: "rustls", version: "0.23.45" },
      { pr: 7, advisory: "GHSA-v2hh-gcrm-f6hx", packageName: "fast-uri", version: "3.1.4" },
      { pr: 7, advisory: "GO-2026-5026", packageName: "golang.org/x/net", version: "v0.47.0" },
    ]);
  });
});

describe("reading package versions from lockfiles", () => {
  it("reads every version of a crate in Cargo.lock", () => {
    assert.deepEqual(versionsIn("Cargo.lock", CARGO, "rustls"), ["0.21.12", "0.23.45"]);
    assert.deepEqual(versionsIn("Cargo.lock", CARGO, "absent"), []);
  });

  it("reads a module's required version in go.mod, in block and single-line requires", () => {
    assert.deepEqual(versionsIn("go.mod", GOMOD, "golang.org/x/net"), ["v0.47.0"]);
    assert.deepEqual(versionsIn("go.mod", GOMOD, "golang.org/x/crypto"), ["v0.44.0"]);
    assert.deepEqual(versionsIn("go.mod", GOMOD, "golang.org/x/text"), ["v0.30.0"]);
  });

  it("reads every installed copy of a package in pnpm-lock.yaml, scoped or not", () => {
    assert.deepEqual(versionsIn("ui/pnpm-lock.yaml", PNPM, "fast-uri"), ["3.0.1", "3.1.9"]);
    assert.deepEqual(versionsIn("ui/pnpm-lock.yaml", PNPM, "@babel/traverse"), ["7.29.0"]);
    assert.deepEqual(versionsIn("ui/pnpm-lock.yaml", PNPM, "absent"), []);
  });

  it("reads ui/pnpm-lock.yaml, where upstream keeps the ui lockfile", () => {
    assert.ok(LOCKFILES.includes("ui/pnpm-lock.yaml"));
  });
});

describe("reporting local patches after a merge", () => {
  const files = (cargo, gomod, pnpm) => ({ "Cargo.lock": cargo, "go.mod": gomod, "ui/pnpm-lock.yaml": pnpm });

  it("retires a patch when the merged tree uses upstream's versions of the package, and keeps it otherwise", () => {
    const patches = [
      { pr: 12, advisory: "RUSTSEC-2026-0285", packageName: "rustls", version: "0.23.45" },
      { pr: 7, advisory: "GHSA-v2hh-gcrm-f6hx", packageName: "fast-uri", version: "3.1.4" },
    ];
    const upstream = files(CARGO, GOMOD, PNPM);
    const merged = files(CARGO, GOMOD, PNPM.replaceAll("fast-uri@3.1.9", "fast-uri@3.1.4"));
    const report = patchReport(patches, merged, upstream);
    assert.deepEqual(report.retired.map(({ advisory }) => advisory), ["RUSTSEC-2026-0285"]);
    assert.deepEqual(report.kept.map(({ advisory }) => advisory), ["GHSA-v2hh-gcrm-f6hx"]);
    assert.match(report.markdown, /Retired.*RUSTSEC-2026-0285 rustls: now upstream's 0\.21\.12, 0\.23\.45 \(#12\)/su);
    assert.match(report.markdown, /Still local.*GHSA-v2hh-gcrm-f6hx fast-uri: 3\.0\.1, 3\.1\.4 here; upstream has 3\.0\.1, 3\.1\.9 \(#7\)/su);
  });

  it("keeps a patch for a package upstream doesn't have at all", () => {
    const patches = [{ pr: 3, advisory: "GO-2026-1", packageName: "example.com/gone", version: "v1.0.0" }];
    const report = patchReport(patches, files("", GOMOD.replace("golang.org/x/crypto", "example.com/gone"), ""), files("", GOMOD, ""));
    assert.deepEqual(report.retired, []);
    assert.equal(report.kept.length, 1);
  });

  it("says nothing when there are no local patches", () => {
    assert.equal(patchReport([], files("", "", ""), files("", "", "")).markdown, "");
  });
});
