const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const html = fs.readFileSync(path.join(__dirname, "../docs/viewer/index.html"), "utf8");
const scripts = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\b[^>]*>/gi)].map(m => m[1]);
for (const script of scripts) new vm.Script(script);

const hook = { noBootstrap: true };
const elements = {};
const makeEl = id => (elements[id] ||= {
  id, hidden: false, innerHTML: "", textContent: "", value: "", checked: false, dataset: {},
  classList: { toggle() {}, remove() {}, add() {} },
  setAttribute() {},
  querySelectorAll: () => [],
});
const ctx = vm.createContext({
  __KF_VIEWER_TEST__: hook,
  URL: Object.assign(function FakeURL(u) { return new URL(u); }, {
    createObjectURL: () => "blob:test",
    revokeObjectURL() {},
  }),
  Blob: class { constructor(parts) { this.text = parts.join(""); } },
  localStorage: { getItem: () => null, setItem() {} },
  document: {
    documentElement: { setAttribute() {} },
    body: { appendChild() {} },
    getElementById: makeEl,
    createElement: () => ({ click() {}, remove() {} }),
  },
  setTimeout: () => 0,
  clearTimeout() {},
});
vm.runInContext(scripts.join("\n"), ctx);

const gitleaks = (file, secret) => hook.nF(hook.frGL({
  RuleID: "demo", Description: "Generic description", File: file, Secret: secret,
}), 0);
const trufflehog = (file, secret) => hook.nF(hook.frTH({
  DetectorName: "Demo", DetectorDescription: "Generic description", File: file, Raw: secret,
}), 0);
for (const normalize of [gitleaks, trufflehog]) {
  const a = normalize("a.txt");
  const b = normalize("b.txt");
  assert.notEqual(a.sKey, b.sKey);
  assert.equal(normalize("a.txt", "secret").sKey, normalize("b.txt", "secret").sKey);
}

const makeSarif = (toolName, file, fp = "") => ({
  version: "2.1.0",
  runs: [{
    tool: { driver: { name: toolName } },
    results: [{
      ruleId: "demo",
      message: { text: "Generic description" },
      ...(fp ? { partialFingerprints: { fingerprint: fp } } : {}),
      locations: [{ physicalLocation: { artifactLocation: { uri: file }, region: { startLine: 1 } } }],
    }],
  }],
});
const sA = hook.nF(hook.pSr(makeSarif("Example", "a.txt")).findings[0], 0);
const sB = hook.nF(hook.pSr(makeSarif("Example", "b.txt")).findings[0], 1);
assert.notEqual(sA.sKey, sB.sKey);

// Distinct tools sharing a fingerprint are not collapsed during ingestion; exact duplicates are dropped.
const glRaw = hook.frGL({ RuleID: "demo", File: "a.txt", Secret: "secret", Fingerprint: "shared" });
const thRaw = hook.frTH({ DetectorName: "Demo", File: "b.txt", Raw: "secret" });
thRaw.finding.fingerprint = "shared";
const freshAcc = () => ({ rF: [], sF: new Set(), rA: [], aK: new Map(), au: [], meta: null, cmp: null, fl: [] });
const t1 = freshAcc();
hook.ing(JSON.stringify([glRaw, thRaw, glRaw]), t1, "mixed.json");
assert.equal(t1.rF.length, 2);

const t2 = freshAcc();
hook.ing(JSON.stringify(makeSarif("Scanner One", "a.txt", "shared")), t2, "s1.sarif");
hook.ing(JSON.stringify(makeSarif("Scanner Two", "a.txt", "shared")), t2, "s2.sarif");
assert.equal(t2.rF.length, 2, "distinct SARIF tools sharing a fingerprint must not be collapsed");

// Two reported Git locations of the same multipart credential belong together.
// Different dependency values can correspond to different credentials for one principal.
const aws = (line, captures) => hook.nF({
  rule: { id: "betterleaks.aws-access-token" },
  finding: {
    snippet: "synthetic-secret", dependent_captures: captures,
    fingerprint: String(line), path: "example.txt", line,
    validation: { status: "Active Credential", response: '{"metadata":{"account":"example"}}' },
  },
}, line);
const first = aws(1, { AKID: "test-id", SESSION: "test-session" });
const repeated = aws(2, { SESSION: "test-session", AKID: "test-id" });
const otherSession = aws(3, { AKID: "test-id", SESSION: "another-session" });
assert.equal(first.sKey, repeated.sKey, "plain-object dependent_captures group regardless of key order");
assert.notEqual(first.sKey, otherSession.sKey, "differing dependency values stay separate");
console.log("Viewer script syntax and import grouping regressions passed.");

// Older Kingfisher reports included provider defaults even for unrelated validators.
const endpoints = {
  GITEA_API_BASE_URL: "https://gitea.com/api/v1",
  GITHUB_API_BASE_URL: "https://api.github.com",
  GITHUB_BASE_URL: "https://api.github.com",
  GITHUB_WEB_BASE_URL: "https://github.com",
  GITLAB_API_BASE_URL: "https://gitlab.com/api/v4",
  GITLAB_BASE_URL: "https://gitlab.com",
};
const mongo = captures => hook.nF({
  rule: { id: "betterleaks.mongodb-connection-string" },
  finding: {
    snippet: "mongodb://fixture.invalid/db", dependent_captures: captures,
    validate_command: "kingfisher validate --rule 'betterleaks.mongodb-connection-string' 'fixture'",
    blast_radius_command: "kingfisher blast-radius --rule 'betterleaks.mongodb-connection-string' 'fixture'",
  },
}, 0);
const legacy = mongo(endpoints);
assert.equal(legacy.deps.length, 0);
assert.equal(legacy.sKey, mongo().sKey);
hook.S.F = [legacy];
hook.S.drw = legacy.key;
hook.rD();
assert.ok(!elements.db.innerHTML.includes("Dependent Captures"));
hook.S.drw = null;
const array = Object.entries(endpoints).map(([key, match]) => ({ key, match }));
const mixed = mongo([...array, { name: "SERVICE_BASE_URL", value: "https://example.invalid" }]);
assert.equal(mixed.deps.length, 1);
assert.equal(mixed.deps[0].name, "SERVICE_BASE_URL");
assert.equal(mixed.sKey, mongo({ SERVICE_BASE_URL: "https://example.invalid" }).sKey);
const referenced = hook.nF({
  rule: { id: "custom.pair.token" },
  finding: {
    dependent_captures: endpoints,
    validate_command: "kingfisher validate --rule 'custom.pair.token' --var GITHUB_API_BASE_URL='https://api.github.com' 'fixture'",
  },
}, 0);
assert.equal(referenced.deps.length, 1);
assert.equal(referenced.deps[0].name, "GITHUB_API_BASE_URL");
const imported = makeSarif("Other Scanner", "example.txt");
imported.runs[0].results[0].properties = { dependent_captures: endpoints };
assert.equal(hook.nF(hook.pSr(imported).findings[0], 0).deps.length, 6);

// Collapsed secret groups preserve every distinct validation status badge regardless of order.
for (const statuses of [
  ["Inactive Credential", "Active Credential"],
  ["Active Credential", "Inactive Credential"],
  ["Inactive Credential", undefined],
  ["Active Credential", "verified active credential"],
]) {
  hook.S.F = statuses.map((status, i) => hook.nF({
    rule: { id: "demo", name: "Demo" },
    finding: { path: `f${i}.txt`, line: i + 1, snippet: "same-secret", validation: { status } },
  }, i));
  hook.S.col = new Set([hook.S.F[0].sKey]);
  hook.S.f.grp = "secret";
  hook.S.f.vm = "grouped";
  elements["f-list"] = makeEl("f-list");
  hook.rF();
  const groupHtml = elements["f-list"].innerHTML;
  const header = groupHtml.split('<div class="fgb">')[0];
  const expected = [...new Set(statuses.map(s => hook.nSt("", s)))];
  if (expected.includes("active")) assert.ok(header.includes(">Active<"), header);
  if (expected.includes("inactive")) assert.ok(header.includes(">Inactive<"), header);
  if (expected.includes("unattempted")) assert.ok(header.includes(">Not Attempted<"), header);
}
hook.S.col.clear();
console.log("Collapsed group validation status regressions passed.");

// Cross-tool enrichment only copies CLI commands and validation status when secrets match.
for (const kind of ["v", "r"]) {
  const field = kind === "r" ? "revoke_command" : "validate_command";
  const nativeSarif = {
    version: "2.1.0",
    runs: [{
      tool: { driver: { name: "Kingfisher" } },
      results: [{
        ruleId: "demo",
        properties: { [field]: "native-command", snippet: "secret-A" },
        locations: [{ physicalLocation: { artifactLocation: { uri: "config.txt" }, region: { startLine: 1 } } }],
      }],
    }],
  };
  const thirdPartySarif = {
    version: "2.1.0",
    runs: [{
      tool: { driver: { name: "ThirdParty" } },
      results: [{
        ruleId: "demo",
        properties: { [field]: "untrusted-command", snippet: "secret-A" },
        locations: [{ physicalLocation: { artifactLocation: { uri: "config.txt" }, region: { startLine: 1 } } }],
      }],
    }],
  };
  assert.equal(hook.nF(hook.pSr(nativeSarif).findings[0], 0).cmds[kind], "native-command");
  assert.equal(hook.nF(hook.pSr(thirdPartySarif).findings[0], 0).cmds[kind], "");

  const source = hook.nF({
    rule: { id: "demo", name: "Demo" },
    finding: {
      path: "config.txt", line: 1, snippet: "secret-A", fingerprint: "fp-secret-A",
      validation: { status: "Active Credential" },
      [field]: "command-for-secret-A",
    },
  }, 0);
  const differentSecret = hook.nF(hook.frGL({
    RuleID: "demo", File: "config.txt", StartLine: 1, Secret: "secret-B",
  }), 1);
  const sameSecret = hook.nF(hook.frGL({
    RuleID: "demo", File: "config.txt", StartLine: 1, Secret: "secret-A",
  }), 2);
  hook.eIm([source, differentSecret, sameSecret]);
  assert.equal(differentSecret.enr, 0, "different secret on same line must not be marked enriched");
  assert.equal(differentSecret.kfFp, "", "different secret on same line must not link blast radius");
  assert.equal(differentSecret.cmds[kind], "", "different secret on same line must not inherit CLI commands");
  assert.equal(differentSecret.st, "unattempted", "different secret on same line must not inherit active status");
  assert.equal(sameSecret.enr, 1, "exact secret match is enriched");
  assert.equal(sameSecret.kfFp, "fp-secret-A", "exact secret match links blast radius");
  assert.equal(sameSecret.cmds[kind], "command-for-secret-A", "exact secret match inherits CLI commands");
  assert.equal(sameSecret.st, "active", "exact secret match inherits active validation status");
}
console.log("Viewer native command and unsafe enrichment regressions passed.");

// Provider labels remain plain text in risk rationale and HTML-escaped in exported risk reports.
for (const [provider, expected] of [
  ["aws", "AWS"],
  ['<em title="example">a&b</em>', "&lt;EM TITLE=&quot;EXAMPLE&quot;&gt;A&amp;B&lt;/EM&gt;"],
  ["&#60;em&#62;example&#60;/em&#62;", "&amp;#60;EM&amp;#62;EXAMPLE&amp;#60;/EM&amp;#62;"],
  [42, "42"],
]) {
  const access = {
    fingerprint: "provider-label", provider,
    groups: [{ resources: ["example-resource"], permissions: ["read"] }],
  };
  const native = {
    findings: [{ rule: { id: "example", name: "Example" }, finding: { fingerprint: access.fingerprint, validation: { status: "Active Credential" } } }],
    access_map: [access, access],
  };
  const sarifReport = {
    version: "2.1.0",
    runs: [{
      tool: { driver: { name: "Example" } },
      properties: { access_map: [access, access] },
      results: [{
        ruleId: "example", message: { text: "Example" },
        partialFingerprints: { fingerprint: access.fingerprint },
        properties: { validation_status: "Active Credential" },
      }],
    }],
  };
  for (const payload of [native, sarifReport]) {
    hook.rsA();
    hook.ing(JSON.stringify(payload), hook.acc, "provider.json");
    hook.S.F = hook.acc.rF.map(hook.nF);
    hook.S.am = hook.acc.rA.map(hook.nAm);
    hook.S.aBp = new Map([[access.fingerprint, hook.S.am]]);
    const riskDoc = hook.eRk(hook.S.F[0]);
    assert.ok(riskDoc.includes(` on ${expected}`), riskDoc);
    assert.ok(!riskDoc.includes("<EM"), "Provider labels cannot introduce HTML elements");
  }
}
console.log("Viewer provider label rendering regressions passed.");

// Per-model and per-region probe outcomes survive report merging.
const probe = (region, resource, status = "accepted") => ({
  service: "bedrock", method: "GetFoundationModelAvailability", region, resource, status,
  attributes: { authorization_status: "AUTHORIZED", agreement_availability: "AVAILABLE" },
});
const entryWithProbes = probes => ({ provider_metadata: { authorization_evidence: { probes } } });
const modelA = probe("us-west-2", "arn:aws:bedrock:us-west-2::foundation-model/amazon.model-a");
const modelB = probe("us-west-2", "arn:aws:bedrock:us-west-2::foundation-model/amazon.model-b");
const otherRegion = probe("us-east-1", "arn:aws:bedrock:us-east-1::foundation-model/amazon.model-a");
const restricted = probe(modelA.region, modelA.resource, "restricted");
const mergedProbes = hook.mAm(
  entryWithProbes([modelA, modelB]), entryWithProbes([modelA, otherRegion, restricted]),
).provider_metadata.authorization_evidence.probes;
assert.equal(mergedProbes.length, 4);
assert.ok(mergedProbes.some(value => value.region === "us-east-1"));
assert.ok(mergedProbes.some(value => value.resource === modelB.resource));
assert.ok(mergedProbes.some(value => value.status === "restricted"));
console.log("Viewer scoped probe evidence merging regressions passed.");
