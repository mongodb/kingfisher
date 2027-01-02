const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const read = file => fs.readFileSync(path.join(__dirname, "..", file), "utf8").replace(/\r\n/g, "\n");
const source = read("src/reporter/finding-filters.js");
const viewer = read("docs/viewer/index.html");

function element() {
  return {
    children: [],
    append(...children) { this.children.push(...children); },
    replaceChildren(...children) { this.children = children; },
    add(option) { this.value ??= option.value; },
    addEventListener(type, listener) { this[type] = listener; },
    setAttribute() {},
    focus() {},
  };
}

const ctx = vm.createContext({
  document: { createElement: element },
  Option: class { constructor(label, value) { this.value = value; } },
});
vm.runInContext(source, ctx);
const container = element();
const changes = [];
let reads = 0;
const filters = ctx.createFindingFilters(container, {
  rule: { label: "Rule", values: record => { reads++; return record.rules; } },
  path: { label: "Path", values: record => [record.path] },
}, () => changes.push(filters.size), () => changes.push("clear"));
const record = { rules: ["Alpha", "Backend"], path: "Src/main.rs" };
const rule = (op, value = "") => ({ field: "rule", op, value });
const restore = (...entries) => filters.restore(JSON.stringify(entries));

assert.equal(filters.matches(record), true);
assert.equal(reads, 0);
const conditions = [
  rule("equals", "alpha"), rule("contains", "END"),
  rule("not_equals", "EXAMPLE"), rule("not_contains", "test"),
  { field: "path", op: "contains", value: "src/" },
];
restore(...conditions);
assert.equal(filters.size, conditions.length);
assert.equal(filters.serialize(), JSON.stringify(conditions));
assert.equal(filters.matches(record), true);
assert.equal(reads, 1, "extract a multi-value field only once per record");
assert.equal(filters.matches({ ...record, rules: ["frontend"] }), true);
assert.equal(filters.matches({ ...record, rules: ["alphabet"] }), false);
assert.equal(filters.matches({ ...record, path: "main.rs" }), false);
for (const excluded of ["Example", "test-fixture"]) {
  assert.equal(filters.matches({ ...record, rules: ["Alpha", excluded] }), false);
}

// Missing is an alternative inclusion. Present is required even with other inclusions.
const empty = { rules: [null, undefined, ""] };
restore(rule("missing"), rule("equals", "alpha"));
assert.equal(filters.matches(empty), true);
assert.equal(filters.matches(record), true);
assert.equal(filters.matches({ rules: ["unrelated"] }), false);
restore(rule("missing"), rule("present"), rule("equals", "alpha"));
assert.equal(filters.matches(empty), false);
assert.equal(filters.matches(record), true);
restore(rule("not_contains", "bad"));
assert.equal(filters.matches(empty), true);
restore(rule("present"));
assert.equal(filters.matches(empty), false);
for (const value of [false, 0, " "]) assert.equal(filters.matches({ rules: [value] }), true);

restore(rule("equals", " "), rule(["equals"], "x"), rule("__proto__", "x"),
  { field: "constructor", op: "missing", value: "" }, rule("equals", "beta"));
assert.equal(filters.size, 1);
assert.equal(filters.matches(record), false);
filters.restore("broken JSON");
assert.equal(filters.matches(record), true);
assert.deepEqual(changes, [], "restoring history must not write a new entry");

// Every UI mutation must update the compiled tests before notifying the report.
const [form, , chips] = container.children;
const input = form.children[2].children[1];
for (const value of [" Beta ", "BETA", "Alpha"]) {
  input.value = value;
  form.submit({ preventDefault() {} });
}
assert.equal(filters.matches(record), true);
chips.children[1].click();
assert.equal(filters.matches(record), false);
form.children[4].click();
assert.equal(filters.matches(record), true);
assert.deepEqual(changes, [1, 1, 2, 1, "clear", 0]);
console.log("HTML report finding filter regressions passed.");

// Exercise the compact offline viewer's filtering, grouping, diff, and export operations.
const script = viewer.match(/<script>([^]*?)<\/script>/)[1];
let exportedPayload = null;
const vHook = { noBootstrap: true };
const vCtx = vm.createContext({
  __KF_VIEWER_TEST__: vHook,
  URL: Object.assign(function FakeURL(u) { return new URL(u); }, {
    createObjectURL(blob) { exportedPayload = blob; return "blob:test"; },
    revokeObjectURL() {},
  }),
  Blob: class { constructor(parts) { this.text = parts.join(""); } },
  localStorage: { getItem: () => null, setItem() {} },
  document: {
    documentElement: { setAttribute() {} },
    body: { appendChild() {} },
    getElementById: () => null,
    createElement: () => ({ click() {}, remove() {} }),
  },
  setTimeout: () => 0,
  clearTimeout() {},
});
vm.runInContext(script, vCtx);

const finding = (n, status, secret = n) => ({
  rule: { id: "example.key", name: "Example key" },
  finding: {
    path: "src/" + n, line: n, snippet: "fixture-" + secret, fingerprint: "fp-" + n,
    validation: { status },
  },
});
const first = finding(1, "inactive");
const second = finding(2, "active");
const repeated = finding(3, "active", 1);
const fourth = finding(4, "not attempted");
fourth.finding.git_metadata = { commit: { author: { name: "Ada Lovelace" } } };

vHook.rsA();
vHook.ing(JSON.stringify({ findings: [first, second, repeated, fourth] }), vHook.acc, "sample.json");
vHook.S.F = vHook.acc.rF.map(vHook.nF);
vHook.S.f.q = "SRC/";
vHook.S.f.m.status = new Set(["active"]);
vHook.S.f.sort = "path";
const activeMatches = vHook.fF();
assert.deepEqual(Array.from(activeMatches, f => f.line), [2, 3]);

vHook.S.f.m.status.clear();
vHook.S.f.q = " lovelace ";
assert.deepEqual(Array.from(vHook.fF(), f => f.line), [4]);

vHook.S.f.q = "";
vHook.S.f.sort = "priority";
// Priority puts active findings ahead of unattempted, ahead of inactive.
const prioritized = vHook.fF();
assert.equal(prioritized[0].st, "active");
assert.equal(prioritized[1].st, "active");
assert.equal(prioritized[2].st, "unattempted");
assert.equal(prioritized[3].st, "inactive");
// Repeated secret shares the same secret group key across occurrences.
assert.equal(vHook.S.F[0].sKey, vHook.S.F[2].sKey);
assert.notEqual(vHook.S.F[0].sKey, vHook.S.F[1].sKey);

// Large arrays must not be spread into function arguments (stack-safe ingestion).
const large = Array.from({ length: 200000 }, (_, i) => finding(i + 1, "inactive", i + 1));
const bigAcc = { rF: [], sF: new Set(), rA: [], aK: new Map(), au: [], meta: null, cmp: null, fl: [] };
assert.equal(vHook.ing(JSON.stringify({ findings: large }), bigAcc, "large.json"), 200000);
assert.equal(bigAcc.rF.length, 200000);

// The same fingerprint can refer to two comparison IDs, even in redacted reports.
const compared = { ...first, comparison: { id: "a".repeat(64), change: "reintroduced", newly_active: true } };
const other = { ...first, comparison: { id: "b".repeat(64), change: "resolved" } };
const added = { ...first, comparison: { id: "c".repeat(64), change: "new", new_rule: true } };
vHook.rsA();
vHook.ing(JSON.stringify({ comparison: { summary: { reintroduced: 1 } }, findings: [compared, other, added, other] }), vHook.acc, "diff.json");
assert.equal(vHook.acc.cmp.summary.reintroduced, 1);
assert.equal(vHook.acc.rF.length, 3, "duplicate comparison ID dropped; distinct comparison IDs kept");
vHook.S.F = vHook.acc.rF.map(vHook.nF);
assert.equal(new Set(vHook.S.F.map(f => f.sKey)).size, 3, "distinct comparison IDs stay in separate secret groups");
assert.equal(new Set(vHook.S.F.map(f => f.key)).size, 3, "distinct findings have unique keys");
assert.ok(vHook.S.F[1].key.includes(other.comparison.id));

for (const [diffFilter, expectedId] of [
  ["reintroduced", compared.comparison.id],
  ["newly_active", compared.comparison.id],
  ["resolved", other.comparison.id],
  ["new", added.comparison.id],
  ["new_rule", added.comparison.id],
]) {
  vHook.S.f.diff = diffFilter;
  const matched = vHook.fF();
  assert.equal(matched.length, 1, diffFilter);
  assert.equal(matched[0].cid, expectedId, diffFilter);
}
vHook.S.f.diff = "";

// Untrusted diff change values cannot inject HTML in finding rows.
const injectedDiff = vHook.nF({ ...first, comparison: { change: "<script>alert(1)</script>" } }, 99);
assert.equal(vHook.fRw(injectedDiff).includes("<script>"), false);

// JSON export strips legacy private triage and comparison expiry metadata without mutating input.
const legacy = {
  ...compared,
  comparison: { ...compared.comparison, expired: false, effective_status: "accepted_risk" },
  triage: { reason: "Private review note" },
};
vHook.S.F = [vHook.nF(legacy, 0)];
vHook.S.am = [];
vHook.S.au = [];
vHook.S.meta = null;
const exported = JSON.parse(vHook.eJs());
assert.equal("triage" in exported.findings[0], false);
assert.deepEqual(exported.findings[0].comparison, compared.comparison);
assert.equal(legacy.comparison.effective_status, "accepted_risk");
assert.equal(exportedPayload.text, JSON.stringify(exported, null, 2));
console.log("Viewer status filtering, large-report ingestion, comparison IDs, and JSON export privacy passed.");
