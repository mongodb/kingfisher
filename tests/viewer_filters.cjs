const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const read = file => fs.readFileSync(path.join(__dirname, "..", file), "utf8").replace(/\r\n/g, "\n");
const source = read("src/reporter/finding-filters.js");
const viewer = read("docs/viewer/index.html");
const inline = viewer.match(/^\/\/ BEGIN finding filter builder[^]*?^\/\/ END finding filter builder\.$/m);
assert.equal(inline?.[0], source.trim(), "The offline viewer must use the shared filter builder");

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
console.log("Shared viewer and HTML finding filter regressions passed.");

// Exercise the offline triager's data operations without bootstrapping the browser.
const script = viewer.match(/<script>([^]*?)<\/script>/)[1];
vm.runInContext(script.match(/^    function \w+\([^]*?^    }/gm).join("\n"), ctx);
const finding = (n, status, secret = n) => ({
  rule: { id: "example.key", name: "Example key" },
  finding: { path: "src/" + n, line: n, snippet: "fixture-" + secret, fingerprint: "fp-" + n,
    validation: { status } },
});
const first = finding(1, "inactive");
const second = finding(2, "active");
const repeated = finding(3, "active", 1);
const fourth = finding(4, "not attempted");
fourth.finding.git_metadata = { commit: { author: { name: "Ada Lovelace" } } };
Object.assign(ctx, {
  findings: [first, second, repeated, fourth],
  viewerFindingFilters: filters, ruleFilter: "", sourceFilter: "all", validationFilter: "active",
  currentFilter: "SRC/", changeFilter: "all", sortField: "line", sortDirection: "desc",
  selectedViewerFindings: new Set(), filteredSelectionCount: 0, accessMapByFindingFingerprint: new Map(),
});
const counts = { all: 0, active: 0, inactive: 0, not_attempted: 0 };
assert.deepEqual(ctx.getFilteredSortedFindings(counts), [repeated, second]);
assert.deepEqual(counts, { all: 4, active: 2, inactive: 1, not_attempted: 1 });
ctx.validationFilter = "all";
ctx.currentFilter = " lovelace ";
assert.deepEqual(ctx.getFilteredFindings(), [fourth]);
ctx.currentFilter = "";
ctx.updateViewerSelection = () => {};
ctx.selectFilteredEntries([first, repeated], true);
ctx.selectFilteredEntries([repeated], true);
assert.equal(ctx.filteredSelectionCount, 2);
ctx.selectFilteredEntries([first, second], false);
assert.equal(ctx.filteredSelectionCount, 1);
assert.deepEqual([...ctx.selectedViewerFindings], [repeated]);

// A later active occurrence wins its group. Tied groups follow the winning
// occurrences' original order, even when the first occurrence was inactive.
const { top, activeCount } = ctx.investigationQueue();
assert.equal(activeCount, 2);
assert.deepEqual(Array.from(top, item => item.record), [second, repeated, fourth]);
assert.equal(top[1].occurrences, 2);
ctx.reviewPage = { start: 12, units: ctx.groupFindingsBySecret(ctx.findings), total: 16 };
assert.equal(ctx.reviewIndexOf(repeated), 13);
assert.equal(ctx.reviewItem(12).group.items[0], first);
assert.equal(ctx.reviewItem(13).index, 1);
assert.equal(ctx.reviewItem(14).group.items[0], second);
assert.equal(ctx.reviewItem(11), null);
assert.equal(ctx.reviewItem(16), null);

// Navigation must return to the exact occurrence after crossing a table
// page, even if the previous page's final group spans two occurrence pages.
const occurrences = Array.from({ length: 11 }, (_, i) => finding(20 + i, "active", 20));
const pages = [
  { start: 0, units: [{ key: "a", items: occurrences }], total: 12 },
  { start: 11, units: [{ items: [fourth] }], total: 12 },
];
const visited = [];
Object.assign(ctx, {
  occurrencePageSize: 10, expandedSecretGroups: new Map([["a", 0]]),
  currentPage: 1, currentReview: 9, reviewPage: pages[0],
  renderFindingsTable() {
    ctx.reviewPage = pages[ctx.currentPage - 1];
    ctx.renderFindingRows();
  },
  renderFindingRows() {
    const start = ctx.expandedSecretGroups.get("a");
    const entries = ctx.currentPage === 1 ? occurrences.slice(start, start + 10) : [fourth];
    ctx.viewerSelectionControls = entries.map(entry => ({ entries: [entry], row: entry.finding.path }));
  },
  showFindingDetail(entry, options) {
    assert.equal(options.row, entry.finding.path);
    ctx.currentReview = options.review;
    visited.push(entry);
  },
  syncUrlState() {},
});
ctx.document.getElementById = element;
for (const delta of [1, 1, 1, -1, -1]) ctx.moveReview(delta);
assert.deepEqual(visited, [occurrences[10], fourth, occurrences[10], occurrences[9]]);
assert.equal(ctx.expandedSecretGroups.get("a"), 0);

// Large arrays must not be spread into function arguments. Only one bounded
// page is attached to the DOM, including after an occurrence page change.
const large = Array(200000).fill(first);
assert.equal(ctx.collectReportData({ findings: large }).findings.length, large.length);
const group = { key: "example", items: large };
ctx.expandedSecretGroups = new Map([[group.key, 10]]);
ctx.document.createElement = () => ({ querySelectorAll: () => [element(), element()] });
ctx.buildFindingRow = (_, __, occurrence) => occurrence.index;
const children = [];
ctx.renderOccurrences({ appendChild: child => children.push(child) }, group);
assert.equal(children[0].className, "occurrence-pager");
assert.deepEqual(children.slice(1), [11, 12, 13, 14, 15, 16, 17, 18, 19, 20]);
console.log("Viewer status counts, selection, review ordering and large group regressions passed.");

// The same fingerprint can refer to two comparison IDs, even in redacted reports.
const compared = { ...first, comparison: { id: "a".repeat(64), change: "reintroduced", newly_active: true } };
const other = { ...first, comparison: { id: "b".repeat(64), change: "resolved" } };
const added = { ...first, comparison: { id: "c".repeat(64), change: "new", new_rule: true } };
const report = ctx.normalizeReportPayload({ comparison: { summary: { reintroduced: 1 } }, findings: [compared, other, added] });
assert.equal(report.rd.comparison.summary.reintroduced, 1);
assert.equal(ctx.deduplicateFindings([...report.f, other]).findings.length, 3);
assert.equal(ctx.groupFindingsBySecret(report.f).length, 3);
assert.equal(ctx.findingLinkId(other), other.comparison.id);
assert.equal(ctx.findingLinkId(first), first.finding.fingerprint);
ctx.findings = [compared, other, added];
for (const [filter, match] of [["reintroduced", compared], ["newly_active", compared],
  ["resolved", other], ["new", added], ["new_rule", added]]) {
  ctx.changeFilter = filter;
  assert.deepEqual(ctx.getFilteredFindings(), [match]);
}
assert.match(ctx.comparisonTags(compared), /Reintroduced/);
assert.match(ctx.comparisonTags(compared), /Newly active/);
assert.equal(ctx.comparisonTags(first), "");
assert.equal(ctx.comparisonTags({ comparison: { change: "<script>" } }), "");
const legacy = {
  ...compared,
  comparison: { ...compared.comparison, expired: false, effective_status: "accepted_risk" },
  triage: { reason: "Private review note" },
};
ctx.findings = [legacy];
ctx.changeFilter = "all";
let exported;
ctx.triggerDownload = (_, text) => { exported = JSON.parse(text); };
ctx.downloadFindingsJson();
assert.equal("triage" in exported[0], false);
assert.deepEqual(exported[0].comparison, compared.comparison);
assert.equal(legacy.comparison.effective_status, "accepted_risk");
console.log("Viewer comparison IDs, grouping and change filters passed.");
