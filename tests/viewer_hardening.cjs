const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');

const html = fs.readFileSync(path.join(__dirname, '../docs/viewer/index.html'), 'utf8');
const scripts = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\b[^>]*>/gi)].map(m => m[1]);
const hook = { noBootstrap: true };
const downloads = [];
const elements = {};
const makeEl = id => (elements[id] ||= {
  id, hidden: false, innerHTML: '', textContent: '', value: '', checked: false, dataset: {},
  classList: { toggle() {}, remove() {}, add() {} },
  setAttribute() {},
  querySelectorAll: () => [],
});
const ctx = vm.createContext({
  __KF_VIEWER_TEST__: hook,
  URL: Object.assign(function FakeURL(u) { return new URL(u); }, {
    createObjectURL(blob) { downloads.push(blob.text); return 'blob:test'; },
    revokeObjectURL() {},
  }),
  Blob: class { constructor(parts) { this.text = parts.join(''); } },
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
vm.runInContext(scripts.join('\n'), ctx);

for (const url of ['https://example.com/profile', 'http://localhost:8000/path', 'HTTPS://example.com']) {
  assert.ok(hook.sU(url), url);
}
for (const url of ['javascript:alert(1)', 'java\nscript:alert(1)', 'data:text/html,example',
  'file:///tmp/report', '//example.com', 'https://', 'https://user:pass@example.com', null, {}]) {
  assert.equal(hook.sU(url), '', String(url));
}

// Validation response rendering parses structured metadata and escapes untrusted payloads.
const sample = JSON.parse(fs.readFileSync(path.join(__dirname, '../docs/viewer/sample-report.json'), 'utf8'));
const awsResponse = sample.findings.find(({ rule }) => rule.id === 'betterleaks.aws-access-token').finding.validation.response;
const renderedAws = hook.rV(awsResponse);
assert.ok(renderedAws.includes('<dl class="kv">'));
assert.ok(renderedAws.includes('123456789012'));
assert.ok(renderedAws.includes('arn:aws:iam::123456789012:user/deploy-bot'));
assert.ok(renderedAws.includes('<details'));

const untrusted = '<img src=x onerror=alert(1)>';
const renderedMeta = hook.rV({ metadata: { username: untrusted, missing: '  ' } });
assert.ok(renderedMeta.includes('&lt;img src=x onerror=alert(1)&gt;'));
assert.ok(!renderedMeta.includes(untrusted));
assert.ok(!renderedMeta.includes('<dt>missing</dt>'));
for (const body of [untrusted, '{"result":"valid","metadata":{"user…', '[REDACTED:example]']) {
  const renderedRaw = hook.rV(body);
  assert.ok(renderedRaw.includes('<pre'));
  assert.ok(!renderedRaw.includes(untrusted));
}
assert.match(hook.rV('  '), /No validation response/);

// Prototype-pollution rule IDs and HTML labels remain escaped in finding rows and exports.
const label = '<em>example</em>';
const rawFinding = {
  rule: { id: '__proto__', name: `Example ${label}` },
  finding: {
    line: label, path: `example-${label}.txt`, snippet: 'example', fingerprint: 'example',
    validation: { status: 'Active Credential' },
  },
};
const f = hook.nF(rawFinding, 0);
const rowHtml = hook.fRw(f);
assert.ok(rowHtml.includes('&lt;em&gt;example&lt;/em&gt;'));
assert.ok(!rowHtml.includes(label));
assert.equal(f.line, 0, 'non-numeric line coerces cleanly to 0');

// Profile links reject javascript: URLs and preserve safe https: URLs with noopener noreferrer.
for (const url of ['javascript:alert(1)', 'https://example.com/profile']) {
  hook.S.am = [hook.nAm({ provider: 'aws', account: 'Example', token_details: { url }, groups: [] }, 0)];
  hook.S.aF = { q: '', prov: '', adm: 0, rsk: 0, mode: 'cards' };
  elements['am-out'] = makeEl('am-out');
  elements['am-out'].innerHTML = '';
  hook.rM();
  const out = elements['am-out'].innerHTML;
  if (url.startsWith('https:')) {
    assert.ok(out.includes('href="https://example.com/profile"'));
    assert.ok(out.includes('rel="noopener noreferrer"'));
  } else {
    assert.ok(!out.includes('javascript:'));
    assert.ok(!out.includes('<a '));
  }
}

// Malformed non-array permissions_by_severity values are ignored safely.
const malformedSev = hook.nAm({
  provider: 'aws',
  permissions_by_severity: { admin: { length: label }, risky: ['read'], read_only: 'text' },
  groups: [],
}, 0);
assert.equal(malformedSev.adP.length, 0);
assert.equal(malformedSev.rkP.length, 1);
assert.equal(malformedSev.roP.length, 0);

// Standalone src/access_map/access-map-report.html renderLastUsed regression check.
const standaloneHtml = fs.readFileSync(
  path.join(__dirname, '../src/access_map/access-map-report.html'),
  'utf8',
);
const standaloneCtx = vm.createContext({
  document: {
    createElement(tag) {
      return {
        tag, children: [],
        appendChild(child) { this.children.push(child); return child; },
        append(...kids) { this.children.push(...kids); },
      };
    },
  },
});
vm.runInContext(standaloneHtml.match(/^    function renderLastUsed\([^]*?^    }/m)[0], standaloneCtx);
const accessEntry = {
  fingerprint: 'primary',
  finding_fingerprints: ['primary', 'example'],
  provider: 'aws',
  groups: [],
  token_details: { last_used_at: '2026-01-02T00:01:02Z' },
  provider_metadata: { credential_last_used_source: 'Provider audit <latest event>' },
};
const standaloneLastUse = standaloneCtx.renderLastUsed(accessEntry);
assert.equal(standaloneLastUse.children[1].dateTime, '2026-01-02T00:01:02.000Z');
assert.equal(standaloneLastUse.children[2].className, 'credential-last-used-source');
assert.equal(standaloneLastUse.children[2].textContent, 'Provider audit <latest event>');
assert.equal(standaloneCtx.renderLastUsed({ provider_metadata: accessEntry.provider_metadata }).children[1], 'Unavailable');

// All standalone HTML exports must be CSP-safe (no inline onclick), escape labels, and render last-used timestamps.
hook.rsA();
hook.ing(JSON.stringify({ findings: [rawFinding], access_map: [accessEntry] }), hook.acc, 'hardening.json');
hook.S.F = hook.acc.rF.map(hook.nF);
hook.S.am = hook.acc.rA.map(hook.nAm);
hook.S.aBp = new Map([['primary', [hook.S.am[0]]], ['example', [hook.S.am[0]]]]);
for (const [doc, showsLastUse] of [
  [hook.eAu(), true],
  [hook.eAm(), true],
  [hook.eRk(hook.S.F[0]), true],
  [hook.eRk(), true],
]) {
  assert.ok(doc.includes('<!doctype html>'));
  assert.ok(!doc.includes(label));
  assert.ok(!/\sonclick\s*=/i.test(doc));
  assert.ok(doc.includes('id="rp"'));
  if (showsLastUse) {
    assert.match(doc, /<strong>Last used<\/strong> <time datetime="2026-01-02T00:01:02\.000Z">/);
    assert.ok(doc.includes('Provider audit &lt;latest event&gt;'));
  }
}

// Untrusted `_src` values matching Object.prototype keys fall back safely to Kingfisher.
for (const badSrc of ['toString', 'constructor', '__proto__', 'valueOf']) {
  const fBad = hook.nF({
    _src: badSrc,
    rule: { id: 'acme.token', name: 'Acme Token' },
    finding: { path: 'a.txt', line: 1, snippet: 'secret-1', validation: { status: 'Not Attempted' } },
  }, 0);
  assert.equal(fBad.src, 'kf', `expected ${badSrc} to normalize to kf`);
  const htmlRow = hook.fRw(fBad);
  assert.ok(!htmlRow.includes('[native code]'), `prototype leak for ${badSrc}`);
  assert.ok(htmlRow.includes('Kingfisher'));
}

// JSON export (`eJs`) round-trip preserves `audit` repository coverage without double-nesting.
hook.rsA();
hook.ing(JSON.stringify({
  repository_audit: {
    repositories: [
      { repository: 'org/alpha', status: 'scanned', findings: 1 },
      { repository: 'org/beta', status: 'skipped', reason: 'archived' },
    ],
  },
  findings: [{
    rule: { id: 'acme.token', name: 'Acme Token' },
    finding: { path: 'a.txt', line: 1, snippet: 'secret-1', validation: { status: 'Not Attempted' } },
  }],
}), hook.acc, 'audit.json');
hook.rbd(1);
assert.equal(hook.aRp().length, 2);
const exportedJson = hook.eJs();
hook.rsA();
hook.ing(exportedJson, hook.acc, 'kingfisher-filtered.json');
hook.rbd(1);
const roundTripped = hook.aRp();
assert.equal(roundTripped.length, 2);
assert.deepEqual(Array.from(roundTripped, r => r.repository), ['org/alpha', 'org/beta']);

console.log('Viewer URL, text rendering, severity, last-used, audit round-trip, and CSP-safe export regressions passed.');
