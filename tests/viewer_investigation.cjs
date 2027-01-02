const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const html = fs.readFileSync(path.join(__dirname, '../docs/viewer/index.html'), 'utf8');
const scripts = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\b[^>]*>/gi)].map(match => match[1]);

// Single network-call policy and clean static empty-state HTML.
assert.equal((html.match(/\bfetch\s*\(/g) || []).length, 1, 'Only the existing local /report load may use fetch');
const initialInstructions = html.match(/<span id="upload-instructions">([^<]+)<\/span>/)?.[1];
assert.equal(typeof initialInstructions, 'string', 'Initial upload instructions must be present as plain text');
assert.doesNotMatch(html.split(/<script\b/i)[0], /not affiliated/i, 'No global non-affiliation notice in static HTML');
for (const tool of ['Kingfisher', 'Gitleaks', 'TruffleHog']) {
  assert.ok(initialInstructions.includes(tool), `${tool} import support is visible without JavaScript`);
}

// Drawer lives outside all <section> tab panels so it stays visible from any workspace tab.
const sectionStack = [];
let drawerSections;
for (const [tag] of html.matchAll(/<\/?section\b[^>]*>|<aside\b[^>]*\bid="drw"[^>]*>/g)) {
  if (tag.startsWith('</')) sectionStack.pop();
  else if (tag.startsWith('<section')) sectionStack.push(tag);
  else { drawerSections = [...sectionStack]; break; }
}
assert.ok(drawerSections, 'Finding triage drawer is present');
assert.equal(drawerSections.length, 0, 'Shared triage drawer must live outside tab sections');

const hook = { noBootstrap: true };
const elements = {};
const makeEl = id => (elements[id] ||= {
  id, hidden: false, disabled: false, innerHTML: '', textContent: '', value: '', checked: false, dataset: {},
  classList: { toggle() {}, remove() {}, add() {} },
  setAttribute() {},
  querySelectorAll: () => [],
  focus() {},
});
const requests = [];
let mockFetch = async (url, options) => {
  requests.push({ url, options });
  return { ok: false, status: 404 };
};
const ctx = vm.createContext({
  __KF_VIEWER_TEST__: hook,
  URL: Object.assign(function FakeURL(u) { return new URL(u); }, {
    createObjectURL: () => 'blob:test',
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
  fetch: (...args) => mockFetch(...args),
  setTimeout: () => 0,
  clearTimeout() {},
});
vm.runInContext(scripts.join('\n'), ctx);

const entry = (evidence = {}, overrides = {}) => ({
  provider: 'aws', account: 'Example identity', fingerprint: 'example',
  groups: [{ resources: ['example-resource'], permissions: ['s3:GetObject'] }],
  provider_metadata: { authorization_evidence: evidence }, ...overrides,
});
const finding = hook.nF({
  rule: { id: 'example', name: 'Example credential' },
  finding: { fingerprint: 'example', validation: { status: 'Active Credential' } },
}, 0);

// Resource volume and benign wildcards are not capability-risk evidence.
const metadataOnly = entry({}, {
  groups: [{ resources: Array.from({ length: 100 }, (_, i) => `resource-${i}`), permissions: ['s3:List*'] }],
});
const normMetadataOnly = hook.nAm(metadataOnly, 0);
assert.equal(normMetadataOnly.adm, false);
assert.equal(normMetadataOnly.rsk, false);
assert.equal(normMetadataOnly.res.length, 100);
assert.equal(hook.rkI(finding, [normMetadataOnly]).lv, 'none');

const oldRead = hook.nAm(entry({}, { permissions_by_severity: { read_only: ['s3:List*'] } }), 0);
assert.equal(hook.rkI(finding, [oldRead]).lv, 'low');

const explicitRisk = hook.nAm(entry({ assessment: { capability_risk: 'high', legacy_severity: 'low', coverage: 'partial' } }), 0);
assert.equal(hook.rkI(finding, [explicitRisk]).lv, 'high');
assert.match(hook.rkI(finding, []).txt, /unknown/);

// Last-used validation enforces strict calendar/TZ rules, provider source gating, and newest timestamp merging.
const usedAt = (timestamp, provider = 'aws', source) => entry({}, {
  provider, token_details: { last_used_at: timestamp },
  provider_metadata: { credential_last_used_source: source },
});
const timedUse = usedAt('2026-01-02T01:05:06+01:00');
const dayOnlyUse = usedAt('2026-01-02', 'gcp', 'Google Cloud Policy Analyzer (day precision)');
const auditedUse = usedAt('2026-01-02T00:05:06Z', 'github', 'GitHub audit <latest event>');

assert.match(hook.aCh(hook.nAm(timedUse, 0)), /<strong>Last used<\/strong> <time datetime="2026-01-02T00:05:06\.000Z">[^<]+UTC<\/time>/);
assert.ok(hook.aCh(hook.nAm(auditedUse, 0)).includes('GitHub audit &lt;latest event&gt;'));
assert.ok(!hook.aCh(hook.nAm(usedAt(null, 'github', 'GitHub audit <latest event>'), 0)).includes('latest event'));
assert.ok(hook.aCh(hook.nAm(dayOnlyUse, 0)).includes('<time datetime="2026-01-02">2026-01-02</time>'));
for (const unavailable of [
  entry(), usedAt('1'), usedAt('2026-02-31'), usedAt('2026-02-31T12:00:00Z'),
  usedAt('2026-01-02T12:00:00'), usedAt('2026-01-03', 'ibm_cloud'), usedAt('2026-01-02', 'monday'),
]) {
  assert.match(hook.aCh(hook.nAm(unavailable, 0)), /<strong>Last used<\/strong> Unavailable/);
}

const ibmUse = usedAt('2026-01-02T00:00:00Z', 'ibm_cloud', 'IBM Cloud IAM');
assert.equal(hook.mAm(ibmUse, usedAt('2026-01-03', 'ibm_cloud')).token_details.last_used_at, ibmUse.token_details.last_used_at);
assert.equal(hook.mAm(ibmUse, entry({}, { provider: 'ibm_cloud' })).provider_metadata.credential_last_used_source, 'IBM Cloud IAM');
assert.equal(hook.mAm(ibmUse, { ...dayOnlyUse, provider: 'ibm_cloud' }).token_details.last_used_at, ibmUse.token_details.last_used_at);
assert.equal(hook.mAm(timedUse, usedAt('2026-01-03')).token_details.last_used_at, '2026-01-03');
assert.equal(hook.mAm(auditedUse, { ...timedUse, provider: 'github' }).provider_metadata.credential_last_used_source, 'GitHub audit <latest event>');
assert.equal(hook.mAm(auditedUse, usedAt('2026-01-03', 'github')).provider_metadata.credential_last_used_source, undefined);

// Empty enumeration may identify a principal without establishing resource access.
const identityOnly = entry({}, {
  context: { identity_id: 'arn:example:identity' },
  groups: [{ resources: ['arn:example:identity'], permissions: [] }],
});
assert.equal(hook.nAm(identityOnly, 0).res.length, 0);

// Narrow observed probes carry explicit scope caveat in rationale.
const narrowObservation = hook.nAm(entry({
  probes: [{ service: 'storage', method: 'ListBuckets', status: 'accepted' }],
  assessment: {
    capability_risk: 'low',
    capabilities: [{ permission: 's3:ListAllMyBuckets', category: 'metadata_read', reach: 'direct', evidence: 'observed', scope: '*' }],
  },
}), 0);
assert.equal(hook.rkI(finding, [narrowObservation]).lv, 'low');
assert.match(hook.rkI(finding, [narrowObservation]).txt, /recorded method and scope/);

// Unclassified permissions remain in unP rather than silently joining read-only or risky buckets.
const unclassified = hook.nAm({ provider: 'aws', groups: [{ permissions: ['read:custom'] }] }, 0);
assert.deepEqual([...unclassified.unP], ['read:custom']);
assert.equal(unclassified.rkP.length, 0);
assert.equal(unclassified.roP.length, 0);

// Explicit assessment.resources is authoritative (including []); malformed falls back to legacy groups.
const noDetailedResources = entry({ assessment: { resources: [] } }, { groups: [{ resources: ['project:placeholder'], permissions: [] }] });
assert.equal(hook.nAm(noDetailedResources, 0).res.length, 0);
const observedInventory = entry({ assessment: { resources: [{ resource_type: 'bucket', name: 'observed-bucket', permissions: [] }] } });
assert.deepEqual([...hook.nAm(observedInventory, 0).res], ['bucket:observed-bucket']);
assert.equal(hook.nAm(entry({}, { groups: [{ resources: ['bucket:old-inventory'], permissions: [] }] }), 0).res.length, 1);
assert.equal(hook.nAm(entry({ assessment: { resources: 'malformed' } }), 0).res.length, 1);

// Detailed assessment.capabilities overrides legacy classification and deduplicates cleanly.
const reclassified = hook.nAm(entry({
  assessment: {
    capabilities: [
      { permission: 'secrets:GetSecret', category: 'sensitive_read' },
      { permission: 'identity:CreateToken', category: 'credential_minting' },
      { permission: 'inventory:List', category: 'metadata_read' },
    ],
  },
}, { permissions_by_severity: { read_only: ['secrets:GetSecret', 'identity:CreateToken', 'inventory:List'] } }), 0);
assert.deepEqual([...reclassified.rkP], ['secrets:GetSecret']);
assert.deepEqual([...reclassified.peP], ['identity:CreateToken']);
assert.deepEqual([...reclassified.roP], ['inventory:List']);
assert.equal(reclassified.rsk, true);

const dupCap = hook.nAm(entry({
  assessment: {
    capabilities: [
      { permission: 'secrets:GetSecret', category: 'sensitive_read' },
      { permission: 'secrets:GetSecret', category: 'sensitive_read' },
      { permission: 'inventory:List', category: 'metadata_read' },
    ],
  },
}, {
  groups: [{ resources: ['account:example'], permissions: ['role:reader', 'state:Enabled'] }],
  permissions_by_severity: { risky: ['obsolete:legacy'], read_only: ['secrets:GetSecret', 'inventory:List'] },
}), 0);
assert.equal(dupCap.rkP.length, 1);
assert.equal(dupCap.roP.length, 1);
assert.equal(dupCap.unP.length, 0);
assert.equal(dupCap.perms.length, 2);
assert.equal(hook.nAm(entry({ assessment: { capabilities: [] } }, { permissions_by_severity: { risky: ['legacy:only'] } }), 0).rkP.length, 0);

// Bundled investigation-demo.json and sample-report.json ingest cleanly with disjoint permission buckets.
const demoPath = path.join(__dirname, '../docs/viewer/investigation-demo.json');
if (fs.existsSync(demoPath)) {
  const demo = JSON.parse(fs.readFileSync(demoPath, 'utf8'));
  for (const identity of demo.access_map) {
    const a = hook.nAm(identity, 0);
    assert.equal(a.adP.length + a.peP.length + a.rkP.length + a.roP.length + a.unP.length, a.perms.length, identity.provider);
  }
  const hf = hook.nAm(demo.access_map.find(identity => identity.provider === 'huggingface'), 0);
  assert.equal(hf.rkP.length, 0);
}

// Malformed assessment records (including objects with non-callable toString) never throw.
for (const assessment of [
  null, [], 'invalid', 7,
  {
    capability_risk: { toString: 7 },
    capabilities: [null, 7, [], 'text', { permission: 'custom:read', category: { toString: 7 }, scope: { toString: 7 } }],
    resources: [null, 8, [], {}, { name: 'safe', risk: { toString: 7 }, reason: { toString: 7 } }],
    risk_notes: [{ toString: 7 }],
    coverage: { toString: 7 },
  },
]) {
  const malformed = entry({ assessment });
  assert.doesNotThrow(() => {
    const a = hook.nAm(malformed, 0);
    hook.rkI(finding, [a]);
    hook.aCh(a);
  });
}

// Source permalink construction across supported Git hosts.
assert.equal(hook.buildSourcePermalink('https://github.com/org/repo', 'abc123', 'src/app.rs', 42), 'https://github.com/org/repo/blob/abc123/src/app.rs#L42');
assert.equal(hook.buildSourcePermalink('https://gitlab.com/org/repo', 'abc123', 'src/app.rs', 42), 'https://gitlab.com/org/repo/-/blob/abc123/src/app.rs#L42');
assert.equal(hook.buildSourcePermalink('https://bitbucket.org/org/repo', 'abc123', 'src/app.rs', 42), 'https://bitbucket.org/org/repo/src/abc123/src/app.rs#lines-42');
assert.equal(hook.buildSourcePermalink('https://dev.azure.com/org/proj/_git/repo', 'abc123', 'src/app.rs', 42), 'https://dev.azure.com/org/proj/_git/repo?path=/src/app.rs&version=GCabc123&line=42&lineEnd=42&lineStartColumn=1&lineEndColumn=1');
assert.equal(hook.buildSourcePermalink('https://gist.github.com/user/gistid', 'abc123', 'secret.env', 7), 'https://gist.github.com/user/gistid/abc123#file-secret-env-L7');

// Non-affiliation notice appears ONLY for Gitleaks or TruffleHog imports and clears on native/empty workspaces.
const glImport = [{ RuleID: 'demo', File: 'example.txt', Secret: 'example' }];
const thImport = [{ DetectorName: 'Demo', Raw: 'example', Verified: false }];
for (const [payload, expectedOwner] of [
  [null, null],
  [{ findings: [] }, null],
  [{ findings: [{ rule: { id: 'kf', name: 'KF' }, finding: { path: 'a.txt', snippet: 'x' } }] }, null],
  [glImport, /Gitleaks project/],
  [thImport, /Truffle Security Co\./],
  [{ findings: [{ rule: { id: 'kf', name: 'KF' }, finding: { path: 'a.txt', snippet: 'x' } }] }, null],
  [null, null],
]) {
  hook.rsA();
  if (payload) hook.ing(JSON.stringify(payload), hook.acc, 'report.json');
  hook.S.F = hook.acc.rF.map(hook.nF);
  hook.S.am = [];
  hook.S.au = [];
  hook.rH();
  const note = elements['import-note'];
  assert.equal(note.hidden, !expectedOwner);
  if (expectedOwner) {
    assert.match(note.textContent, /Not affiliated with/);
    assert.match(note.textContent, expectedOwner);
  } else {
    assert.equal(note.textContent, '', 'Native reports and cleared workspaces have no import notice');
  }
}

// Local CLI /report bootstrap uses cache: 'no-store' and handles 404 gracefully.
(async () => {
  await hook.bootCliReport();
  assert.equal(requests.length, 1);
  assert.equal(requests[0].url, '/report');
  assert.equal(requests[0].options.cache, 'no-store');

  mockFetch = async (url, options) => {
    requests.push({ url, options });
    return { ok: true, status: 200, text: async () => JSON.stringify({ findings: [{ rule: { id: 'demo', name: 'Demo' }, finding: { path: 'a.txt', snippet: 's' } }] }) };
  };
  await hook.bootCliReport();
  assert.equal(hook.S.F.length, 1);
  console.log('Viewer investigation risk, scope, last-used, capabilities, permalinks, non-affiliation, and local bootstrap regressions passed.');
})().catch(error => { console.error(error); process.exitCode = 1; });
