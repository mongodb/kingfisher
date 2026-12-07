---
date: 2026-11-19
slug: build-your-own-secret-scanning-bot-in-nodejs--git-history-included
title: "Embed secret scanning in Node.js with Kingfisher Workbench"
description: >
  Run the Kingfisher Workbench demo to see Git history scanning, a redacted
  report, and credential validation against a local mock. Use the same native
  Node.js SDK to build a pull request bot.
categories:
  - Tutorials
tags:
  - nodejs
  - sdk
  - typescript
  - git
  - secret-scanning
  - validation
---

# Embed secret scanning in Node.js with Kingfisher Workbench

Kingfisher Workbench is a runnable Node.js app that scans a directory and its
Git history, then presents the findings in a searchable, redacted HTML report.
Its demo follows two synthetic tokens from detection through validation and
lets you review a revocation request against a local mock provider.
[Workbench source and setup](https://github.com/mongodb/kingfisher/tree/main/javascript/examples/kingfisher-workbench)

Workbench runs the Rust engine inside Node.js through the
`kingfisher-secret-scanner` SDK. The SDK reads Git objects directly and runs
native work off the event loop. You can use the same SDK in a pull request bot,
an editor extension, or a service. [Node.js SDK on npm](https://www.npmjs.com/package/kingfisher-secret-scanner)

<!-- more -->

<span id="see-it-all-in-kingfisher-workbench"></span>

## Run the Workbench demo

The demo creates a temporary Git repository and starts a mock provider on
loopback. The report shows one synthetic token that is active in the working
tree and one inactive token that survives only in Git history. Both values
are redacted. Expand the history finding to see the commit associated with it.

![Kingfisher Workbench report with redacted values, one active token, and one inactive history finding](https://raw.githubusercontent.com/mongodb/kingfisher/main/javascript/examples/kingfisher-workbench/screenshots/report-overview.png)

*Workbench report from the synthetic demo captured with SDK 1.0.0.*

To run it yourself, use Node.js 22.13.0 or later in the 22 series, 24, or 26.
The fixture setup uses Git to create the example commits. From the
`javascript` directory in a Kingfisher checkout, build the SDK and start the
demo. [Native SDK build requirements](../../reference/javascript-bindings.md#build-and-test-from-a-checkout)

```sh
npm ci
npm run build:debug
node examples/kingfisher-workbench/scripts/checkout.mjs demo
```

Open the local URL printed in the terminal. Select **Revoke** on the active
finding to see the per-credential confirmation. The screenshot shows the
unchecked acknowledgement and disabled submit button. If you confirm in the
demo, the mock changes an in-memory value for that synthetic token. Press
Ctrl+C to stop the demo and remove its temporary repository and reports.

![Workbench revocation confirmation for a synthetic token with acknowledgement unchecked](https://raw.githubusercontent.com/mongodb/kingfisher/main/javascript/examples/kingfisher-workbench/screenshots/report-revocation.png)

## What to reuse in your app

Use the scanning pipeline when you need to combine current files and Git
history, scan content offline, and keep the source location with each finding.
The scanner retains the full finding group so the validator can resolve
credentials made up of multiple values. Workbench then builds the HTML report
from redacted results. [Scanning and validation source](https://github.com/mongodb/kingfisher/blob/main/javascript/examples/kingfisher-workbench/src/agent.mjs)

Normal Workbench scans default to offline detection and redacted output.
Validation requires explicit opt-in. Revocation also requires a separate
opt-in, the original validated result in the running process, and browser
confirmation for each action. Saved HTML reports remain read-only.
[Workbench architecture and scan options](https://github.com/mongodb/kingfisher/tree/main/javascript/examples/kingfisher-workbench)

## A pull request bot in under 30 lines

Install the SDK in a project that runs one of the supported Node.js versions.

```sh
npm install kingfisher-secret-scanner@latest
```

Save this as `pr-secret-bot.mjs`. It scans only the file versions the branch
added or changed since a base ref. It checks whether each credential still
works, then prints [GitHub Actions annotations](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands#setting-an-error-message)
that show up inline on the pull request diff.

```javascript
import { Scanner, Validator, gitInputs } from 'kingfisher-secret-scanner'

const base = process.argv[2] ?? 'origin/main'
const scanner = await Scanner.create()
const validator = new Validator({ timeoutMs: 5000, concurrency: 4 })
let blocking = 0

try {
  // Only the blobs this branch adds or changes since `base`.
  const changes = gitInputs('.', { mode: 'diff', refs: ['HEAD'], sinceCommit: base })
  for await (const { input, findings } of scanner.scanInputs(changes)) {
    const candidates = findings.filter(finding => finding.visible)
    if (candidates.length === 0) continue

    // Pass every finding so paired values resolve; check only the visible ones.
    for (const { finding, outcome } of await validator.validate(findings, { candidates })) {
      const { line, column } = finding.location
      const level = outcome === 'verified_inactive' ? 'warning' : 'error'
      console.log(`::${level} file=${input.path},line=${line},col=${column}::${finding.ruleId} (${outcome})`)
      if (level === 'error') blocking += 1
    }
  }
} finally {
  await Promise.all([scanner.close(), validator.close()])
}
process.exitCode = blocking > 0 ? 1 : 0
```

In GitHub Actions, set `fetch-depth: 0` so the job has the base branch for the
diff.

```yaml
on: pull_request
jobs:
  secrets:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }
      - uses: actions/setup-node@v4
        with: { node-version: 22 }
      - run: npm install kingfisher-secret-scanner@latest
      - run: node pr-secret-bot.mjs origin/${{ github.base_ref }}
```

The policy is yours to set. This one is strict. A key the provider confirms is
dead gets a warning. Anything else blocks the merge, including a live key, an
unreachable provider, or a rule with no live check. You could just as easily
post a PR comment, open a ticket for `verified_active` findings only, or send
them to Slack.

- **It scans changed files.** `mode: 'diff'` yields only the
  files whose content at `HEAD` differs from `sinceCommit`, so the check stays
  fast on large repositories. To also catch a key that was added and then
  removed within the branch, switch to `mode: 'history'` with the same
  `sinceCommit`. That scans every commit the branch adds. For a pre-commit
  hook, use `'staged'`.
- **Paired credentials resolve.** Some keys only work as a pair, such as an AWS
  key ID and its secret. Passing the full `findings` batch lets the validator
  find the other half. `candidates` limits which findings get a live check.
- **Secrets stay out of the log.** The annotations carry only the rule ID and
  position. When you need a structured report, `toJSON()` redacts the secret
  and captures by default.

## Find what's still in history

A PR bot catches new leaks. To audit what has already landed, scan the working
tree and commits reachable from `HEAD` with the same scanner.

```javascript
import { Scanner, filesystem, gitInputs } from 'kingfisher-secret-scanner'

const root = process.argv[2] ?? '.'
const scanner = await Scanner.create()

async function report(inputs) {
  for await (const result of scanner.scanInputs(inputs)) {
    if (result.findings.some(finding => finding.visible)) {
      console.log(JSON.stringify(result.toJSON()))
    }
  }
}

try {
  await report(filesystem([root]))
  await report(gitInputs(root, { mode: 'history', refs: ['HEAD'] }))
} finally {
  await scanner.close()
}
```

Each `ScanResult` arrives as soon as its input finishes. For Git inputs, it
carries the commit and blob identifiers, so you can see where a deleted key
lives on. Set `refs: null` to walk every local branch and tag, not just `HEAD`.

The same `Scanner` works in other places too. In an editor extension, pass an
unsaved buffer straight to `scan()` and flag a key before it's ever written to
disk. In a review dashboard, call `scanFile()` on each changed file. In an upload
service, add `expandArchives()` to the input pipeline to look inside zips and
tarballs. See the [JavaScript and TypeScript SDK guide](../../reference/javascript-bindings.md).

## Why it's fast enough for every push

`Scanner.create()` compiles the built-in rules into a single
[Vectorscan](https://github.com/VectorCamp/vectorscan) database. Vectorscan
uses SIMD instructions to match every rule in one pass over the bytes. It
doesn't run a separate regex per rule. Only the candidates it finds go to Rust
regexes for capture confirmation and rule filters. Create one scanner per
process and reuse it, so you pay the compilation cost once. See the
[matching architecture](../../reference/architecture.md).

For a shorter example of validation with a synthetic token and a local mock,
run the [standalone validation recipe](https://github.com/mongodb/kingfisher/blob/main/javascript/examples/local-workflow.mjs).
