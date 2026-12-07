'use strict';
const fs = require('node:fs');
const path = require('node:path');
const root = path.resolve(__dirname, '../..');
const destination = path.resolve(__dirname, '..');
const pkg = require('../package.json');
const nativeManifest = fs.readFileSync(path.join(root, 'crates/kingfisher-node/Cargo.toml'), 'utf8');
const nativeVersion = /^version\s*=\s*"([^"]+)"/m.exec(nativeManifest)?.[1];
if (nativeVersion !== pkg.version) throw new Error('JavaScript and native SDK versions must match');

for (const name of ['LICENSE', 'NOTICE']) fs.copyFileSync(path.join(root, name), path.join(destination, name));
