// Run from the temporary Git fixture created by make_demos.sh.
import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import { once } from "node:events";
import { writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { promisify, styleText } from "node:util";

const run = promisify(execFile);

// Keep the CLI's own text and field order. The full responses and suggested
// commands would push the file paths off the bottom of the recording.
function writeExcerpts(pretty) {
  const blocks = pretty.split(/\n\n+/);
  const fields = /^ \|(Finding|Confidence|Validation|Line Num|Path|__Git Link)\./;
  for (const [name, rule] of [["github", "GITHUB-PAT"], ["gcp", "GCP-SERVICE-ACCOUNT"]]) {
    const block = blocks.find(text => text.split("\n", 1)[0].endsWith(`[BETTERLEAKS.${rule}]`));
    assert.ok(block, `Missing CLI finding for ${rule}`);
    const [heading, ...body] = block.split("\n");
    const lines = body.filter(line => fields.test(line));
    assert.equal(lines.length, 6, `Unexpected CLI fields for ${rule}`);

    // Piped output loses the interactive colors from src/reporter/styles.rs.
    const active = block.includes("Active Credential");
    const color = (style, text) => styleText(style, text, { validateStream: false });
    const title = color(active ? ["bold", "cyanBright"] : "whiteBright", heading);
    const excerpt = lines.map(line => line.replace(/^([^:]+: )(.+)$/, (match, label, value) => {
      if (active && label.includes("Validation")) return label + color(["bold", "cyanBright"], value);
      if (label.includes("Git Link")) return label + color("blueBright", value);
      if (/\|(Finding|Path)\./.test(label)) return label + color(active ? "cyanBright" : "yellow", value);
      return match;
    }));
    writeFileSync(`${name}.txt`, [title, ...excerpt].join("\n") + "\n\n");
  }
}

const accounts = new Map();
for (const name of ["ci/publish", "config/build"]) {
  const file = execFileSync("git", ["-C", "demo", "show", `HEAD^:${name}.env`], { encoding: "utf8" });
  const [, token] = file.match(/^GITHUB_TOKEN=(.+)$/m);
  accounts.set(`token ${token}`, { id: accounts.size + 1, login: `demo-${name.split("/")[1]}` });
}
assert.equal(accounts.size, 2);

const checked = new Set();
const mock = createServer((req, res) => {
  const user = accounts.get(req.headers.authorization);
  if (req.method !== "GET" || req.url !== "/api/v3/user" || !user) {
    res.writeHead(401).end();
    return;
  }
  checked.add(user.id);
  res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify(user));
});

mock.listen(0, "127.0.0.1");
await once(mock, "listening");
try {
  const origin = `http://127.0.0.1:${mock.address().port}`;
  const args = [
    "scan", "demo", "--no-update-check", "--endpoint", `github=${origin}`,
    "--enable-internal-ips-for", "betterleaks.github-pat",
    "--enable-internal-ips-for", "betterleaks.github-fine-grained-pat",
    "--validation-retries=0",
  ];
  // Never forward fixture requests to a system proxy or a public provider.
  const env = {
    PATH: process.env.PATH, HOME: `${process.cwd()}/home`,
    HTTP_PROXY: origin, HTTPS_PROXY: origin, NO_PROXY: "127.0.0.1",
  };
  for (const format of ["json", "pretty"]) {
    checked.clear();
    const result = await run("kingfisher", [...args, "--format", format], { env }).catch(error => {
      if (error.code !== 205) throw error;
      return error;
    });
    assert.equal(result.code, 205, "Expected verified active findings");
    assert.equal(checked.size, 2, "Both tokens must be checked by the local mock");
    if (format === "pretty") writeExcerpts(result.stdout);
    writeFileSync(`report.${format}`, result.stdout);
  }
} finally {
  mock.close();
}
