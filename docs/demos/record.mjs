// Called from make_demos.sh in the temporary directory containing the two VHS recordings.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const { chromium } = createRequire(import.meta.url)("playwright");
const viewer = resolve(import.meta.dirname, "../viewer");
const report = JSON.parse(readFileSync("report.json", "utf8"));
const commit = execFileSync("git", ["-C", "demo", "rev-parse", "HEAD^"], { encoding: "utf8" }).trim();
const blobUrl = `https://git.example/acme/demo/blob/${commit}`;
const findings = report.findings.map(({ rule, finding }) => {
  assert.equal(finding.git_metadata?.commit?.author?.email, "dev@example.org");
  assert.equal(finding.git_metadata.file.url, `${blobUrl}/${finding.path}#L${finding.line}`);
  return [finding.path, rule.id, finding.validation.outcome];
});
assert.deepEqual(findings.sort(), [
  ["ci/publish.env", "betterleaks.github-pat", "verified_active"],
  ["config/aws.env", "betterleaks.aws-amazon-bedrock-api-key-short-lived", "not_attempted"],
  ["config/build.env", "betterleaks.github-fine-grained-pat", "verified_active"],
  ["config/gcp.json", "betterleaks.gcp-service-account", "verified_inactive"],
  ["config/vault.env", "betterleaks.1password-secret-key", "not_attempted"],
]);

// Supply the same local assets and /report endpoint as the CLI. No listener,
// external requests or connection to a viewer already running on the machine.
async function capture(browser, name, source, interact) {
  const page = await browser.newPage({
    viewport: { width: 1240, height: name === "usage" ? 920 : 800 }, colorScheme: "dark",
    reducedMotion: "reduce", timezoneId: "UTC", locale: "en-US", offline: true,
  });
  page.setDefaultTimeout(5000);
  const assets = new Map([
    ["/", resolve(viewer, "index.html")],
    ["/kingfisher_logo.png", resolve(viewer, "kingfisher_logo.png")],
    ["/report", source],
  ]);
  await page.route("**/*", route => {
    const path = assets.get(new URL(route.request().url()).pathname);
    return path ? route.fulfill({ path }) : route.abort();
  });
  await page.goto("http://127.0.0.1:7890/");
  await page.evaluate(() => document.fonts.ready);
  // Headless screenshots omit the pointer. Show its position during clicks
  // and leave the reading pauses unobstructed.
  const pointer = await page.evaluateHandle(() => {
    const dot = document.createElement("div");
    dot.style.cssText = "position:fixed;z-index:99999;pointer-events:none;width:14px;height:14px;" +
      "border-radius:50%;background:#00ed64;border:2px solid #fff;box-shadow:0 0 0 5px #00ed6444";
    dot.hidden = true;
    document.body.appendChild(dot);
    document.addEventListener("mousemove", event => {
      dot.style.left = (event.clientX - 7) + "px";
      dot.style.top = (event.clientY - 7) + "px";
    });
    return dot;
  });
  const frames = [];
  let duration = 0;
  async function hold(seconds) {
    duration += seconds;
    const path = `${name}-${frames.length}.png`;
    await page.screenshot({ path, animations: "disabled" });
    frames.push(`file '${path}'\nduration ${seconds}`);
  }

  let from = { x: 620, y: 400 };
  async function click(target) {
    await target.scrollIntoViewIfNeeded();
    const box = await target.boundingBox();
    const to = { x: box.x + Math.min(box.width / 2, 124), y: box.y + box.height / 2 };
    await pointer.evaluate(dot => { dot.hidden = false; });
    for (let i = 1; i <= 6; i++) {
      const t = (1 - Math.cos(Math.PI * i / 6)) / 2;
      await page.mouse.move(from.x + (to.x - from.x) * t, from.y + (to.y - from.y) * t);
      await hold(name === "access" && i === 6 ? 0.3 : 0.1);
    }
    await pointer.evaluate(dot => { dot.hidden = true; });
    await page.mouse.click(to.x, to.y);
    from = to;
  }

  await interact(page, hold, click);
  await page.close();
  // A repeated last frame tells FFmpeg how long to hold the final screen.
  frames.push(`file '${name}-${frames.length - 1}.png'\nduration 0.04`);
  writeFileSync(`${name}.ffconcat`, frames.join("\n") + "\n");
  encode(name === "usage" ? "scan" : "investigation", name, duration);
}

async function showCommands(page, hold, click) {
  // Leave room under both commands for the viewer's copy confirmation.
  const dialog = page.locator("#db");
  const commands = dialog.locator(".cm");
  const revoke = commands.filter({ hasText: "kingfisher revoke " });
  const distance = await dialog.evaluate(el => el.scrollHeight - el.clientHeight);
  for (let i = 1; i <= 6; i++) {
    const top = distance * (1 - Math.cos(Math.PI * i / 6)) / 2;
    await dialog.evaluate((el, y) => { el.scrollTop = y; }, top);
    await hold(0.1);
  }
  await hold(0.8);

  // Exercise the viewer's Copy buttons without touching the system clipboard
  // or executing either command. Reset the viewer's feedback timer between clicks.
  await page.clock.install();
  const caption = await page.evaluateHandle(() => {
    const clipboard = { writeText: async text => { clipboard.text = text; } };
    Object.defineProperty(navigator, "clipboard", { value: clipboard });
    const el = document.createElement("aside");
    el.style.cssText = "position:fixed;left:30px;width:354px;z-index:9999;pointer-events:none;" +
      "transform:translateY(-50%);padding:18px 22px;background:#001e2b;color:#fff;" +
      "border-left:4px solid var(--accent);border-radius:0 10px 10px 0;box-shadow:0 6px 26px #0005";
    document.body.appendChild(el);
    return el;
  });
  for (const [action, step, accent, note] of [
    ["revoke", 1, "#ffce70", "Report the exposed token to GitHub for revocation."],
    ["validate", 2, "#92c8ff", "Check whether GitHub still accepts the old token."],
  ]) {
    const row = commands.filter({ hasText: `kingfisher ${action} ` });
    const command = await row.locator("code").innerText();
    assert.ok(command.startsWith(`kingfisher ${action} `));
    const box = await row.boundingBox();
    await caption.evaluate((el, { action, step, accent, note, y }) => {
      el.style.setProperty("--accent", accent);
      el.style.top = y + "px";
      el.innerHTML = `
        <div style="color:var(--accent);font:700 14px system-ui;letter-spacing:2px">STEP ${step} OF 2</div>
        <div style="font:700 24px Menlo,monospace;margin:8px 0">kingfisher ${action}</div>
        <div style="color:#e4f1f5;font:18px/1.4 system-ui">${note}</div>`;
    }, { action, step, accent, note, y: box.y + box.height / 2 });
    await click(row.getByRole("button", { name: "Copy" }));
    await page.locator("#toast").getByText("Copied", { exact: true }).waitFor();
    assert.equal(await page.evaluate(() => navigator.clipboard.text), command);
    const toast = await page.locator("#toast").boundingBox();
    const bottom = await revoke.evaluate(el => el.getBoundingClientRect().bottom);
    assert.ok(bottom < toast.y, "The copy confirmation must leave both commands visible");
    await hold(2.5);
    await page.clock.fastForward(2700);
  }
}

// Keep both observed and conditional permissions in view in the AWS evidence.
async function showPermissions(page) {
  await page.locator("#am-out details pre").evaluate(el => {
    const line = el.textContent.split("\n").findIndex(s => s.includes('"permission": "ListBuckets"'));
    if (line < 0) throw new Error("Missing ListBuckets evidence");
    const style = getComputedStyle(el);
    el.scrollTop = (line - 1) * parseFloat(style.lineHeight) + parseFloat(style.paddingTop);
  });
}

// Capture the higher-resolution stills used in the guides and captioned GIF.
async function captureScreenshots(browser) {
  const page = await browser.newPage({
    viewport: { width: 1560, height: 922 },
    deviceScaleFactor: 1.5,
    colorScheme: "dark",
    reducedMotion: "reduce",
    timezoneId: "UTC",
    locale: "en-US",
    offline: true,
  });
  await page.goto(pathToFileURL(resolve(viewer, "index.html")).href);
  await page.locator("#fi").setInputFiles(resolve(viewer, "investigation-demo.json"));
  await page.locator("#view-overview .mts").waitFor();
  await page.locator("#toast").waitFor({ state: "hidden" });

  async function screenshot(name, clip) {
    await page.mouse.move(4, 4);
    await page.evaluate(() => document.fonts.ready);
    const options = { clip, animations: "disabled" };
    await page.screenshot({ ...options, quality: 89, path: name + ".jpg" });
    if (name === "blast-radius-investigation") {
      await page.screenshot({ ...options, path: "access-map.png" });
    }
  }

  await screenshot("triager-overview");
  await page.locator("#workspace-tab-access").click();
  await page.locator('#am-ch [data-ap="aws"]').click();
  await page.locator("#am-out article summary").click();
  await showPermissions(page);
  const { x, y, width, height } = await page.locator("#am-section .ph").boundingBox();
  const panel = { x, width, height: Math.round(width * 9 / 16) };
  await screenshot("blast-radius-investigation", { ...panel, y: Math.round(y + height) });
  await page.locator("#am-mm").click();
  await page.getByRole("img", { name: "Blast radius flow map" }).waitFor();
  const header = await page.locator(".top").boundingBox();
  await screenshot("blast-radius-map", { ...panel, y: header.y });
  await page.close();
}

// Keep the time spent reading each screen independent of browser or CPU speed.
function encode(intro, name, duration) {
  // Absorb small VHS timing differences on the summary frame. Keep the CLI
  // at 11 seconds independently of the length of the viewer walkthrough.
  const summary = name === "usage"
    ? ",tpad=stop_mode=clone:stop_duration=1,trim=duration=11"
    : "";
  execFileSync("ffmpeg", [
    "-hide_banner", "-loglevel", "error", "-nostdin", "-y", "-filter_complex_threads", "1",
    "-i", `${intro}.gif`, "-f", "concat", "-i", `${name}.ffconcat`,
    "-filter_complex", [
      `[0:v]fps=10${summary},setsar=1[tty]`,
      `[1:v]fps=10,trim=duration=${duration.toFixed(1)},setsar=1[ui]`,
      "[tty][ui]concat=n=2:v=1:a=0,split[screen][colors]",
      "[colors]palettegen=stats_mode=diff[palette]",
      "[screen][palette]paletteuse=dither=none:diff_mode=rectangle",
    ].join(";"),
    "-loop", "0", `${name}.gif`,
  ]);
}

const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH });
try {
  await captureScreenshots(browser);
  await capture(browser, "usage", resolve("report.json"), async (page, hold, click) => {
    await page.locator("#workspace-tab-findings").click();
    const row = page.locator("[data-fk]").filter({ hasText: "ci/publish.env" });
    await row.waitFor();
    const active = page.locator('[data-pr="active"]');
    await active.getByText("2", { exact: true }).waitFor();
    await page.screenshot({ path: "findings.png" });
    await hold(1.9);
    await click(active);
    await page.locator("#f-ct").filter({ hasText: "Showing 2" }).waitFor();
    await hold(0.8);
    const search = page.locator("#f-q");
    await click(search);
    for (const letter of "publish") {
      await search.press(letter);
      await hold(0.1);
    }
    await page.locator("#f-ct").filter({ hasText: "Showing 1" }).waitFor();
    await hold(0.6);
    await click(row.getByText("github-pat", { exact: true }));
    const drawer = page.locator("#db");
    await drawer.getByText("Active", { exact: true }).waitFor();
    await drawer.getByText("demo-publish", { exact: true }).waitFor();
    const permalink = drawer.getByRole("link", { name: "ci/publish.env:2" });
    assert.equal(await permalink.getAttribute("href"), `${blobUrl}/ci/publish.env#L2`);
    await permalink.hover();
    await hold(2.6);
    await showCommands(page, hold, click);
  });

  await capture(browser, "access", resolve(viewer, "investigation-demo.json"), async (page, hold, click) => {
    await page.locator("#workspace-tab-overview").click();
    await hold(3);
    await click(page.locator("#workspace-tab-access"));
    await hold(1.6);
    await click(page.locator('#am-ch [data-ap="aws"]'));
    const aws = page.locator("#am-out article").filter({ hasText: "example-demo-build" });
    await hold(1.6);
    await click(aws.locator("summary"));
    await showPermissions(page);
    await aws.locator("details pre").scrollIntoViewIfNeeded();
    await hold(4);
    // Bring the view switcher back below the sticky header.
    await page.evaluate(() => window.scrollTo(0, 0));
    await hold(0.5);
    await click(page.locator("#am-mm"));
    await page.getByRole("img", { name: "Blast radius flow map" }).scrollIntoViewIfNeeded();
    await hold(4);
  });
} finally {
  await browser.close();
}
execFileSync("ffmpeg", [
  "-hide_banner", "-loglevel", "error", "-nostdin", "-y", "-i", "access.gif",
  "-c:v", "libx264", "-crf", "16", "-pix_fmt", "yuv420p", "-movflags", "+faststart", "access.mp4",
]);
