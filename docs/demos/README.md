# Kingfisher visual demos

The [basic demo](../kingfisher-usage-01.gif) shows five synthetic credentials
that survive in Git history after removal from the working tree. Playback is
intentionally slowed down for readability. See **Scan Duration** in the summary
for the actual scan time or [view the findings](findings-thumbnail.png).

## Record the CLI and viewer

From the repository root, use Bash, Git, Node.js 22 or later, [VHS](https://github.com/charmbracelet/vhs)
with `ttyd`, and FFmpeg with `libx264`. Install Playwright locally for the demos.
The captures in this checkout used VHS 0.12.1 and Playwright 1.66.1.

```bash
cargo build --locked --bin kingfisher
npm install --prefix docs/demos --no-save --package-lock=false playwright
docs/demos/node_modules/.bin/playwright install chromium
PATH="$PWD/target/debug:$PATH" bash docs/demos/make_demos.sh
```

[make_demos.sh](make_demos.sh) creates a temporary two-commit repository.
The terminal shows `kingfisher scan demo --view-report`, pauses on the GitHub
and GCP findings, then shows the scan summary. [scan-demo.mjs](scan-demo.mjs)
extracts those fields from the CLI's `pretty` output and captures JSON separately
for the viewer. Both scans must exit `205`. All validation stays local.

| Synthetic credential | Viewer status | Why |
|---|---|---|
| GitHub classic and fine-grained tokens | **Active** | A local mock accepts only these two tokens. |
| GCP service account key | **Inactive** | The fixture omits `project_id` and `client_email`, so validation fails before any network request. |
| Short-lived AWS Bedrock token and 1Password secret key | **Not Attempted** | These rules have no validator. |

[record.mjs](record.mjs) checks each result and loads the JSON in an offline
browser. It selects **Findings → Active**, filters for `publish` and opens `ci/publish.env`
to show the mock account and the permalink to line 2 in the original commit.
The CLI's **Git Link** and the viewer's **File** link use the same full commit
hash, file path and line number. The example host `git.example` is a placeholder.
The demo repository stays local.

The recording scrolls to **CLI Remediation Commands**. For a GitHub token, `kingfisher revoke`
reports the exposure to GitHub. Use `kingfisher validate` afterward to check
whether the token still works. The recording copies both commands to an
in-memory clipboard without executing them or changing the system clipboard.

The script also refreshes the [access-map GIF](../kingfisher-usage-access-map-01.gif),
[MP4](../kingfisher-usage-access-map-02.mp4), [Overview](../assets/screenshots/triager-overview.jpg),
[AWS authorization evidence](../assets/screenshots/blast-radius-investigation.jpg),
and [Flow Map](../assets/screenshots/blast-radius-map.jpg) using the bundled
[synthetic investigation](../viewer/investigation-demo.json). The script never
connects to a running viewer. To use an existing Chromium binary, set
`CHROMIUM_PATH` to the executable.

## Rebuild the captioned walkthrough

After recording, use Python 3 and FFmpeg with the `drawtext` filter. Supply
a local font file. The checked-in animation uses DejaVu Sans. The
[manifest](investigation-demo.json) sets each screenshot, caption and duration.

```bash
python3 docs/demos/make-investigation-demo.py docs/demos/investigation-demo.json \
  --font /path/to/DejaVuSans.ttf \
  --output docs/assets/screenshots/investigation-walkthrough.gif --overwrite
uv run docs-site/scripts/prepare-docs.py
uv run docs-site/scripts/mkdocs.py build --strict
```

Review the clips and stills at README width. Check the command, commit, file,
line number and screenshot crops after UI changes. Keep all data synthetic and
exclude personal paths, real credentials and private account information.
