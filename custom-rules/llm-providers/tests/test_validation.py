"""Exercise provider detection and replay responses without external requests."""

import base64
from contextlib import contextmanager
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest


PACK = Path(__file__).resolve().parents[1]
REPO = PACK.parents[1]
KINGFISHER = os.environ.get(
    "KINGFISHER_BIN",
    str(REPO / "target" / "debug" / ("kingfisher.exe" if os.name == "nt" else "kingfisher")),
)
OPAQUE_KEY = "zP9f7ChH2Aw3Q8Kx1vWk64StMdEu5BRc"
UUID = "86bf47e2-8a6c-4538-b50a-5839deeda727"
BASETEN_DOTTED_KEY = "AbcDef12." + OPAQUE_KEY
COMPOSIO_KEY = "ak_Z0e9Wf7RqKsTj6UaMX2p"


class ProbeHandler(BaseHTTPRequestHandler):
    def handle_probe(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        self.server.requests.append((self.command, self.path, dict(self.headers), body))
        if self.server.responses:
            status, payload = self.server.responses.pop(0)
        else:
            status, payload = self.server.response_status, self.server.response_body
        self.send_response(status)
        if isinstance(payload, str):
            self.send_header("Content-Type", "text/plain")
            raw = payload.encode()
        else:
            self.send_header("Content-Type", "application/json")
            raw = json.dumps(payload).encode()
        if status == 302:
            self.send_header("Location", "/unexpected-redirect")
        self.end_headers()
        self.wfile.write(raw)

    do_GET = handle_probe
    do_POST = handle_probe
    do_DELETE = handle_probe

    def log_message(self, *_args):
        pass


@contextmanager
def loopback():
    with ThreadingHTTPServer(("127.0.0.1", 0), ProbeHandler) as server:
        server.requests = []
        server.responses = []
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server, f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            worker.join()


def execute(arguments, secret=""):
    result = subprocess.run(
        [KINGFISHER, *arguments, "--format", "json", "--no-update-check"],
        capture_output=True,
        text=True,
        input=secret,
        timeout=20,
    )
    if not result.stdout:
        raise AssertionError(f"Kingfisher exited {result.returncode}: {result.stderr}")
    return json.loads(result.stdout)


def validate_file(rules_file, rule, secret, variables=()):
    return execute(
        [
            "validate", "--no-builtins", "--allow-internal-ips", "--retries", "0",
            "--rules-path", str(rules_file), "--rule", rule, *variables, "-",
        ],
        secret,
    )


def user_rule(source, origin, local):
    """Change a single validator destination in a throwaway copy."""
    if origin not in source:
        raise AssertionError(f"Missing validator origin {origin!r}")
    return source.replace(origin, local)


def built_in_rule(rule):
    [result] = execute(["rules", "list", "--show-validation", "--rule", rule])
    return {key: result[key] for key in ("name", "id", "pattern", "validation")}


class RuleDetectionTests(unittest.TestCase):
    def scan_findings(self, root, *args):
        scan = subprocess.run(
            [KINGFISHER, "scan", str(root), *args, "--no-validate", "--no-dedup",
             "--format", "jsonl", "--no-update-check"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(scan.returncode, 200, scan.stderr)
        rows = [json.loads(line) for line in scan.stdout.splitlines() if line.startswith("{")]
        return [entry for entry in rows if "rule" in entry and "finding" in entry]

    def assert_scan_findings(self, root, expected):
        findings = {
            (entry["rule"]["id"], Path(entry["finding"]["path"]).resolve())
            for entry in self.scan_findings(
                root, "--rules-path", str(PACK), "--load-builtins=false", "--redact"
            )
        }
        self.assertEqual(findings, expected)

    def test_provider_rules_are_bundled_as_default_builtins(self):
        builtin_ids = {
            entry["id"]
            for entry in execute(["rules", "list", "--confidence", "low"])
        }
        pack_ids = {
            entry["id"]
            for entry in execute([
                "rules", "list", "--rules-path", str(PACK), "--load-builtins=false",
            ])
        }
        self.assertEqual(len(pack_ids), 78)
        self.assertEqual(pack_ids - builtin_ids, set())
        self.assertEqual(len(builtin_ids), 603)
        with tempfile.TemporaryDirectory() as directory:
            sample = Path(directory) / "sample.env"
            sample.write_text(
                'FIREWORKS_API_KEY="fw_3Z7kP9mQ2xV5nR8wL4tJ6bH1cY3sF9dG2aE5pU8vK4nM"\n'
                'BROWSERBASE_API_KEY="bb_live_1K9mN2pQ7rS4tV8wX1yZ3aB6cD0eF"\n',
                encoding="utf-8",
            )
            scan = subprocess.run(
                [KINGFISHER, "scan", str(sample), "--no-validate", "--no-dedup",
                 "--redact", "--format", "jsonl", "--no-update-check"],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(scan.returncode, 200, scan.stderr)
            rows = [json.loads(line) for line in scan.stdout.splitlines() if line.startswith("{")]
            found = {
                entry["rule"]["id"]
                for entry in rows if "rule" in entry and "finding" in entry
            }
            self.assertEqual(
                found,
                {"kingfisher.fireworks-ai-api-key", "kingfisher.browserbase-api-key"},
            )

    def test_retired_provider_selectors_report_only_betterleaks_findings(self):
        samples = (
            ("COMPOSIO_API_KEY", COMPOSIO_KEY, "composio-api-key"),
            ("E2B_API_KEY", "e2b_d59a44bd682cf0b73f48a6a7590d3eaf81cbd5f9", "e2b-api-key"),
            ("FIRECRAWL_API_KEY", "fc-" + UUID.replace("-", ""), "firecrawl-api-key"),
        )
        with tempfile.TemporaryDirectory() as directory:
            sample = Path(directory) / "providers.env"
            sample.write_text(
                "".join(f'{name}="{value}"\n' for name, value, _ in samples)
                + f'COMPOSIO_USER_API_KEY="uak_{OPAQUE_KEY}"\n'
                  'E2B_API_KEY="e2b_860f7bd1a9bbd86bd804c870671a2db1d1edefbdbfb24159a6e7bb19e70bdb3f"\n'
                + f'FIRECRAWL_API_KEY="fc-{UUID}"\n',
                encoding="utf-8",
            )
            rows = self.scan_findings(
                sample, "--rule", "kingfisher.composio.project-api-key",
                "--rule", "kingfisher.e2b-api-key", "--rule", "kingfisher.firecrawl-api-key",
            )
            self.assertCountEqual(
                [(row["rule"]["id"], row["finding"]["snippet"], row["finding"]["column_start"])
                 for row in rows],
                [(f"betterleaks.{rule}", value, len(name) + 2) for name, value, rule in samples],
            )

    def test_baseten_reports_full_prefixed_and_contextual_legacy_keys(self):
        dotted = BASETEN_DOTTED_KEY
        prefixed = "b10_" + dotted
        with tempfile.TemporaryDirectory() as directory:
            sample = Path(directory) / "baseten.env"
            sample.write_text(
                f"Authorization: Bearer {prefixed}\n"
                f'BASETEN_API_KEY="{prefixed}"\n'
                f'os.environ["BASETEN_TRUSS_AUTH_API_KEY"] = "{dotted}"\n'
                f'BASETEN_API_KEY="{OPAQUE_KEY}"\n'
                f'AUTH_TOKEN="{dotted}"\n'
                f'BASETEN_API_KEY="AbcDef1.2{OPAQUE_KEY}"\n'
                f'BASETEN_API_KEY="b10_AbcDef12.{OPAQUE_KEY[:-1]}."\n',
                encoding="utf-8",
            )
            rows = self.scan_findings(
                sample, "--rules-path", str(PACK / "baseten.yml"), "--load-builtins=false",
            )
            self.assertCountEqual(
                [(row["rule"]["id"], row["finding"]["snippet"], row["finding"]["line"])
                 for row in rows],
                [
                    ("kingfisher.baseten-api-key", prefixed, 1),
                    ("kingfisher.baseten-api-key", prefixed, 2),
                    ("kingfisher.baseten-legacy-api-key", dotted, 3),
                    ("kingfisher.baseten-legacy-api-key", OPAQUE_KEY, 4),
                ],
            )

    def test_baseten_preserves_qualified_and_nested_legacy_assignments(self):
        with tempfile.TemporaryDirectory() as directory:
            sample = Path(directory) / "baseten.txt"
            sample.write_text(
                f'baseten.api_key = "{OPAQUE_KEY}"\n'
                + json.dumps({"baseten": {"api_key": BASETEN_DOTTED_KEY}}) + "\n"
                + json.dumps({"other": {"api_key": OPAQUE_KEY}}) + "\n",
                encoding="utf-8",
            )
            rows = self.scan_findings(sample, "--rule", "kingfisher.baseten-legacy-api-key")
            self.assertCountEqual(
                [(row["finding"]["snippet"], row["finding"]["line"]) for row in rows],
                [(OPAQUE_KEY, 1), (BASETEN_DOTTED_KEY, 2)],
            )

    def test_generic_cli_fields_require_provider_config_paths(self):
        prime_config = json.dumps({"api_key": OPAQUE_KEY})
        modal_profile = f'oauth_client_secret = "{OPAQUE_KEY}"\noauth_refresh_token = "{OPAQUE_KEY}"'
        livekit_config = f"api_secret: {OPAQUE_KEY}"
        glean_config = json.dumps({"token": OPAQUE_KEY})
        glean_tokens = json.dumps({"access_token": OPAQUE_KEY})
        cases = (
            (Path(".prime", "config.json"), prime_config, ("prime-intellect-api-key.cli-config",)),
            (Path(".modal.toml"), modal_profile,
             ("modal-oauth-client-secret.profile", "modal-oauth-refresh-token.profile")),
            (Path(".livekit", "cli-config.yaml"), livekit_config, ("livekit-api-secret.cli-config",)),
            (Path(".vast_api_key"), OPAQUE_KEY, ("vast-ai-api-key.cli-config",)),
            (Path("vastai", "vast_api_key"), OPAQUE_KEY, ("vast-ai-api-key.cli-config",)),
            (Path(".glean", "config.json"), glean_config, ("glean-api-token.cli-config",)),
            (Path("glean-cli", "0123456789abcdef", "tokens.json"), glean_tokens,
             ("glean-api-token.cli-config",)),
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            expected = set()
            for index, (relative, content, rules) in enumerate(cases):
                sample = root / f"sample-{index}" / relative
                sample.parent.mkdir(parents=True)
                sample.write_text(content + "\n", encoding="utf-8")
                (sample.parent / "unrelated.txt").write_text(content + "\n", encoding="utf-8")
                expected.update((f"kingfisher.{rule}", sample.resolve()) for rule in rules)
            self.assert_scan_findings(root, expected)

    def test_azure_api_key_header_requires_azure_resource(self):
        key = "ed316b7a2e94c756a40f8d519fc80b62"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            azure = root / "azure.sh"
            azure.write_text(
                f'curl https://fixture.openai.azure.com/openai/v1/models -H "api-key: {key}"\n',
                encoding="utf-8",
            )
            (root / "unrelated.sh").write_text(
                f'curl https://fixture.example.invalid/models -H "api-key: {key}"\n',
                encoding="utf-8",
            )
            self.assert_scan_findings(root, {("kingfisher.azure-openai.api-key", azure.resolve())})

    def test_azure_annotated_key_checks_checksum(self):
        body = "VKd29fPT2Xk2PgU0vN9qYJJ7eyul1nvf22YK0rie8PBu8r2wIIzlJQQJ99CLFSgzeR8dVDNqAAABACOG"
        rule = "kingfisher.azure-openai.api-key"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for suffix in ("3gS2", "yTTq", "3gS3"):
                (root / f"{suffix}.env").write_text(
                    "AZURE_OPENAI_ENDPOINT=https://fixture.openai.azure.com\n"
                    f"AZURE_OPENAI_API_KEY={body}{suffix}\n",
                    encoding="utf-8",
                )
            expected = {(rule, (root / f"{suffix}.env").resolve()) for suffix in ("3gS2", "yTTq")}
            self.assert_scan_findings(root, expected)

    def test_hardened_prefixed_rules_match_valid_and_reject_false_positives(self):
        cases = (
            (
                "fireworks.yml",
                "kingfisher.fireworks-ai-api-key",
                (
                    'FIREWORKS_API_KEY="fw_3Z9kM7xP4nQ2vR8wT5yB6cD1eF3gH2jK4mN6pQ8rS9t"',
                    'FIREWORKS_API_KEY="fw_3Z9kM7xP4nQ2vR8wT5yB6cD1eF3gH2jK4mN6pQ8rS9tU"',
                    'FIREWORKS_API_KEY="fw_7kM9xP4nQ2vR8wT5yB6cD1eF"',
                ),
                (
                    # Non-Base58 characters (0, O, I, l) or URL-safe _ / -
                    'FIREWORKS_API_KEY="fw_0OIlM7xP4nQ2vR8wT5yB6cD1eF3gH2jK4mN6pQ8rS9t"',
                    'FIREWORKS_API_KEY="fw_3Z9k_M7xP-4nQ2vR8wT5yB6cD1eF3gH2jK4mN6pQ8r"',
                    'prefix-fw_3Z9kM7xP4nQ2vR8wT5yB6cD1eF3gH2jK4mN6pQ8rS9t',
                ),
            ),
            (
                "browserbase.yml",
                "kingfisher.browserbase-api-key",
                (
                    'BROWSERBASE_API_KEY="bb_live_1A_2b-3C_4d-5E_6f7G8h9I0jK"',
                ),
                (
                    'prefix-bb_live_1A_2b-3C_4d-5E_6f7G8h9I0jK',
                    'BROWSERBASE_API_KEY="bb_live_1a_2b-3c_4d-5e_6f7g8h9i0jk"',
                ),
            ),
            (
                "triggerdev.yml",
                "kingfisher.triggerdev-environment-secret",
                (
                    'TRIGGER_SECRET_KEY="tr_prod_8kM2pQ7rS4tV9wX1yZ3aB6cD"',
                    'TRIGGER_SECRET_KEY="tr_dev_sk_8kM2pQ7rS4tV9wX1yZ3aB6cD"',
                ),
                (
                    'TRIGGER_SECRET_KEY="tr_prod_8kM2_pQ7r-S4tV9wX1yZ3aB6cD"',
                    'prefix-tr_prod_8kM2pQ7rS4tV9wX1yZ3aB6cD',
                ),
            ),
            (
                "triggerdev.yml",
                "kingfisher.triggerdev-personal-access-token",
                (
                    'TRIGGER_ACCESS_TOKEN="tr_pat_4k9m2p7r5t8w3x6y1z9a4b8c2d5e7f3g6h9j2k4m"',
                ),
                (
                    'TRIGGER_ACCESS_TOKEN="tr_pat_4k9m2p7r5t8w3x6y1z9a4b8c"',
                    'TRIGGER_ACCESS_TOKEN="tr_pat_4K9M2P7R5T8W3X6Y1Z9A4B8C2D5E7F3G6H9J2K4M"',
                    'prefix-tr_pat_4k9m2p7r5t8w3x6y1z9a4b8c2d5e7f3g6h9j2k4m',
                ),
            ),
            (
                "browser-use.yml",
                "kingfisher.browser-use.api-key",
                (
                    'BROWSER_USE_API_KEY="bu_9pQ7rS4tV8wX1yZ3aB6cD0eF5gH2jK8mN4pQ"',
                ),
                (
                    'BROWSER_USE_API_KEY="bu_9pQ7rS4tV8wX1yZ3aB6c"',
                    'prefix-bu_9pQ7rS4tV8wX1yZ3aB6cD0eF5gH2jK8mN4pQ',
                ),
            ),
            (
                "modal.yml",
                "kingfisher.modal-token-secret",
                (
                    'MODAL_TOKEN_ID="ak-K9mN2pQ7rS4tV8wX1yZ3aB"\n'
                    'MODAL_TOKEN_SECRET="as-P3qR6sT9uV2wX5yZ8aB1cD"\n',
                ),
                (
                    'MODAL_TOKEN_ID="ak-K9mN2pQ7rS4tV8wX1yZ3aB"\n'
                    'prefix-as-P3qR6sT9uV2wX5yZ8aB1cD\n',
                ),
            ),
            (
                "baseten.yml",
                "kingfisher.baseten-api-key",
                (
                    'BASETEN_API_KEY="b10_T9wp32Dc.K8pV3maC2xWbgLXd1E6vG8Tkh4zQNfFq"',
                ),
                (
                    'BASETEN_API_KEY="b10_aaaaaaaa.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa12"',
                ),
            ),
            (
                "runway.yml",
                "kingfisher.runway-api-key",
                (
                    'RUNWAYML_API_SECRET="key_' + "f3e3893749f2da59" * 8 + '"',
                ),
                (
                    'prefix-key_' + "f3e3893749f2da59" * 8,
                    'key_' + "f3e3893749f2da59" * 8 + '-suffix',
                ),
            ),
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for idx, (filename, rule_id, positives, negatives) in enumerate(cases):
                case_dir = root / f"case-{idx}"
                case_dir.mkdir()
                expected = set()
                for p_idx, text in enumerate(positives):
                    pos_file = case_dir / f"pos-{p_idx}.env"
                    pos_file.write_text(text + "\n", encoding="utf-8")
                    expected.add((rule_id, pos_file.resolve()))
                for n_idx, text in enumerate(negatives):
                    neg_file = case_dir / f"neg-{n_idx}.env"
                    neg_file.write_text(text + "\n", encoding="utf-8")
                scan = subprocess.run(
                    [KINGFISHER, "scan", str(case_dir), "--rules-path", str(PACK / filename),
                     "--load-builtins=false", "--no-validate", "--no-dedup", "--redact",
                     "--format", "jsonl", "--no-update-check"],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(scan.returncode, 200, f"{filename}: {scan.stderr}")
                rows = [json.loads(line) for line in scan.stdout.splitlines() if line.startswith("{")]
                found = {
                    (entry["rule"]["id"], Path(entry["finding"]["path"]).resolve())
                    for entry in rows if "rule" in entry and "finding" in entry
                }
                with self.subTest(rule=rule_id):
                    self.assertEqual(found, expected)


class RuleValidationTests(unittest.TestCase):
    def assert_probe(
        self, rule, source, origin, method, path, credential_header, auth_value,
        token, valid, invalid=None, variables=(), json_request=None, request_only=False,
        inconclusive=None,
    ):
        with tempfile.TemporaryDirectory() as directory, loopback() as (server, local):
            fixture = Path(directory) / "rules.yml"
            if request_only:
                origin, local = origin + path, local + path
            fixture.write_text(user_rule(source, origin, local), encoding="utf-8")
            cases = [
                (200, valid, "verified_active"),
                (200, {"unexpected": True}, "unavailable"),
                (403, {"error": "forbidden"}, "unavailable"),
                (429, {"error": "rate limited"}, "unavailable"),
                (302, {}, "unavailable"),
            ]
            if invalid is not None:
                cases.append((*invalid, "verified_inactive"))
            if inconclusive is not None:
                cases.append((*inconclusive, "unavailable"))
            for status, payload, outcome in cases:
                with self.subTest(rule=rule, status=status, outcome=outcome):
                    server.response_status = status
                    server.response_body = payload
                    server.requests.clear()
                    result = validate_file(fixture, rule, token, variables)
                    self.assertEqual(result["validation_outcome"], outcome)
                    [(actual_method, actual_path, headers, body)] = server.requests
                    self.assertEqual((actual_method, actual_path), (method, path))
                    auth_headers = {key.lower(): value for key, value in headers.items()}
                    self.assertEqual(auth_headers[credential_header.lower()], auth_value)
                    if json_request is not None:
                        self.assertEqual(json.loads(body), json_request)

    def test_attio_explicitly_inactive_account(self):
        self.assert_probe(
            "kingfisher.attio-api-token", (PACK / "attio.yml").read_text(),
            "https://api.attio.com", "GET", "/v2/self", "Authorization",
            "Bearer " + OPAQUE_KEY, OPAQUE_KEY,
            {"active": True, "workspace_id": "fixture", "scope": "record_permission:read"},
            (200, {"active": False}),
        )

    def test_attio_blast_radius_respects_returned_scopes(self):
        source = (PACK / "attio.yml").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as directory, loopback() as (server, local):
            fixture = Path(directory) / "attio.yml"
            fixture.write_text(user_rule(source, "https://api.attio.com", local), encoding="utf-8")
            for scope, mutations in (("record_permission:read", []),
                                     ("object_configuration:read-write", ["write"])):
                with self.subTest(scope=scope):
                    server.response_status = 200
                    server.response_body = {
                        "active": True, "workspace_id": "workspace-fixture", "scope": scope,
                    }
                    server.requests.clear()
                    [result] = execute([
                        "blast-radius", "--no-builtins", "--allow-internal-ips", "--rules-path",
                        str(fixture), "--rule", "kingfisher.attio-api-token", OPAQUE_KEY,
                    ])
                    self.assertEqual(result["result"]["identity"]["id"], "workspace-fixture")
                    permissions = result["result"]["permissions"]
                    self.assertEqual(permissions["read_only"], ["read"])
                    self.assertEqual(permissions["risky"], mutations)
                    [(method, path, _, _)] = server.requests
                    self.assertEqual((method, path), ("GET", "/v2/self"))

    def test_railway_project_uses_project_header(self):
        self.assert_probe(
            "kingfisher.railway-project-token", (PACK / "railway.yml").read_text(),
            "https://backboard.railway.com",
            "POST", "/graphql/v2", "Project-Access-Token", UUID, UUID,
            {"data": {"projectToken": {"projectId": "fixture", "environmentId": "staging"}}},
            json_request={"query": "query { projectToken { projectId environmentId } }"},
        )

    def test_railway_account_and_workspace_tokens_use_api_token_query(self):
        source = (PACK / "railway.yml").read_text(encoding="utf-8")
        acct = "rlwy_acct_K9mN2pQ7rS4tV8wX1yZ3aB6cD0eF5gH2jK8mN4pQ"
        wksp = "rlwy_wksp_P3qR6sT9uV2wX5yZ8aB1cD4eF7gH0jK3mN6pQ9rS"
        for rule, token in (
            ("kingfisher.railway-api-token.prefixed", acct),
            ("kingfisher.railway-api-token.prefixed", wksp),
            ("kingfisher.railway-api-token", UUID),
        ):
            self.assert_probe(
                rule, source, "https://backboard.railway.com",
                "POST", "/graphql/v2", "Authorization", "Bearer " + token, token,
                {"data": {"apiToken": {"workspaces": [{"id": "ws-fixture"}]}}},
                (200, {"data": None, "errors": [{"message": "Not Authorized"}]}),
                json_request={"query": "query { apiToken { workspaces { id } } }"},
                inconclusive=(200, {"data": None, "errors": [{"message": "Internal server error"}]}),
            )

    def test_inngest_handles_empty_workspace_and_invalid_401(self):
        source = (PACK / "inngest.yml").read_text(encoding="utf-8")
        key = "signkey-prod-" + "37892d83775ab4ad" * 4
        variables = ("--var", "API_URL=https://api.inngest.com")
        for valid in (
            {"metadata": {"fetchedAt": "2026-12-01T00:00:00Z", "cached": False}, "page": {"limit": 1}},
            {"data": [{"id": "app-1"}], "metadata": {"fetchedAt": "2026-12-01T00:00:00Z", "cached": False},
             "page": {"limit": 1, "hasMore": False}},
        ):
            self.assert_probe(
                "kingfisher.inngest-signing-key", source, "https://api.inngest.com",
                "GET", "/v2/apps?limit=1", "Authorization", "Bearer " + key, key,
                valid,
                (401, {"errors": [{"code": "authorization_header_missing",
                                   "message": "authorization header missing or invalid"}]}),
                variables=variables, request_only=True,
                inconclusive=(401, {"errors": [{"code": "gateway_error", "message": "denied"}]}),
            )

    def test_browser_use_treats_deleted_and_invalid_keys_as_inactive(self):
        source = (PACK / "browser-use.yml").read_text(encoding="utf-8")
        key = "bu_" + OPAQUE_KEY
        variables = ("--var", "API_HOST=api.browser-use.com")
        for detail in (
            "Invalid API key. Get a new one at https://cloud.browser-use.com/settings?tab=api-keys",
            "Deleted API key. Get a new one at https://cloud.browser-use.com/settings?tab=api-keys",
        ):
            self.assert_probe(
                "kingfisher.browser-use.api-key", source, "https://api.browser-use.com",
                "GET", "/api/v4/sessions?limit=1", "X-Browser-Use-API-Key", key, key,
                {"sessions": []}, (401, {"detail": detail}),
                variables=variables, request_only=True,
                inconclusive=(401, {"detail": "Gateway authentication required"}),
            )

    def test_dagger_cloud_validates_api_and_telemetry_tokens(self):
        source = (PACK / "dagger.yml").read_text(encoding="utf-8")
        token = "dag_acme-org_uTY8PLVkQ3Mc2UR7qHsqeGJb_vFz1aN5k8mR4tW2xY0"
        expected_auth = "Basic " + base64.b64encode(f"{token}:".encode()).decode()
        expected_body = {
            "query": "query($name: String!) { org(name: $name) { id members { __typename } } }",
            "variables": {"name": "acme-org"},
        }
        for valid in (
            {"data": {"org": {"id": "org-fixture", "members": []}}},
            {"data": {"org": {"id": "org-fixture", "members": None}},
             "errors": [{"message": "invalid API token type"}]},
        ):
            self.assert_probe(
                "kingfisher.dagger-cloud-token.prefixed", source, "https://api.dagger.cloud",
                "POST", "/query", "Authorization", expected_auth, token,
                valid, (401, {"message": "invalid API key"}),
                json_request=expected_body,
                inconclusive=(200, {"data": {"org": None}, "errors": [{"message": "unauthorized"}]}),
            )
        with tempfile.TemporaryDirectory() as directory, loopback() as (server, local):
            fixture = Path(directory) / "dagger.yml"
            fixture.write_text(user_rule(source, "https://api.dagger.cloud", local), encoding="utf-8")
            result = validate_file(fixture, "kingfisher.dagger-cloud-token", OPAQUE_KEY)
            self.assertNotEqual(result["validation_outcome"], "verified_active")
            self.assertEqual(server.requests, [])

    def test_amp_validation_and_pat_detection(self):
        source = (PACK / "amp.yml").read_text(encoding="utf-8")
        token = "sgamp_" + OPAQUE_KEY
        self.assert_probe(
            "kingfisher.amp-access-token", source, "https://ampcode.com",
            "GET", "/api/user", "Authorization", "Bearer " + token, token,
            {"id": "user_01TESTFIXTURE"},
            (401, {"status": 401, "message": "unauthorized"}),
            inconclusive=(401, {"status": 401, "message": "gateway error"}),
        )
        pat = "amp_pat_" + "3a9f0c1d4b8e2765" * 4 + "_9c4e1a7f"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sample = root / "amp.env"
            sample.write_text(f'AMP_API_KEY="{pat}"\n', encoding="utf-8")
            scan = subprocess.run(
                [KINGFISHER, "scan", str(root), "--rules-path", str(PACK / "amp.yml"),
                 "--load-builtins=false", "--no-validate", "--no-dedup", "--redact",
                 "--format", "jsonl", "--no-update-check"],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(scan.returncode, 200, scan.stderr)
            rows = [json.loads(line) for line in scan.stdout.splitlines() if line.startswith("{")]
            found = {entry["rule"]["id"] for entry in rows if "rule" in entry}
            self.assertEqual(found, {"kingfisher.amp-personal-access-token"})

    def test_turso_platform_validation_and_self_revocation(self):
        rule = "kingfisher.turso-platform-api-token"
        source = (PACK / "turso.yml").read_text(encoding="utf-8")
        header = base64.urlsafe_b64encode(b'{"alg":"EdDSA","typ":"JWT"}').decode().rstrip("=")
        payload = base64.urlsafe_b64encode(b'{"jti":"tok-fixture-123","org_id":"org-1"}').decode().rstrip("=")
        token = f"{header}.{payload}.{OPAQUE_KEY}"
        self.assert_probe(
            rule, source, "https://api.turso.tech",
            "GET", "/v1/organizations", "Authorization", "Bearer " + token, token,
            [{"slug": "fixture-org"}],
            (401, {"error": "invalid api token"}),
            inconclusive=(401, {"error": "token contains an invalid number of segments"}),
        )
        with tempfile.TemporaryDirectory() as directory, loopback() as (server, local):
            fixture = Path(directory) / "turso.yml"
            fixture.write_text(user_rule(source, "https://api.turso.tech", local), encoding="utf-8")
            server.responses = [
                (200, {"tokens": [{"id": "tok-other", "name": "keep"}, {"id": "tok-fixture-123", "name": "kf-temp"}]}),
                (200, {"token": "kf-temp"}),
            ]
            result = execute([
                "revoke", "--no-builtins", "--allow-internal-ips", "--rules-path",
                str(fixture), "--rule", rule, "-",
            ], token)
            self.assertEqual(result["revocation_status"], "succeeded")
            self.assertEqual([(m, p) for m, p, _, _ in server.requests],
                             [("GET", "/v1/auth/api-tokens"), ("DELETE", "/v1/auth/api-tokens/kf-temp")])
            for unsafe_tokens in (
                [{"id": "tok-fixture-123", "name": "../other"}],
                [{"id": "tok-other", "name": "keep"}],
            ):
                server.requests.clear()
                server.responses = [(200, {"tokens": unsafe_tokens})]
                result = execute([
                    "revoke", "--no-builtins", "--allow-internal-ips", "--rules-path",
                    str(fixture), "--rule", rule, "-",
                ], token)
                self.assertEqual(result["revocation_status"], "unknown")
                self.assertEqual([(m, p) for m, p, _, _ in server.requests], [("GET", "/v1/auth/api-tokens")])

    def test_hex_plain_text_unauthorized_is_inactive(self):
        source = (PACK / "hex.yml").read_text(encoding="utf-8")
        token = "hxtw_" + "cf3147ba658923d0" * 6
        self.assert_probe(
            "kingfisher.hex-api-token", source, "https://app.hex.tech",
            "GET", "/api/v1/projects?limit=1", "Authorization", "Bearer " + token, token,
            {"values": [], "pagination": {}},
            (401, "Unauthorized"),
            inconclusive=(401, "Gateway authentication required"),
        )

    def test_qdrant_management_key_preserves_pipe_and_matches_rejection(self):
        key = UUID + "|Q4fY8jcre2hVJX3K_-9Fp7zaWLuTq08DnEis1mbAvHSgZOyCKkIN5A"
        self.assert_probe(
            "kingfisher.qdrant-cloud-management-key", (PACK / "qdrant.yml").read_text(),
            "https://api.cloud.qdrant.io", "GET", "/api/account/v1/accounts", "Authorization",
            "apikey " + key, key, {"items": [{"id": "test-account"}]},
            (401, {"code": 401, "message": "PAK not found"}),
            variables=("--var", "QDRANT_CLOUD_ENDPOINT=grpc.cloud.qdrant.io:443"), request_only=True,
            inconclusive=(401, {"code": 401, "message": "authentication failed - authorization token is missing"}),
        )

    def test_assemblyai_synthetic_tokens(self):
        rule = built_in_rule("betterleaks.assemblyai-api-key")
        source = json.dumps({"rules": [rule]})
        expected_path = "/v2/transcript/00000000-0000-0000-0000-000000000000"
        with tempfile.TemporaryDirectory() as directory, loopback() as (server, local):
            fixture = Path(directory) / "rules.yml"
            fixture.write_text(
                user_rule(source, "https://api.assemblyai.com", local),
                encoding="utf-8",
            )
            cases = [
                (400, {"error": "transcript id not found"}, "verified_active"),
                (401, {"error": "Authentication error, API token missing/invalid"}, "verified_inactive"),
                (409, {"error": "This API key has been disabled or deleted. Contact support for details."}, "verified_inactive"),
                (409, {"error": "Project conflict"}, "unavailable"),
                (400, {"error": "unrelated validation error"}, "unavailable"),
                (200, {"unexpected": True}, "unavailable"),
                (403, {"error": "forbidden"}, "unavailable"),
                (429, {"error": "rate limited"}, "unavailable"),
                (302, {}, "unavailable"),
            ]
            for status, payload, outcome in cases:
                with self.subTest(status=status, payload=payload, outcome=outcome):
                    server.response_status = status
                    server.response_body = payload
                    server.requests.clear()
                    result = validate_file(fixture, rule["id"], OPAQUE_KEY)
                    self.assertEqual(result["validation_outcome"], outcome)
                    [(method, path, headers, _)] = server.requests
                    self.assertEqual((method, path), ("GET", expected_path))
                    auth_headers = {key.lower(): value for key, value in headers.items()}
                    self.assertEqual(auth_headers["authorization"], OPAQUE_KEY)

    def test_deepgram_upstream_validation(self):
        rule = built_in_rule("betterleaks.deepgram-api-key")
        source = json.dumps({"rules": [rule]})
        key = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
        with tempfile.TemporaryDirectory() as directory, loopback() as (server, local):
            fixture = Path(directory) / "rules.yml"
            fixture.write_text(
                user_rule(source, "https://api.deepgram.com", local),
                encoding="utf-8",
            )
            cases = [
                (200, {"subject": "user-1", "first_name": "Ada", "email": "ada@example.test", "scopes": ["usage:read"]}, "verified_active"),
                (401, {"err_code": "INVALID_AUTH"}, "verified_inactive"),
                (403, {"error": "forbidden"}, "unavailable"),
                (429, {"error": "rate limited"}, "unavailable"),
                (302, {}, "unavailable"),
            ]
            for status, payload, outcome in cases:
                with self.subTest(status=status, outcome=outcome):
                    server.response_status = status
                    server.response_body = payload
                    server.requests.clear()
                    result = validate_file(fixture, rule["id"], key)
                    self.assertEqual(result["validation_outcome"], outcome)
                    [(method, path, headers, _)] = server.requests
                    self.assertEqual((method, path), ("GET", "/v1/auth/token"))
                    auth_headers = {key_.lower(): value for key_, value in headers.items()}
                    self.assertEqual(auth_headers["authorization"], f"Token {key}")

            server.response_status = 200
            server.response_body = {
                "subject": "user-1",
                "first_name": "Ada",
                "email": "ada@example.test",
                "scopes": ["usage:read"],
            }
            server.requests.clear()
            [analysis] = execute([
                "blast-radius", "--no-builtins", "--allow-internal-ips", "--rules-path",
                str(fixture), "--rule", rule["id"], key,
            ])
            self.assertEqual(analysis["result"]["identity"]["id"], "user-1")
            bl_analysis = analysis["result"]["provider_metadata"]["betterleaks_analysis"]
            self.assertEqual(bl_analysis["identity"]["email"], "ada@example.test")
            self.assertEqual(bl_analysis["metadata"]["scopes"], ["usage:read"])

    def test_elevenlabs_invalid_key_in_http_400(self):
        rule = built_in_rule("betterleaks.elevenlabs-api-key")
        key = "sk_" + "c52ea9f381b0467d" * 3
        self.assert_probe(
            rule["id"], json.dumps({"rules": [rule]}), "https://api.elevenlabs.io",
            "GET", "/v1/user", "xi-api-key", key, key, {"user_id": "fixture"},
            (400, {"detail": {"status": "invalid_api_key"}}),
        )

    def test_daytona_requires_the_authenticated_key_record(self):
        rule = built_in_rule("betterleaks.daytona-api-key")
        key = "dtn_" + "c52ea9f381b0467d" * 4
        self.assert_probe(
            rule["id"], json.dumps({"rules": [rule]}), "https://app.daytona.io",
            "GET", "/api/api-keys/current", "Authorization", "Bearer " + key, key,
            {"name": "fixture", "userId": "synthetic-user", "permissions": []},
            (401, {"error": "Unauthorized", "message": "Invalid credentials"}),
        )

    def test_baseten_read_check(self):
        source = (PACK / "baseten.yml").read_text(encoding="utf-8")
        origin = "https://api.baseten.co"
        modern, legacy = "kingfisher.baseten-api-key", "kingfisher.baseten-legacy-api-key"
        prefixed = "b10_" + BASETEN_DOTTED_KEY
        for rule, key in ((modern, prefixed), (legacy, BASETEN_DOTTED_KEY), (legacy, OPAQUE_KEY)):
            self.assert_probe(
                rule, source, origin, "GET", "/v1/api_keys?created_by_me=true",
                "Authorization", "Bearer " + key, key, {"keys": []},
                (401, {"code": "UNAUTHENTICATED"}), inconclusive=(401, {"message": "Gateway error"}),
            )
        with tempfile.TemporaryDirectory() as directory, loopback() as (server, local):
            fixture = Path(directory) / "baseten.yml"
            fixture.write_text(user_rule(source, origin, local), encoding="utf-8")
            server.response_status, server.response_body = 200, {"keys": []}
            for rule, key in (
                (modern, BASETEN_DOTTED_KEY),
                (modern, f"b10_AbcDef12.{OPAQUE_KEY[:-1]}."),
                (legacy, prefixed),
                (legacy, f"AbcDef1.2{OPAQUE_KEY}"),
            ):
                result = validate_file(fixture, rule, key)
                self.assertEqual(result["validation_outcome"], "skipped")
            self.assertEqual(server.requests, [])

    def test_composio_project_alias_selects_imported_validator(self):
        rule = built_in_rule("betterleaks.composio-api-key")
        with tempfile.TemporaryDirectory() as directory, loopback() as (server, local):
            fixture = Path(directory) / "composio.yml"
            source = json.dumps({"rules": [rule]})
            fixture.write_text(user_rule(source, "https://backend.composio.dev", local), encoding="utf-8")
            server.response_status, server.response_body = 200, {"items": []}
            result = validate_file(fixture, "kingfisher.composio.project-api-key", COMPOSIO_KEY)
            self.assertEqual(result["rule_id"], rule["id"])
            self.assertEqual(result["validation_outcome"], "verified_active")
            [(method, path, headers, _)] = server.requests
            self.assertEqual((method, path), ("GET", "/api/v3.1/toolkits/categories"))
            self.assertEqual({name.lower(): value for name, value in headers.items()}["x-api-key"],
                             COMPOSIO_KEY)

    def test_nango_cloud_opt_in(self):
        rule = "kingfisher.nango-environment-api-key"
        cloud = "https://api.nango.dev"
        source = (PACK / "nango.yml").read_text(encoding="utf-8")
        path = "/connections?limit=1&connectionId=__kingfisher_validation_probe_5b99a0ec__"
        self.assert_probe(
            rule, source, cloud, "GET", path, "Authorization", "Bearer " + UUID, UUID,
            {"connections": []}, (401, {"error": {"code": "unknown_account"}}),
            variables=("--var", f"NANGO_HOST={cloud}"), request_only=True,
        )
        with tempfile.TemporaryDirectory() as directory, loopback() as (server, local):
            fixture = Path(directory) / "nango.yml"
            fixture.write_text(user_rule(source, cloud + path, local + path), encoding="utf-8")
            server.response_status, server.response_body = 200, {"connections": []}
            with self.assertRaisesRegex(AssertionError, r"(?s)requires.*NANGO_HOST"):
                validate_file(fixture, rule, UUID)
            result = validate_file(fixture, rule, UUID, ("--var", "NANGO_HOST=https://nango.internal.example"))
            self.assertNotEqual(result["validation_outcome"], "verified_active")
            self.assertEqual(server.requests, [])

    def test_triggerdev_credential_families_use_separate_reads(self):
        source = (PACK / "triggerdev.yml").read_text(encoding="utf-8")
        cloud = "https://api.trigger.dev"
        variables = ("--var", f"API_URL={cloud}")
        env_key = "tr_prod_" + OPAQUE_KEY
        pat = "tr_pat_4k9m2p7r5t8w3x6y1z9a4b8c2d5e7f3g6h9j2k4m"
        self.assert_probe(
            "kingfisher.triggerdev-environment-secret", source, cloud, "GET",
            "/api/v1/runs?page%5Bsize%5D=1", "Authorization", "Bearer " + env_key, env_key,
            {"data": [], "pagination": {}}, variables=variables, request_only=True,
        )
        self.assert_probe(
            "kingfisher.triggerdev-personal-access-token", source, cloud, "GET", "/api/v2/whoami",
            "Authorization", "Bearer " + pat, pat,
            {"userId": "fixture", "email": "fixture@example.invalid", "dashboardUrl": "https://cloud.trigger.dev"},
            (401, {"error": "Invalid or Missing Access Token"}), variables=variables, request_only=True,
        )

    def test_turso_only_submits_a_constant_read_to_an_authenticated_database(self):
        rule = "kingfisher.turso-database-token"
        header = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
        payload = "eyJzdWIiOiJzeW50aGV0aWMtZml4dHVyZSIsImV4cCI6MTcwMDAwMDAwMH0"
        token = f"{header}.{payload}.{OPAQUE_KEY}"
        source = (PACK / "turso.yml").read_text(encoding="utf-8")
        marker = 'origin + "/v2/pipeline"'
        expected_request = {"baton": None, "requests": [
            {"type": "execute", "stmt": {"sql": "SELECT 1"}}, {"type": "close"},
        ]}
        valid = {"baton": None, "results": [
            {"type": "ok", "response": {"type": "execute", "result": {
                "rows": [[{"type": "integer", "value": "1"}]], "affected_row_count": 0,
            }}},
            {"type": "ok", "response": {"type": "close"}},
        ]}
        self.assertEqual(source.count(marker), 1)
        with tempfile.TemporaryDirectory() as directory, loopback() as (server, local):
            fixture = Path(directory) / "turso.yml"
            fixture.write_text(source.replace(marker, f'"{local}/v2/pipeline"'), encoding="utf-8")
            result = validate_file(fixture, rule, token, ("--var", "TURSO_DATABASE_URL=libsql://example.invalid"))
            self.assertNotEqual(result["validation_outcome"], "verified_active")
            self.assertEqual(server.requests, [])
            variables = ("--var", "TURSO_DATABASE_URL=libsql://fixture-db-org.turso.io")
            for probes, expected in (([(200, valid)], "unavailable"),
                                      ([(401, {}), (200, valid)], "verified_active"),
                                      ([(401, {}), (401, {})], "verified_inactive")):
                with self.subTest(expected=expected):
                    server.requests.clear()
                    server.responses = probes.copy()
                    result = validate_file(fixture, rule, token, variables)
                    self.assertEqual(result["validation_outcome"], expected)
                    self.assertEqual(len(server.requests), len(probes))
                    for index, (method, path, headers, body) in enumerate(server.requests):
                        self.assertEqual((method, path), ("POST", "/v2/pipeline"))
                        auth = {key.lower(): value for key, value in headers.items()}.get("authorization")
                        self.assertEqual(auth, "Bearer " + token if index else None)
                        self.assertEqual(json.loads(body), expected_request)

    def test_convex_revocation_targets_only_the_candidate(self):
        rule = "kingfisher.convex-cli-access-token"
        token = "eyJ" + OPAQUE_KEY
        source = (PACK / "convex.yml").read_text()
        with tempfile.TemporaryDirectory() as directory, loopback() as (server, local):
            fixture = Path(directory) / "convex.yml"
            fixture.write_text(user_rule(source, "https://api.convex.dev", local), encoding="utf-8")
            for status, outcome in ((200, "succeeded"), (403, "unknown"), (302, "unknown")):
                with self.subTest(status=status):
                    server.response_status, server.response_body = status, {}
                    server.requests.clear()
                    result = execute([
                        "revoke", "--no-builtins", "--allow-internal-ips", "--rules-path",
                        str(fixture), "--rule", rule, "-",
                    ], token)
                    self.assertEqual(result["revocation_status"], outcome)
                    [(method, path, headers, body)] = server.requests
                    self.assertEqual((method, path), ("POST", "/v1/delete_personal_access_token"))
                    self.assertEqual(next(value for name, value in headers.items() if name.lower() == "authorization"),
                                     "Bearer " + token)
                    self.assertEqual(json.loads(body), {"id": token})

    def test_livekit_signs_only_for_canonical_cloud_hosts(self):
        rule = "kingfisher.livekit-api-secret"
        source = (PACK / "livekit.yml").read_text()
        marker = 'http.post(origin + "/twirp/livekit.RoomService/ListRooms"'
        self.assertEqual(source.count(marker), 1)
        with tempfile.TemporaryDirectory() as directory, loopback() as (server, url):
            fixture = Path(directory) / "livekit.yml"
            fixture.write_text(source.replace(marker, f'http.post("{url}/twirp/livekit.RoomService/ListRooms"'), encoding="utf-8")
            server.response_status, server.response_body = 200, {"rooms": []}
            key_id = "API5JbkRr4zF92X"
            for host in ("http://127.0.0.1", "wss://fixture.livekit.cloud.invalid", "wss://example.org"):
                result = validate_file(fixture, rule, OPAQUE_KEY, ("--var", f"KEY_ID={key_id}", "--var", f"API_URL={host}"))
                self.assertNotEqual(result["validation_outcome"], "verified_active")
                self.assertEqual(server.requests, [])
            result = validate_file(
                fixture, rule, OPAQUE_KEY,
                ("--var", f"KEY_ID={key_id}", "--var", "API_URL=wss://fixture.livekit.cloud"),
            )
            self.assertEqual(result["validation_outcome"], "verified_active")
            [(method, path, headers, body)] = server.requests
            self.assertEqual((method, path), ("POST", "/twirp/livekit.RoomService/ListRooms"))
            self.assertEqual(json.loads(body), {"names": ["kingfisher-validation-probe.invalid"]})
            auth = next(value for name, value in headers.items() if name.lower() == "authorization")
            encoded_header, encoded_payload, signature = auth.removeprefix("Bearer ").split(".")
            payload = json.loads(base64.urlsafe_b64decode(encoded_payload + "=" * (-len(encoded_payload) % 4)))
            self.assertEqual((payload["iss"], payload["video"]), (key_id, {"roomList": True}))
            self.assertLessEqual(payload["exp"] - payload["nbf"], 65)
            mac = hmac.new(OPAQUE_KEY.encode(), f"{encoded_header}.{encoded_payload}".encode(), hashlib.sha256)
            self.assertEqual(base64.urlsafe_b64encode(mac.digest()).decode().rstrip("="), signature)

    def test_glean_validation_supports_server_url_jwt_issuer_and_ssrf_guard(self):
        source = (PACK / "glean.yml").read_text(encoding="utf-8")
        marker = 'http.post(origin + "/rest/api/v1/checkdatasourceauth"'
        self.assertEqual(source.count(marker), 2)
        header = base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"JWT"}').decode().rstrip("=")
        glean_payload = base64.urlsafe_b64encode(
            json.dumps({
                "iss": "https://acme-be.glean.com/oauth",
                "sub": "synthetic-user",
                "scope": "openid email offline_access",
                "padding": "A" * 640,
            }).encode()
        ).decode().rstrip("=")
        signature = "k9Lm2Np4Qr6St8Uv0Wx2Yz4Ab6Cd8Ef0" * 11
        glean_jwt = f"{header}.{glean_payload}.{signature}"
        self.assertGreater(len(glean_jwt), 1200)
        evil_payload = base64.urlsafe_b64encode(
            b'{"iss":"https://evil.example/oauth","sub":"synthetic-user"}'
        ).decode().rstrip("=")
        evil_jwt = f"{header}.{evil_payload}.{OPAQUE_KEY}"

        with tempfile.TemporaryDirectory() as directory, loopback() as (server, local):
            fixture = Path(directory) / "glean.yml"
            fixture.write_text(
                source.replace(marker, f'http.post("{local}/rest/api/v1/checkdatasourceauth"'),
                encoding="utf-8",
            )
            scan_root = Path(directory) / "repo"
            (scan_root / ".glean").mkdir(parents=True)
            (scan_root / "glean-cli" / "0123456789abcdef").mkdir(parents=True)
            (scan_root / "glean.env").write_text(f'GLEAN_API_TOKEN="{glean_jwt}"\n', encoding="utf-8")
            (scan_root / ".glean" / "config.json").write_text(
                json.dumps({"token": OPAQUE_KEY, "server_url": "https://acme-be.glean.com"}) + "\n",
                encoding="utf-8",
            )
            (scan_root / "glean-cli" / "0123456789abcdef" / "tokens.json").write_text(
                json.dumps({"access_token": glean_jwt}) + "\n", encoding="utf-8",
            )
            server.response_status, server.response_body = 200, {"unauthorizedDatasourceInstances": []}
            scan = subprocess.run(
                [KINGFISHER, "scan", str(scan_root), "--rules-path", str(fixture),
                 "--load-builtins=false", "--allow-internal-ips", "--no-dedup", "--format", "jsonl",
                 "--no-update-check"],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(scan.returncode, 205, scan.stderr)
            rows = [json.loads(line) for line in scan.stdout.splitlines() if line.startswith("{")]
            found = {
                (Path(r["finding"]["path"]).name, r["rule"]["id"], r["finding"]["validation"]["status"],
                 r["finding"]["snippet"])
                for r in rows if "rule" in r and "finding" in r
            }
            self.assertEqual(found, {
                ("glean.env", "kingfisher.glean-api-token", "Active Credential", glean_jwt),
                ("config.json", "kingfisher.glean-api-token.cli-config", "Active Credential", OPAQUE_KEY),
                ("tokens.json", "kingfisher.glean-api-token.cli-config", "Active Credential", glean_jwt),
            })

            for rule in ("kingfisher.glean-api-token", "kingfisher.glean-api-token.cli-config"):
                for status, payload, outcome in (
                    (200, {"unauthorizedDatasourceInstances": []}, "verified_active"),
                    (200, {"unexpected": True}, "unavailable"),
                    (401, "Not allowed\nNot allowed\n", "verified_inactive"),
                    (401, "Invalid Secret\nNot allowed\n", "verified_inactive"),
                    (401, "Gateway authentication required", "unavailable"),
                    (403, {"error": "insufficient_scope"}, "unavailable"),
                    (429, {"error": "rate limited"}, "unavailable"),
                    (302, {}, "unavailable"),
                ):
                    with self.subTest(rule=rule, kind="jwt_iss", status=status, outcome=outcome):
                        server.response_status, server.response_body = status, payload
                        server.requests.clear()
                        result = validate_file(fixture, rule, glean_jwt, ("--var", "GLEAN_SERVER_URL="))
                        self.assertEqual(result["validation_outcome"], outcome)
                        [(method, path, headers, body)] = server.requests
                        self.assertEqual((method, path), ("POST", "/rest/api/v1/checkdatasourceauth"))
                        auth_headers = {k.lower(): v for k, v in headers.items()}
                        self.assertEqual(auth_headers["authorization"], "Bearer " + glean_jwt)
                        self.assertEqual(json.loads(body), {})

            rule = "kingfisher.glean-api-token"
            for var_value in (
                "https://acme-be.glean.com",
                'GLEAN_SERVER_URL="https://acme-be.glean.com/"',
                "GLEAN_INSTANCE=acme",
            ):
                with self.subTest(kind="opaque_valid", var_value=var_value):
                    server.response_status = 200
                    server.response_body = {"unauthorizedDatasourceInstances": []}
                    server.requests.clear()
                    result = validate_file(fixture, rule, OPAQUE_KEY, ("--var", f"GLEAN_SERVER_URL={var_value}"))
                    self.assertEqual(result["validation_outcome"], "verified_active")
                    self.assertEqual(len(server.requests), 1)

            server.response_status, server.response_body = 401, "Invalid Secret\nNot allowed\n"
            server.requests.clear()
            result = validate_file(fixture, rule, OPAQUE_KEY, ("--var", "GLEAN_SERVER_URL=https://acme-be.glean.com"))
            self.assertEqual(result["validation_outcome"], "unavailable")
            self.assertEqual(len(server.requests), 1)

            server.response_status, server.response_body = 200, {"unauthorizedDatasourceInstances": []}
            server.requests.clear()
            result = validate_file(fixture, rule, glean_jwt, ("--var", "GLEAN_SERVER_URL=https://acme-be.glean.com"))
            self.assertEqual(result["validation_outcome"], "verified_active")
            self.assertEqual(len(server.requests), 1)

            for token, variables in (
                (OPAQUE_KEY, ("--var", "GLEAN_SERVER_URL=")),
                (evil_jwt, ("--var", "GLEAN_SERVER_URL=")),
                (OPAQUE_KEY, ("--var", "GLEAN_SERVER_URL=http://127.0.0.1")),
                (OPAQUE_KEY, ("--var", "GLEAN_SERVER_URL=https://acme-be.glean.com.evil.example")),
                (OPAQUE_KEY, ("--var", "GLEAN_SERVER_URL=GLEAN_INSTANCE=evil.example")),
                (glean_jwt, ("--var", "GLEAN_SERVER_URL=https://evil.example")),
                (glean_jwt, ("--var", "GLEAN_SERVER_URL=https://other-be.glean.com")),
            ):
                with self.subTest(kind="ssrf_or_missing_host", variables=variables):
                    server.response_status = 200
                    server.response_body = {"unauthorizedDatasourceInstances": []}
                    server.requests.clear()
                    result = validate_file(fixture, rule, token, variables)
                    self.assertNotEqual(result["validation_outcome"], "verified_active")
                    self.assertEqual(server.requests, [])


if __name__ == "__main__":
    unittest.main()
