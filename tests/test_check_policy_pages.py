#!/usr/bin/env python3
"""Offline unit tests for scripts/check_policy_pages.py (zero network access)."""

from __future__ import annotations

import datetime as dt
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_policy_pages as mod  # noqa: E402

_FILLER_PARAGRAPHS = "\n".join(
    f"      <p>Section {i}: Anthropic services are governed by applicable legal terms, "
    f"regional availability rules, and safety compliance standards across jurisdictions.</p>"
    for i in range(1, 20)
)

SUPPORTED_REGIONS_V1 = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <style nonce="style-hash-001">.list {{ color: #111; }}</style>
  <script nonce="nonce-aaa111">window.__NEXT_DATA__ = {{"buildId":"build-001"}};</script>
</head>
<body>
  <!-- Build timestamp: 2026-12-01T00:00:00Z -->
  <main data-hash="h-12345">
    <h1>Supported Countries and Regions</h1>
    <p>Anthropic services are available in the following locations:</p>
    <ul>
      <li data-testid="country-jp">Japan</li>
      <li data-testid="country-us">United States</li>
    </ul>
{_FILLER_PARAGRAPHS}
  </main>
  <noscript>Enable JavaScript</noscript>
  <script src="/_next/static/chunks/main-abc123.js"></script>
</body>
</html>
"""

# Same semantic content, but with changed build hashes, nonces, comments, and whitespace jitter.
SUPPORTED_REGIONS_V1_JITTER = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <style nonce="style-hash-999">.list   {{   color: #222; }}</style>
  <script nonce="nonce-zzz999">window.__NEXT_DATA__ = {{"buildId":"build-999-new"}};</script>
</head>
<body>
  <!-- Build timestamp: 2026-12-07T02:30:00Z -->
  <main data-hash="h-99999">
    <h1>   Supported   Countries and Regions </h1>

    <p>Anthropic services&nbsp;are available in the following locations:</p>
    <ul>
      <li data-testid="country-jp">  Japan </li>
      <li data-testid="country-us">United   States</li>
    </ul>
{_FILLER_PARAGRAPHS}
  </main>
  <noscript>Please enable JS</noscript>
  <script src="/_next/static/chunks/main-xyz789.js"></script>
</body>
</html>
"""

SUPPORTED_REGIONS_V2 = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <script nonce="nonce-v2">window.__NEXT_DATA__ = {{"buildId":"build-v2"}};</script>
</head>
<body>
  <main>
    <h1>Supported Countries and Regions</h1>
    <p>Anthropic services are available in the following locations:</p>
    <ul>
      <li>Japan</li>
      <li>Singapore</li>
      <li>United States</li>
    </ul>
{_FILLER_PARAGRAPHS}
  </main>
</body>
</html>
"""

USAGE_POLICY_V1 = f"""<html><body><main>
<h1>Usage Policy</h1>
<p>Do not abuse services.</p>
{_FILLER_PARAGRAPHS}
</main></body></html>"""

USAGE_POLICY_V2 = f"""<html><body><main>
<h1>Usage Policy</h1>
<p>Do not abuse or bypass regional controls.</p>
{_FILLER_PARAGRAPHS}
</main></body></html>"""

CONSUMER_TERMS_V1 = f"""<html><body><main>
<h1>Consumer Terms</h1>
<p>Effective 2026.</p>
{_FILLER_PARAGRAPHS}
</main></body></html>"""


class TestCloudSafetyLock(unittest.TestCase):
    def test_refuses_when_github_actions_not_true(self) -> None:
        for bad_env in ({}, {"GITHUB_ACTIONS": "false"}, {"GITHUB_ACTIONS": "1"}, {"GITHUB_ACTIONS": "TRUE"}):
            with self.assertRaises(mod.NetworkLockError) as ctx:
                mod.ensure_cloud_network_allowed(env=bad_env)
            self.assertIn(mod.LOCAL_BLOCK_MESSAGE, str(ctx.exception))

    def test_allows_only_when_github_actions_true(self) -> None:
        mod.ensure_cloud_network_allowed(env={"GITHUB_ACTIONS": "true"})

    def test_fetch_url_html_refuses_locally_without_network(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            with mock.patch("urllib.request.urlopen") as mock_urlopen:
                with self.assertRaises(mod.NetworkLockError):
                    mod.fetch_url_html("https://www.anthropic.com/legal/supported-regions")
                mock_urlopen.assert_not_called()

    def test_cli_main_exits_nonzero_locally_without_network(self) -> None:
        stderr_buf = io.StringIO()
        with mock.patch.dict(os.environ, {}, clear=True):
            with mock.patch.object(sys, "stderr", stderr_buf):
                with mock.patch.object(mod, "run_check") as mock_run:
                    with mock.patch("urllib.request.urlopen") as mock_urlopen:
                        rc = mod.main([])
        self.assertNotEqual(rc, 0)
        self.assertIn(mod.LOCAL_BLOCK_MESSAGE, stderr_buf.getvalue())
        mock_run.assert_not_called()
        mock_urlopen.assert_not_called()

    def test_subprocess_cli_refuses_locally_and_rejects_legacy_flag(self) -> None:
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("GITHUB_ACTIONS", "GITHUB_OUTPUT")
        }
        proc_bare = subprocess.run(
            [sys.executable, "-B", str(SCRIPTS_DIR / "check_policy_pages.py")],
            env=clean_env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertNotEqual(proc_bare.returncode, 0)
        self.assertIn(mod.LOCAL_BLOCK_MESSAGE, proc_bare.stderr)

        proc_flag = subprocess.run(
            [
                sys.executable,
                "-B",
                str(SCRIPTS_DIR / "check_policy_pages.py"),
                "--allow-network-in-cloud",
            ],
            env=clean_env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertNotEqual(proc_flag.returncode, 0)


class TestHtmlNormalization(unittest.TestCase):
    def test_ignores_script_hash_style_comment_and_whitespace_jitter(self) -> None:
        norm_a = mod.normalize_html_to_text(SUPPORTED_REGIONS_V1)
        norm_b = mod.normalize_html_to_text(SUPPORTED_REGIONS_V1_JITTER)
        self.assertEqual(norm_a, norm_b)
        self.assertNotIn("build-001", norm_a)
        self.assertNotIn("Enable JavaScript", norm_a)
        self.assertNotIn("Build timestamp", norm_a)
        self.assertIn("Japan", norm_a)
        self.assertIn("United States", norm_a)

    def test_captures_added_or_removed_region_text(self) -> None:
        norm_v1 = mod.normalize_html_to_text(SUPPORTED_REGIONS_V1)
        norm_v2 = mod.normalize_html_to_text(SUPPORTED_REGIONS_V2)
        self.assertNotEqual(norm_v1, norm_v2)
        self.assertNotIn("Singapore", norm_v1)
        self.assertIn("Singapore", norm_v2)


class TestContentValidation(unittest.TestCase):
    def test_existing_repo_snapshots_pass_validation(self) -> None:
        snapshots_dir = REPO_ROOT / "snapshots"
        for slug, _url in mod.DEFAULT_PAGES:
            snap_file = snapshots_dir / f"{slug}.txt"
            self.assertTrue(snap_file.is_file(), f"Missing baseline snapshot: {snap_file}")
            content = snap_file.read_text(encoding="utf-8")
            mod.validate_policy_text(slug, content)

    def test_rejects_short_or_few_lines_content(self) -> None:
        with self.assertRaises(mod.PolicyValidationError):
            mod.validate_policy_text("usage-policy", "Short page\nOnly two lines\n")

        one_long_line = ("word " * 300).strip() + "\n"
        self.assertGreaterEqual(len(one_long_line), mod.MIN_POLICY_CHARS)
        with self.assertRaises(mod.PolicyValidationError):
            mod.validate_policy_text("usage-policy", one_long_line)

    def test_rejects_cloudflare_and_bot_challenge_markers(self) -> None:
        padded_lines = "\n".join(
            f"Diagnostic line {i}: verifying browser security context before redirecting."
            for i in range(25)
        )
        challenge_samples = [
            f"Just a moment...\n{padded_lines}\n",
            f"ATTENTION REQUIRED! | CLOUDFLARE\n{padded_lines}\n",
            f"Please Enable JavaScript and cookies to continue.\n{padded_lines}\n",
            f"Checking your browser before accessing anthropic.com.\n{padded_lines}\n",
            f"Verify you are human to proceed.\n{padded_lines}\n",
            f"Access Denied - Error 1020\n{padded_lines}\n",
        ]
        for sample in challenge_samples:
            with self.assertRaises(mod.PolicyValidationError):
                mod.validate_policy_text("supported-regions", sample)

        html_with_cf_id = (
            "<html><body><div id='cf-browser-verification'>"
            + "".join(f"<p>Line {i}: placeholder verification text.</p>" for i in range(30))
            + "</div></body></html>"
        )
        norm = mod.normalize_html_to_text(html_with_cf_id)
        with self.assertRaises(mod.PolicyValidationError):
            mod.validate_policy_text("supported-regions", norm, raw_html=html_with_cf_id)


class TestOfflineSnapshotAndDiffFlow(unittest.TestCase):
    def test_bootstrap_jitter_and_substantive_change(self) -> None:
        with tempfile.TemporaryDirectory(prefix="policy-watch-test-") as td:
            root = Path(td)
            gh_output = root / "github_output.txt"

            fixtures_v1 = {
                "https://www.anthropic.com/legal/supported-regions": SUPPORTED_REGIONS_V1,
                "https://www.anthropic.com/legal/aup": USAGE_POLICY_V1,
                "https://www.anthropic.com/legal/consumer-terms": CONSUMER_TERMS_V1,
            }

            # 1. Bootstrap run: creates snapshots & manifest, no false alert / report.
            res1 = mod.run_check(
                root_dir=root,
                fetch_fn=fixtures_v1.__getitem__,
                now_utc=dt.datetime(2026, 12, 7, 2, 30, tzinfo=dt.timezone.utc),
                github_output_path=gh_output,
            )
            self.assertTrue(res1["is_bootstrap"])
            self.assertFalse(res1["changed"])
            self.assertEqual(res1["changed_pages"], [])
            self.assertEqual(
                res1["bootstrap_pages"],
                ["supported-regions", "usage-policy", "consumer-terms"],
            )
            self.assertFalse((root / "change_report.md").exists())
            self.assertTrue((root / "snapshots" / "supported-regions.txt").is_file())
            self.assertTrue((root / "snapshots" / "manifest.json").is_file())

            manifest1 = json.loads(
                (root / "snapshots" / "manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(manifest1["last_checked_utc"], "2026-12-07T02:30:00Z")
            self.assertEqual(
                manifest1["pages"]["supported-regions"]["last_changed_utc"],
                "2026-12-07T02:30:00Z",
            )
            out1 = gh_output.read_text(encoding="utf-8")
            self.assertIn("changed=false\n", out1)
            self.assertIn("is_bootstrap=true\n", out1)

            # 2. Second run with dynamic hash/whitespace jitter only: no change detected.
            gh_output.write_text("", encoding="utf-8")
            fixtures_jitter = dict(fixtures_v1)
            fixtures_jitter[
                "https://www.anthropic.com/legal/supported-regions"
            ] = SUPPORTED_REGIONS_V1_JITTER
            res2 = mod.run_check(
                root_dir=root,
                fetch_fn=fixtures_jitter.__getitem__,
                now_utc=dt.datetime(2026, 12, 14, 2, 30, tzinfo=dt.timezone.utc),
                github_output_path=gh_output,
            )
            self.assertFalse(res2["is_bootstrap"])
            self.assertFalse(res2["changed"])
            self.assertEqual(res2["changed_pages"], [])
            self.assertFalse((root / "change_report.md").exists())
            manifest2 = json.loads(
                (root / "snapshots" / "manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(manifest2["last_checked_utc"], "2026-12-14T02:30:00Z")
            self.assertEqual(
                manifest2["pages"]["supported-regions"]["last_changed_utc"],
                "2026-12-07T02:30:00Z",
            )
            out2 = gh_output.read_text(encoding="utf-8")
            self.assertIn("changed=false\n", out2)
            self.assertIn("is_bootstrap=false\n", out2)

            # 3. Third run with real content changes on two pages.
            gh_output.write_text("", encoding="utf-8")
            fixtures_v2 = {
                "https://www.anthropic.com/legal/supported-regions": SUPPORTED_REGIONS_V2,
                "https://www.anthropic.com/legal/aup": USAGE_POLICY_V2,
                "https://www.anthropic.com/legal/consumer-terms": CONSUMER_TERMS_V1,
            }
            res3 = mod.run_check(
                root_dir=root,
                fetch_fn=fixtures_v2.__getitem__,
                now_utc=dt.datetime(2026, 12, 21, 2, 30, tzinfo=dt.timezone.utc),
                github_output_path=gh_output,
            )
            self.assertFalse(res3["is_bootstrap"])
            self.assertTrue(res3["changed"])
            self.assertEqual(
                res3["changed_pages"],
                ["supported-regions", "usage-policy"],
            )
            report_path = root / "change_report.md"
            self.assertTrue(report_path.is_file())
            report_text = report_path.read_text(encoding="utf-8")
            self.assertIn("supported-regions", report_text)
            self.assertIn("usage-policy", report_text)
            self.assertIn("+Singapore", report_text)
            self.assertIn("-Do not abuse services.", report_text)
            self.assertIn("+Do not abuse or bypass regional controls.", report_text)
            self.assertIn("https://www.anthropic.com/legal/supported-regions", report_text)

            manifest3 = json.loads(
                (root / "snapshots" / "manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(
                manifest3["pages"]["supported-regions"]["last_changed_utc"],
                "2026-12-21T02:30:00Z",
            )
            self.assertEqual(
                manifest3["pages"]["consumer-terms"]["last_changed_utc"],
                "2026-12-07T02:30:00Z",
            )
            out3 = gh_output.read_text(encoding="utf-8")
            self.assertIn("changed=true\n", out3)
            self.assertIn("changed_pages=supported-regions,usage-policy\n", out3)

    def test_atomicity_two_succeed_one_fails_leaves_all_snapshots_untouched(self) -> None:
        with tempfile.TemporaryDirectory(prefix="policy-watch-atomic-") as td:
            root = Path(td)
            fixtures_v1 = {
                "https://www.anthropic.com/legal/supported-regions": SUPPORTED_REGIONS_V1,
                "https://www.anthropic.com/legal/aup": USAGE_POLICY_V1,
                "https://www.anthropic.com/legal/consumer-terms": CONSUMER_TERMS_V1,
            }
            mod.run_check(
                root_dir=root,
                fetch_fn=fixtures_v1.__getitem__,
                now_utc=dt.datetime(2026, 12, 7, 2, 30, tzinfo=dt.timezone.utc),
            )
            snapshots_dir = root / "snapshots"
            before_state = {
                p.name: p.read_bytes()
                for p in snapshots_dir.iterdir()
                if p.is_file()
            }

            # Case A: First two pages change validly, third returns Cloudflare challenge.
            challenge_fixtures = {
                "https://www.anthropic.com/legal/supported-regions": SUPPORTED_REGIONS_V2,
                "https://www.anthropic.com/legal/aup": USAGE_POLICY_V2,
                "https://www.anthropic.com/legal/consumer-terms": (
                    "<html><head><title>Just a moment...</title></head>"
                    "<body><p>Checking your browser before accessing.</p></body></html>"
                ),
            }
            with self.assertRaises(mod.PolicyValidationError):
                mod.run_check(
                    root_dir=root,
                    fetch_fn=challenge_fixtures.__getitem__,
                    now_utc=dt.datetime(2026, 12, 14, 2, 30, tzinfo=dt.timezone.utc),
                )
            after_challenge_state = {
                p.name: p.read_bytes()
                for p in snapshots_dir.iterdir()
                if p.is_file()
            }
            self.assertEqual(before_state, after_challenge_state)
            self.assertFalse((root / "change_report.md").exists())

            # Case B: First two pages change validly, third raises a fetch RuntimeError.
            def failing_fetch(url: str) -> str:
                if url.endswith("/consumer-terms"):
                    raise RuntimeError("Simulated timeout")
                return {
                    "https://www.anthropic.com/legal/supported-regions": SUPPORTED_REGIONS_V2,
                    "https://www.anthropic.com/legal/aup": USAGE_POLICY_V2,
                }[url]

            with self.assertRaises(RuntimeError):
                mod.run_check(
                    root_dir=root,
                    fetch_fn=failing_fetch,
                    now_utc=dt.datetime(2026, 12, 15, 2, 30, tzinfo=dt.timezone.utc),
                )
            after_err_state = {
                p.name: p.read_bytes()
                for p in snapshots_dir.iterdir()
                if p.is_file()
            }
            self.assertEqual(before_state, after_err_state)
            self.assertFalse((root / "change_report.md").exists())

    def test_unified_diff_is_truncated_at_max_lines(self) -> None:
        old = "\n".join(f"line-{i}" for i in range(200)) + "\n"
        new = "\n".join(f"changed-{i}" for i in range(200)) + "\n"
        diff = mod.build_unified_diff(old, new, "supported-regions", max_lines=120)
        lines = diff.splitlines()
        self.assertLessEqual(len(lines), 121)
        self.assertIn("truncated", lines[-1])

    def test_builtin_self_test_flag_succeeds_offline(self) -> None:
        buf = io.StringIO()
        with mock.patch.object(sys, "stdout", buf):
            rc = mod.main(["--self-test"])
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["self_test"], "ok")
        self.assertEqual(payload["network_calls"], 0)


if __name__ == "__main__":
    unittest.main()
