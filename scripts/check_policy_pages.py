#!/usr/bin/env python3
"""Monitor Anthropic legal/policy pages in GitHub Actions (cloud-only).

Safety guard:
    Refuses to perform real HTTP fetches unless running inside GitHub Actions
    with GITHUB_ACTIONS=true. Supports --self-test for offline local checks.
"""

from __future__ import annotations

import argparse
import datetime as dt
import difflib
import hashlib
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time
from typing import Callable, Mapping
import urllib.error
import urllib.request

DEFAULT_PAGES: tuple[tuple[str, str], ...] = (
    ("supported-regions", "https://www.anthropic.com/legal/supported-regions"),
    ("usage-policy", "https://www.anthropic.com/legal/aup"),
    ("consumer-terms", "https://www.anthropic.com/legal/consumer-terms"),
)

LOCAL_BLOCK_MESSAGE = (
    "禁止在本机直连探测 Anthropic 官网，仅限 GitHub Actions 云端运行（需 GITHUB_ACTIONS=true）"
)

MAX_DIFF_LINES = 120
MIN_POLICY_CHARS = 800
MIN_POLICY_LINES = 15

# Case-insensitive markers indicating Cloudflare / anti-bot / error shell pages.
CHALLENGE_TEXT_MARKERS: tuple[str, ...] = (
    "just a moment",
    "attention required! | cloudflare",
    "enable javascript and cookies to continue",
    "checking your browser before accessing",
    "cf-browser-verification",
    "verify you are human",
    "access denied",
    "sorry, you have been blocked",
    "ddos protection by cloudflare",
)

CHALLENGE_HTML_MARKERS: tuple[str, ...] = (
    "cf-browser-verification",
    "/cdn-cgi/challenge-platform",
    "cf_chl_opt",
)

_SKIP_CONTENT_TAGS = frozenset({"script", "style", "noscript", "svg", "template"})
_BLOCK_TAGS = frozenset({
    "address",
    "article",
    "aside",
    "blockquote",
    "br",
    "dd",
    "div",
    "dl",
    "dt",
    "figcaption",
    "figure",
    "footer",
    "form",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "header",
    "hr",
    "li",
    "main",
    "nav",
    "ol",
    "p",
    "pre",
    "section",
    "table",
    "tbody",
    "tfoot",
    "thead",
    "tr",
    "ul",
})
_CELL_TAGS = frozenset({"td", "th"})
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]")
_MULTI_SPACE_RE = re.compile(r"[ \t\f\v]+")


class NetworkLockError(RuntimeError):
    """Raised when network fetching is attempted outside allowed cloud contexts."""


class PolicyValidationError(RuntimeError):
    """Raised when fetched policy content looks like a challenge or truncated shell."""


class _PolicyHTMLTextExtractor(HTMLParser):
    """Extract stable plain text from HTML while stripping dynamic/script blocks."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_stack: list[str] = []
        self._chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in _SKIP_CONTENT_TAGS:
            self._skip_stack.append(t)
            return
        if self._skip_stack:
            return
        if t in _BLOCK_TAGS:
            self._chunks.append("\n")
        elif t in _CELL_TAGS:
            self._chunks.append(" ")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if self._skip_stack:
            if t in _SKIP_CONTENT_TAGS and t in self._skip_stack:
                while self._skip_stack:
                    popped = self._skip_stack.pop()
                    if popped == t:
                        break
            return
        if t in _BLOCK_TAGS:
            self._chunks.append("\n")
        elif t in _CELL_TAGS:
            self._chunks.append(" ")

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if self._skip_stack or t in _SKIP_CONTENT_TAGS:
            return
        if t in _BLOCK_TAGS:
            self._chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_stack or not data:
            return
        self._chunks.append(data)

    def handle_comment(self, data: str) -> None:
        # Ignore HTML comments completely.
        return

    def get_text(self) -> str:
        raw = "".join(self._chunks)
        raw = raw.replace("\r\n", "\n").replace("\r", "\n").replace("\xa0", " ")
        raw = _ZERO_WIDTH_RE.sub("", raw)
        lines: list[str] = []
        for line in raw.split("\n"):
            cleaned = _MULTI_SPACE_RE.sub(" ", line).strip()
            if cleaned:
                lines.append(cleaned)
        return "\n".join(lines) + ("\n" if lines else "")


def normalize_html_to_text(raw_html: str) -> str:
    """Strip scripts/styles/comments/dynamic attributes and normalize whitespace."""
    # Pre-strip raw script/style/noscript blocks in case of malformed tags.
    stripped = re.sub(
        r"(?is)<(script|style|noscript)\b[^>]*>.*?</\1\s*>",
        " ",
        raw_html,
    )
    stripped = re.sub(r"(?s)<!--.*?-->", " ", stripped)
    parser = _PolicyHTMLTextExtractor()
    parser.feed(stripped)
    parser.close()
    return parser.get_text()


def ensure_cloud_network_allowed(
    *,
    env: Mapping[str, str] | None = None,
) -> None:
    """Block real HTTP fetches unless running in GitHub Actions (GITHUB_ACTIONS=true)."""
    environ = os.environ if env is None else env
    if environ.get("GITHUB_ACTIONS", "") != "true":
        raise NetworkLockError(LOCAL_BLOCK_MESSAGE)


def validate_policy_text(
    slug: str,
    text: str,
    *,
    raw_html: str | None = None,
    min_chars: int = MIN_POLICY_CHARS,
    min_lines: int = MIN_POLICY_LINES,
) -> None:
    """Reject Cloudflare/anti-bot challenge pages or truncated empty shells."""
    stripped = text.strip()
    if len(stripped) < min_chars:
        raise PolicyValidationError(
            f"Validation failed for '{slug}': normalized text too short "
            f"({len(stripped)} chars < {min_chars})"
        )
    line_count = len(stripped.splitlines())
    if line_count < min_lines:
        raise PolicyValidationError(
            f"Validation failed for '{slug}': normalized text has too few lines "
            f"({line_count} lines < {min_lines})"
        )

    lowered_text = stripped.lower()
    for marker in CHALLENGE_TEXT_MARKERS:
        if marker in lowered_text:
            raise PolicyValidationError(
                f"Validation failed for '{slug}': matched challenge/block marker '{marker}'"
            )

    if raw_html is not None:
        lowered_html = raw_html.lower()
        for marker in CHALLENGE_HTML_MARKERS:
            if marker in lowered_html:
                raise PolicyValidationError(
                    f"Validation failed for '{slug}': matched HTML challenge marker '{marker}'"
                )


def fetch_url_html(url: str, timeout: int = 30, retries: int = 2) -> str:
    """Fetch raw HTML from URL using stdlib urllib with basic retry."""
    ensure_cloud_network_allowed()
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
        ),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Cache-Control": "no-cache",
    }
    last_exc: Exception | None = None
    for attempt in range(retries):
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                charset = resp.headers.get_content_charset() or "utf-8"
                payload = resp.read()
                return payload.decode(charset, errors="replace")
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_exc = exc
            if attempt + 1 < retries:
                time.sleep(2)
    raise RuntimeError(f"Failed to fetch {url}: {last_exc}") from last_exc


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def build_unified_diff(
    old_text: str,
    new_text: str,
    slug: str,
    max_lines: int = MAX_DIFF_LINES,
) -> str:
    """Generate a bounded unified diff snippet for a single policy page."""
    diff_lines = list(
        difflib.unified_diff(
            old_text.splitlines(),
            new_text.splitlines(),
            fromfile=f"a/snapshots/{slug}.txt",
            tofile=f"b/snapshots/{slug}.txt",
            lineterm="",
        )
    )
    if len(diff_lines) > max_lines:
        omitted = len(diff_lines) - max_lines
        diff_lines = diff_lines[:max_lines] + [
            f"... (truncated {omitted} more diff lines)"
        ]
    return "\n".join(diff_lines)


def _load_manifest(manifest_path: Path) -> dict:
    if not manifest_path.is_file():
        return {"pages": {}}
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("pages"), dict):
            return data
    except (OSError, json.JSONDecodeError):
        pass
    return {"pages": {}}


def _write_github_output(output_path: Path, values: Mapping[str, str]) -> None:
    with output_path.open("a", encoding="utf-8") as fh:
        for key, val in values.items():
            fh.write(f"{key}={val}\n")


def _render_change_report(
    checked_utc: str,
    changed_entries: list[dict[str, str]],
) -> str:
    slugs_fmt = ", ".join(f"`{e['slug']}`" for e in changed_entries)
    lines: list[str] = [
        "# Anthropic Policy Pages Change Report",
        "",
        f"- **Checked (UTC)**: `{checked_utc}`",
        f"- **Changed Pages**: {slugs_fmt}",
        "",
    ]
    for entry in changed_entries:
        lines.extend(
            [
                f"## `{entry['slug']}`",
                "",
                f"- **URL**: {entry['url']}",
                f"- **Previous SHA-256**: `{entry['old_sha256']}`",
                f"- **Current SHA-256**: `{entry['new_sha256']}`",
                "",
                "```diff",
                entry["diff"],
                "```",
                "",
            ]
        )
    return "\n".join(lines)


def _atomic_write_text(target: Path, content: str) -> None:
    """Atomically write UTF-8 text to target via a same-directory temp file + os.replace."""
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target.name}.",
        suffix=".tmp",
        dir=str(target.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, target)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def run_check(
    *,
    root_dir: Path,
    pages: tuple[tuple[str, str], ...] = DEFAULT_PAGES,
    fetch_fn: Callable[[str], str] = fetch_url_html,
    now_utc: dt.datetime | None = None,
    max_diff_lines: int = MAX_DIFF_LINES,
    github_output_path: Path | None = None,
) -> dict[str, object]:
    """Fetch & validate all pages first, then atomically update snapshots/manifest."""
    utc_now = (
        now_utc.astimezone(dt.timezone.utc)
        if now_utc is not None
        else dt.datetime.now(dt.timezone.utc)
    )
    checked_utc = utc_now.strftime("%Y-%m-%dT%H:%M:%SZ")

    snapshots_dir = root_dir / "snapshots"
    manifest_path = snapshots_dir / "manifest.json"
    report_path = root_dir / "change_report.md"

    # Phase 1: Fetch and validate ALL pages in memory before touching disk.
    validated_pages: list[tuple[str, str, str]] = []
    for slug, url in pages:
        raw_html = fetch_fn(url)
        normalized = normalize_html_to_text(raw_html)
        validate_policy_text(slug, normalized, raw_html=raw_html)
        validated_pages.append((slug, url, normalized))

    # Phase 2: Compute diffs against existing baselines, then atomically persist.
    prev_manifest = _load_manifest(manifest_path)
    prev_pages = prev_manifest.get("pages", {})
    new_pages: dict[str, dict[str, str]] = {}

    changed_entries: list[dict[str, str]] = []
    bootstrap_pages: list[str] = []
    pending_snapshot_writes: list[tuple[Path, str]] = []

    for slug, url, normalized in validated_pages:
        new_hash = sha256_text(normalized)
        snap_file = snapshots_dir / f"{slug}.txt"
        prev_entry = prev_pages.get(slug) if isinstance(prev_pages.get(slug), dict) else {}

        if not snap_file.is_file():
            pending_snapshot_writes.append((snap_file, normalized))
            bootstrap_pages.append(slug)
            last_changed_utc = checked_utc
        else:
            old_text = snap_file.read_text(encoding="utf-8")
            old_hash = sha256_text(old_text)
            if old_text != normalized:
                diff_text = build_unified_diff(
                    old_text,
                    normalized,
                    slug,
                    max_lines=max_diff_lines,
                )
                pending_snapshot_writes.append((snap_file, normalized))
                changed_entries.append(
                    {
                        "slug": slug,
                        "url": url,
                        "old_sha256": old_hash,
                        "new_sha256": new_hash,
                        "diff": diff_text,
                    }
                )
                last_changed_utc = checked_utc
            else:
                last_changed_utc = str(prev_entry.get("last_changed_utc") or checked_utc)

        new_pages[slug] = {
            "url": url,
            "sha256": new_hash,
            "last_checked_utc": checked_utc,
            "last_changed_utc": last_changed_utc,
        }

    changed_pages = [e["slug"] for e in changed_entries]
    has_changes = len(changed_pages) > 0
    is_bootstrap = len(bootstrap_pages) > 0 and not has_changes

    manifest_payload = {
        "last_checked_utc": checked_utc,
        "pages": new_pages,
    }

    snapshots_dir.mkdir(parents=True, exist_ok=True)
    for snap_file, content in pending_snapshot_writes:
        _atomic_write_text(snap_file, content)

    _atomic_write_text(
        manifest_path,
        json.dumps(manifest_payload, ensure_ascii=False, indent=2) + "\n",
    )

    if has_changes:
        _atomic_write_text(
            report_path,
            _render_change_report(checked_utc, changed_entries),
        )
    elif report_path.exists():
        report_path.unlink()

    if github_output_path is not None:
        _write_github_output(
            github_output_path,
            {
                "changed": "true" if has_changes else "false",
                "is_bootstrap": "true" if is_bootstrap else "false",
                "changed_pages": ",".join(changed_pages),
                "bootstrap_pages": ",".join(bootstrap_pages),
            },
        )

    return {
        "checked_utc": checked_utc,
        "changed": has_changes,
        "is_bootstrap": is_bootstrap,
        "changed_pages": changed_pages,
        "bootstrap_pages": bootstrap_pages,
        "manifest": manifest_payload,
        "report_path": str(report_path) if has_changes else None,
    }


def _make_sample_html(title: str, body_lines: list[str]) -> str:
    paragraphs = "\n".join(f"<p>{line}</p>" for line in body_lines)
    return (
        f"<!doctype html><html><head><title>{title}</title></head>"
        f"<body><main><h1>{title}</h1>{paragraphs}</main></body></html>"
    )


def run_self_test() -> int:
    """Run built-in offline self-tests using TemporaryDirectory and zero network access."""
    import io
    from unittest import mock

    repo_root = Path(__file__).resolve().parent.parent
    snapshots_dir = repo_root / "snapshots"
    checked_snapshots: list[str] = []
    for slug, _url in DEFAULT_PAGES:
        snap = snapshots_dir / f"{slug}.txt"
        if snap.is_file():
            validate_policy_text(slug, snap.read_text(encoding="utf-8"))
            checked_snapshots.append(slug)

    filler = [
        f"Policy section {i}: Anthropic services are governed by published legal terms and compliance standards."
        for i in range(1, 20)
    ]
    v1_html = {
        "https://www.anthropic.com/legal/supported-regions": _make_sample_html(
            "Supported Regions Policy",
            ["Countries and regions supported:", "Japan", "United States", *filler],
        ),
        "https://www.anthropic.com/legal/aup": _make_sample_html(
            "Usage Policy",
            ["Universal Usage Standards apply to all users.", *filler],
        ),
        "https://www.anthropic.com/legal/consumer-terms": _make_sample_html(
            "Consumer Terms of Service",
            ["Effective Oct 8, 2025 for individual accounts.", *filler],
        ),
    }
    v2_html = {
        "https://www.anthropic.com/legal/supported-regions": _make_sample_html(
            "Supported Regions Policy",
            ["Countries and regions supported:", "Japan", "Singapore", "United States", *filler],
        ),
        "https://www.anthropic.com/legal/aup": _make_sample_html(
            "Usage Policy",
            ["Universal Usage Standards and High-risk requirements apply.", *filler],
        ),
        "https://www.anthropic.com/legal/consumer-terms": v1_html[
            "https://www.anthropic.com/legal/consumer-terms"
        ],
    }

    with mock.patch("urllib.request.urlopen") as mock_urlopen:
        mock_urlopen.side_effect = AssertionError("Real network call attempted during self-test!")

        # 1. Local network lock must reject unless GITHUB_ACTIONS == "true".
        for bad_env in ({}, {"GITHUB_ACTIONS": "false"}, {"GITHUB_ACTIONS": "1"}):
            try:
                ensure_cloud_network_allowed(env=bad_env)
            except NetworkLockError:
                pass
            else:
                raise AssertionError(f"Expected NetworkLockError for env={bad_env}")

        ensure_cloud_network_allowed(env={"GITHUB_ACTIONS": "true"})

        with tempfile.TemporaryDirectory(prefix="policy-watch-selftest-") as td:
            root = Path(td)
            stderr_buf = io.StringIO()
            with mock.patch.dict(os.environ, {}, clear=True):
                with mock.patch.object(sys, "stderr", stderr_buf):
                    rc = main(["--root-dir", str(root)])
                if rc == 0 or LOCAL_BLOCK_MESSAGE not in stderr_buf.getvalue():
                    raise AssertionError("Expected local lock rejection without GITHUB_ACTIONS=true")

            # 2. Cloudflare challenge and truncated shells must be rejected.
            challenge_pages = [
                "<html><head><title>Just a moment...</title></head><body>Checking your browser before accessing.</body></html>",
                "<html><body><h1>Attention Required! | Cloudflare</h1><p>" + ("x " * 500) + "</p></body></html>",
                "<html><body><div id='cf-browser-verification'><p>" + ("word " * 250) + "</p></div></body></html>",
                "<html><body><p>Too short.</p></body></html>",
            ]
            for idx, bad_html in enumerate(challenge_pages):
                norm = normalize_html_to_text(bad_html)
                try:
                    validate_policy_text(f"bad-{idx}", norm, raw_html=bad_html)
                except PolicyValidationError:
                    pass
                else:
                    raise AssertionError(f"Challenge/short page #{idx} was not rejected")

            # 3. Bootstrap valid baseline, then verify 2-ok + 1-fail keeps all snapshots untouched.
            run_check(
                root_dir=root,
                fetch_fn=v1_html.__getitem__,
                now_utc=dt.datetime(2026, 12, 7, 2, 30, tzinfo=dt.timezone.utc),
            )
            before_bytes = {
                p.name: p.read_bytes()
                for p in (root / "snapshots").iterdir()
                if p.is_file()
            }

            partial_fail_html = dict(v2_html)
            partial_fail_html["https://www.anthropic.com/legal/consumer-terms"] = (
                "<html><head><title>Just a moment...</title></head>"
                "<body>Verify you are human</body></html>"
            )
            try:
                run_check(
                    root_dir=root,
                    fetch_fn=partial_fail_html.__getitem__,
                    now_utc=dt.datetime(2026, 12, 8, 2, 30, tzinfo=dt.timezone.utc),
                )
            except PolicyValidationError:
                pass
            else:
                raise AssertionError("Expected PolicyValidationError on partial failure")

            after_fail_bytes = {
                p.name: p.read_bytes()
                for p in (root / "snapshots").iterdir()
                if p.is_file()
            }
            if before_bytes != after_fail_bytes or (root / "change_report.md").exists():
                raise AssertionError("Atomicity violated: snapshots or report mutated on failure")

            # 4. All valid changes update atomically and produce diff report.
            res = run_check(
                root_dir=root,
                fetch_fn=v2_html.__getitem__,
                now_utc=dt.datetime(2026, 12, 9, 2, 30, tzinfo=dt.timezone.utc),
            )
            if not res["changed"] or res["changed_pages"] != ["supported-regions", "usage-policy"]:
                raise AssertionError(f"Unexpected diff result: {res}")
            report = (root / "change_report.md").read_text(encoding="utf-8")
            if "+Singapore" not in report or "usage-policy" not in report:
                raise AssertionError("Missing expected diff details in change_report.md")

        if mock_urlopen.call_count != 0:
            raise AssertionError("urlopen must never be called during self-test")

    print(
        json.dumps(
            {
                "self_test": "ok",
                "repo_snapshots_validated": checked_snapshots,
                "network_calls": 0,
            },
            ensure_ascii=False,
        )
    )
    return 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Cloud-only monitor for Anthropic policy pages."
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in offline verification inside a TemporaryDirectory (zero network).",
    )
    parser.add_argument(
        "--root-dir",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root directory containing snapshots/.",
    )
    parser.add_argument(
        "--max-diff-lines",
        type=int,
        default=MAX_DIFF_LINES,
        help="Maximum diff lines per page in change_report.md.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.self_test:
        try:
            return run_self_test()
        except Exception as exc:
            print(f"SELF-TEST FAILED: {exc}", file=sys.stderr)
            return 1

    try:
        ensure_cloud_network_allowed()
        gh_out_env = os.environ.get("GITHUB_OUTPUT", "").strip()
        gh_out_path = Path(gh_out_env) if gh_out_env else None
        result = run_check(
            root_dir=args.root_dir,
            max_diff_lines=args.max_diff_lines,
            github_output_path=gh_out_path,
        )
    except NetworkLockError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except (PolicyValidationError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(
        json.dumps(
            {
                "checked_utc": result["checked_utc"],
                "changed": result["changed"],
                "is_bootstrap": result["is_bootstrap"],
                "changed_pages": result["changed_pages"],
                "bootstrap_pages": result["bootstrap_pages"],
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
