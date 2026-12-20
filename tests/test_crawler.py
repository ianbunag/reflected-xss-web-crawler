from __future__ import annotations

import importlib.util
import io
import logging
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from bs4 import BeautifulSoup
import requests

_CRAWLER_PATH = Path(__file__).resolve().parent.parent / "crawler.py"
_SPEC = importlib.util.spec_from_file_location("crawler_module", _CRAWLER_PATH)
assert _SPEC is not None and _SPEC.loader is not None
crawler = importlib.util.module_from_spec(_SPEC)
sys.modules["crawler_module"] = crawler
_SPEC.loader.exec_module(crawler)


def _make_response(
        url: str,
        text: str = "",
        status_code: int = 200,
        content_type: str = "text/html; charset=utf-8",
        history: list | None = None,
) -> requests.Response:
    resp = requests.Response()
    resp.url = url
    resp.status_code = status_code
    resp.headers["Content-Type"] = content_type
    resp._content = text.encode("utf-8")
    resp.encoding = "utf-8"
    resp.history = list(history) if history else []
    return resp


class _FakeSession:
    def __init__(self, get_handler=None, post_handler=None):
        self.headers = {"User-Agent": crawler.USER_AGENT}
        self.cookies = requests.cookies.RequestsCookieJar()
        self._get_handler = get_handler
        self._post_handler = post_handler
        self.get_calls: list[tuple[str, dict]] = []
        self.post_calls: list[tuple[str, dict]] = []

    def get(self, url: str, **kwargs):
        self.get_calls.append((url, kwargs))
        if self._get_handler is None:
            raise AssertionError(f"Unexpected GET {url}")
        return self._get_handler(url, kwargs, self)

    def post(self, url: str, **kwargs):
        self.post_calls.append((url, kwargs))
        if self._post_handler is None:
            raise AssertionError(f"Unexpected POST {url}")
        return self._post_handler(url, kwargs, self)


class TestInputParsingAndCli(unittest.TestCase):
    def test_parse_input_file_normalizes_and_deduplicates(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "seeds.txt"
            path.write_text(
                "15\n"
                "\n"
                "  http://Example.COM:8080/a#section  \n"
                "http://Example.COM:8080/a#other\n"
                "https://sub.example.com/b\n",
                encoding="utf-8",
            )
            max_pages, seeds, domains = crawler.parse_input_file(str(path))

        self.assertEqual(max_pages, 15)
        self.assertEqual(
            seeds,
            ["http://Example.COM:8080/a", "https://sub.example.com/b"],
        )
        self.assertEqual(domains, {"example.com:8080", "sub.example.com"})

    def test_parse_input_file_rejects_invalid_inputs(self):
        cases = [
            "",
            "abc\nhttp://localhost/\n",
            "-1\nhttp://localhost/\n",
            "10\n\n",
            "10\nftp://localhost/file\n",
            "10\n/relative/path\n",
        ]
        for content in cases:
            with self.subTest(content=content):
                with tempfile.TemporaryDirectory() as tmp:
                    path = Path(tmp) / "bad.txt"
                    path.write_text(content, encoding="utf-8")
                    with self.assertRaises(ValueError):
                        crawler.parse_input_file(str(path))

    def test_main_cli_arg_validation_and_success(self):
        original_handlers = list(crawler.logger.handlers)
        original_level = crawler.logger.level
        try:
            with patch("sys.stderr", new=io.StringIO()) as err_buf:
                self.assertEqual(crawler.main([]), 1)
                self.assertEqual(crawler.main(["a", "b"]), 1)
                self.assertIn("Usage: python crawler.py <input_file>", err_buf.getvalue())

            with (
                patch("sys.stderr", new=io.StringIO()),
                self.assertLogs(crawler.logger, level="ERROR") as logs,
            ):
                self.assertEqual(crawler.main(["/nonexistent/file.txt"]), 1)
            self.assertTrue(
                any("Failed to run crawler" in msg for msg in logs.output)
            )

            with patch.object(crawler, "crawl") as mock_crawl:
                self.assertEqual(crawler.main(["seeds.txt"]), 0)
                mock_crawl.assert_called_once_with("seeds.txt")
        finally:
            crawler.logger.handlers = original_handlers
            crawler.logger.setLevel(original_level)


class TestLinksAndDenylist(unittest.TestCase):
    def test_denylist_blocks_logout_signout_setup(self):
        self.assertTrue(crawler.is_denylisted("http://localhost/logout.php"))
        self.assertTrue(crawler.is_denylisted("http://localhost/auth/SignOut"))
        self.assertTrue(crawler.is_denylisted("http://localhost/setup.php"))
        self.assertFalse(
            crawler.is_denylisted("http://localhost/vulnerabilities/xss_r/")
        )
        self.assertFalse(
            crawler.is_denylisted("http://localhost/user-setup-guide")
        )
        self.assertFalse(
            crawler.is_denylisted("http://localhost/vulnerabilities/security_headers/")
        )

    def test_extract_valid_links_filters_resolves_and_deduplicates(self):
        html = """
        <html><body>
          <a href="safety/weather.php#top">Weather</a>
          <a href="/about.php">About</a>
          <a href="../up.php">Up</a>
          <a href="http://localhost/dir/safety/weather.php">Dup</a>
          <a href="https://evil.example/phish">Off-domain</a>
          <a href="mailto:admin@localhost">Mail</a>
          <a href="javascript:void(0)">JS</a>
          <a href="/logout.php">Logout</a>
          <a href="/setup.php">Setup</a>
          <a href="/has space.php">Space</a>
          <a href="/has
newline.php">Newline</a>
          <a href="   ">Empty</a>
        </body></html>
        """
        soup = BeautifulSoup(html, "html.parser")
        links = crawler.extract_valid_links(
            soup, "http://localhost/dir/index.php", {"localhost"}
        )
        self.assertEqual(
            links,
            [
                "http://localhost/dir/safety/weather.php",
                "http://localhost/about.php",
                "http://localhost/up.php",
            ],
        )


class TestInteractiveAuth(unittest.TestCase):
    def test_should_prompt_auth_conditions(self):
        self.assertTrue(
            crawler.should_prompt_auth(
                _make_response("http://localhost/a", status_code=401), True
            )
        )
        self.assertTrue(
            crawler.should_prompt_auth(
                _make_response("http://localhost/a", status_code=403), True
            )
        )
        self.assertTrue(
            crawler.should_prompt_auth(
                _make_response(
                    "http://localhost/login.php",
                    history=[_make_response("http://localhost/xss")],
                ),
                True,
            )
        )
        self.assertTrue(
            crawler.should_prompt_auth(
                _make_response(
                    "http://localhost/signin",
                    history=[_make_response("http://localhost/xss")],
                ),
                True,
            )
        )

        pwd_html = '<form><input type="PASSWORD" name="pw"></form>'
        self.assertTrue(
            crawler.should_prompt_auth(
                _make_response("http://localhost/gate", text=pwd_html), False
            )
        )
        self.assertFalse(
            crawler.should_prompt_auth(
                _make_response("http://localhost/brute", text=pwd_html), True
            )
        )
        self.assertFalse(
            crawler.should_prompt_auth(
                _make_response(
                    "http://localhost/gate",
                    text=pwd_html,
                    content_type="application/json",
                ),
                False,
            )
        )

    def test_load_cookie_header_parses_and_scopes_to_hostname(self):
        session = crawler.create_session()
        loaded = crawler.load_cookie_header(
            session,
            "Cookie: PHPSESSID=abc=123; security=low; malformed; =emptyname",
            "http://127.0.0.1:8080/login.php",
        )
        self.assertTrue(loaded)
        self.assertEqual(session.cookies.get("PHPSESSID"), "abc=123")
        self.assertEqual(session.cookies.get("security"), "low")
        domains = {c.domain for c in session.cookies}
        self.assertEqual(domains, {"127.0.0.1"})

        self.assertFalse(
            crawler.load_cookie_header(session, "   ", "http://localhost/")
        )

    def test_load_cookie_header_sends_cookies_for_localhost_and_clears_stale(self):
        session = crawler.create_session()
        session.cookies.set(
            "PHPSESSID", "stale_unauth", domain="localhost.local", path="/dvwa"
        )
        session.cookies.set(
            "OTHER", "keep_me", domain="other.example", path="/"
        )

        loaded = crawler.load_cookie_header(
            session,
            "PHPSESSID=auth_good; security=low",
            "http://localhost:8080/login.php",
        )
        self.assertTrue(loaded)

        prepared = session.prepare_request(
            requests.Request("GET", "http://localhost:8080/vulnerabilities/xss_r/")
        )
        cookie_header = prepared.headers.get("Cookie", "")
        self.assertIn("PHPSESSID=auth_good", cookie_header)
        self.assertIn("security=low", cookie_header)
        self.assertNotIn("stale_unauth", cookie_header)

        external = session.prepare_request(
            requests.Request("GET", "https://other.example/")
        )
        self.assertEqual(external.headers.get("Cookie"), "OTHER=keep_me")

    def test_prompt_browser_choice_prints_specific_steps_and_handles_skip(self):
        session = crawler.create_session()
        with patch(
                "builtins.input",
                side_effect=["invalid", "1", "PHPSESSID=xyz; security=low"],
        ), patch("builtins.print") as mock_print:
            ok = crawler._prompt_and_load_cookies(
                session, "http://localhost/login.php"
            )
        self.assertTrue(ok)
        printed = "\n".join(" ".join(str(a) for a in call.args) for call in mock_print.call_args_list)
        self.assertIn("in Chrome and log in", printed)
        self.assertIn("DVWA security level to low", printed)
        self.assertEqual(session.cookies.get("PHPSESSID"), "xyz")

        with patch("builtins.input", side_effect=[""]):
            self.assertFalse(
                crawler._prompt_and_load_cookies(
                    session, "http://localhost/login.php"
                )
            )

        with patch("builtins.input", side_effect=EOFError):
            self.assertFalse(
                crawler._prompt_and_load_cookies(
                    session, "http://localhost/login.php"
                )
            )

    def test_keyboard_interrupt_terminates_cleanly_during_prompts_and_main(self):
        session = crawler.create_session()
        with (
            patch("builtins.input", side_effect=KeyboardInterrupt),
            patch("builtins.print"),
        ):
            with self.assertRaises(KeyboardInterrupt):
                crawler._prompt_and_load_cookies(
                    session, "http://localhost/login.php"
                )

        with (
            patch("builtins.input", side_effect=["1", KeyboardInterrupt]),
            patch("builtins.print"),
        ):
            with self.assertRaises(KeyboardInterrupt):
                crawler._prompt_and_load_cookies(
                    session, "http://localhost/login.php"
                )

        original_handlers = list(crawler.logger.handlers)
        original_level = crawler.logger.level
        try:
            with (
                patch.object(crawler, "crawl", side_effect=KeyboardInterrupt),
                patch("sys.stderr", new=io.StringIO()),
                self.assertLogs(crawler.logger, level="INFO") as logs,
            ):
                self.assertEqual(crawler.main(["seeds.txt"]), 130)
            self.assertTrue(
                any("Crawl interrupted by user; exiting." in msg for msg in logs.output)
            )
        finally:
            crawler.logger.handlers = original_handlers
            crawler.logger.setLevel(original_level)

    def test_crawl_retries_once_after_auth_and_caps_at_one_retry(self):
        calls = 0

        def get_handler(url, kwargs, sess):
            nonlocal calls
            calls += 1
            if calls == 1:
                return _make_response(
                    "http://localhost/login.php",
                    text="<form><input type='password'></form>",
                    history=[_make_response("http://localhost/secret")],
                )
            if sess.cookies.get("PHPSESSID") == "good":
                return _make_response(
                    "http://localhost/secret", text="<html><body>ok</body></html>"
                )
            return _make_response("http://localhost/secret", status_code=401)

        with tempfile.TemporaryDirectory() as tmp:
            seeds_file = Path(tmp) / "seeds.txt"
            crawled_file = Path(tmp) / "crawled.txt"
            forms_file = Path(tmp) / "forms.txt"
            seeds_file.write_text("5\nhttp://localhost/secret\n", encoding="utf-8")

            session = _FakeSession(get_handler=get_handler)
            with (
                patch.object(crawler, "create_session", return_value=session),
                patch(
                    "builtins.input",
                    side_effect=["2", "PHPSESSID=good"],
                ),
            ):
                crawler.crawl(
                    str(seeds_file), str(crawled_file), str(forms_file)
                )

            self.assertEqual(calls, 2)
            self.assertEqual(
                crawled_file.read_text(encoding="utf-8"),
                "http://localhost/secret\n\n",
            )

    def test_crawl_never_retries_auth_more_than_once_per_url(self):
        calls = 0

        def get_handler(url, kwargs, sess):
            nonlocal calls
            calls += 1
            return _make_response("http://localhost/secret", status_code=401)

        with tempfile.TemporaryDirectory() as tmp:
            seeds_file = Path(tmp) / "seeds.txt"
            crawled_file = Path(tmp) / "crawled.txt"
            forms_file = Path(tmp) / "forms.txt"
            seeds_file.write_text("5\nhttp://localhost/secret\n", encoding="utf-8")

            session = _FakeSession(get_handler=get_handler)
            with (
                patch.object(crawler, "create_session", return_value=session),
                patch("builtins.input", side_effect=["1", "PHPSESSID=bad"]),
            ):
                crawler.crawl(
                    str(seeds_file), str(crawled_file), str(forms_file)
                )

            self.assertEqual(calls, 2)
            self.assertEqual(crawled_file.read_text(encoding="utf-8"), "")

    def test_failed_auth_retry_does_not_mark_authenticated_and_skip_stops_reprompting(self):
        def get_handler(url, kwargs, sess):
            if url == "http://localhost/s1":
                return _make_response("http://localhost/s1", status_code=401)
            if url == "http://localhost/s2":
                return _make_response(
                    "http://localhost/s2",
                    '<form><input type="password" name="pw"></form>',
                )
            raise AssertionError(url)

        with tempfile.TemporaryDirectory() as tmp:
            seeds_file = Path(tmp) / "seeds.txt"
            crawled_file = Path(tmp) / "crawled.txt"
            forms_file = Path(tmp) / "forms.txt"
            seeds_file.write_text(
                "5\nhttp://localhost/s1\nhttp://localhost/s2\n", encoding="utf-8"
            )

            session = _FakeSession(get_handler=get_handler)
            with (
                patch.object(crawler, "create_session", return_value=session),
                patch(
                    "builtins.input",
                    side_effect=["1", "PHPSESSID=bad", ""],
                ) as mock_input,
                patch("builtins.print"),
            ):
                crawler.crawl(
                    str(seeds_file), str(crawled_file), str(forms_file)
                )

            # First seed fails retry (keeps has_authenticated=False); second seed skips auth once.
            self.assertEqual(mock_input.call_count, 3)

        # Declining auth on the first page avoids prompting again on the next gated page.
        with tempfile.TemporaryDirectory() as tmp:
            seeds_file = Path(tmp) / "seeds.txt"
            crawled_file = Path(tmp) / "crawled.txt"
            forms_file = Path(tmp) / "forms.txt"
            seeds_file.write_text(
                "5\nhttp://localhost/s1\nhttp://localhost/s2\n", encoding="utf-8"
            )

            session = _FakeSession(get_handler=get_handler)
            with (
                patch.object(crawler, "create_session", return_value=session),
                patch("builtins.input", side_effect=[""]) as mock_input,
                patch("builtins.print"),
            ):
                crawler.crawl(
                    str(seeds_file), str(crawled_file), str(forms_file)
                )

            self.assertEqual(mock_input.call_count, 1)
            self.assertIn("http://localhost/s2", crawled_file.read_text(encoding="utf-8"))

    def test_off_domain_redirect_does_not_trigger_auth_prompt(self):
        session = _FakeSession(
            get_handler=lambda url, kw, s: _make_response(
                "https://sso.outside.example/login", status_code=401
            )
        )
        with tempfile.TemporaryDirectory() as tmp:
            seeds_file = Path(tmp) / "seeds.txt"
            crawled_file = Path(tmp) / "crawled.txt"
            forms_file = Path(tmp) / "forms.txt"
            seeds_file.write_text("5\nhttp://localhost/start\n", encoding="utf-8")

            with (
                patch.object(crawler, "create_session", return_value=session),
                patch("builtins.input") as mock_input,
            ):
                crawler.crawl(
                    str(seeds_file), str(crawled_file), str(forms_file)
                )

            mock_input.assert_not_called()
            self.assertEqual(crawled_file.read_text(encoding="utf-8"), "")


class TestBfsCrawl(unittest.TestCase):
    def test_bfs_order_max_pages_and_strict_two_line_pairs(self):
        pages = {
            "http://localhost/s1": _make_response(
                "http://localhost/s1",
                '<a href="/c1">c1</a><a href="/logout.php">out</a>',
            ),
            "http://localhost/s2": _make_response(
                "http://localhost/s2",
                '<a href="/c1">dup</a><a href="/c2">c2</a><a href="/img.png">img</a>',
            ),
            "http://localhost/c1": _make_response(
                "http://localhost/c1", '<a href="/d1">d1</a>'
            ),
            "http://localhost/c2": _make_response(
                "http://localhost/c2", '<a href="/notfound">404</a>'
            ),
            "http://localhost/img.png": _make_response(
                "http://localhost/img.png",
                "PNG",
                content_type="image/png",
            ),
            "http://localhost/notfound": _make_response(
                "http://localhost/notfound", "missing", status_code=404
            ),
            "http://localhost/d1": _make_response(
                "http://localhost/d1", "<html><body>leaf</body></html>"
            ),
        }

        def get_handler(url, kwargs, sess):
            if url == "http://localhost/err":
                raise requests.RequestException("network timeout")
            return pages[url]

        with tempfile.TemporaryDirectory() as tmp:
            seeds_file = Path(tmp) / "seeds.txt"
            crawled_file = Path(tmp) / "crawled.txt"
            forms_file = Path(tmp) / "forms.txt"
            seeds_file.write_text(
                "4\nhttp://localhost/err\nhttp://localhost/s1\nhttp://localhost/s2\n",
                encoding="utf-8",
            )

            session = _FakeSession(get_handler=get_handler)
            with patch.object(crawler, "create_session", return_value=session):
                crawler.crawl(
                    str(seeds_file), str(crawled_file), str(forms_file)
                )

            lines = crawled_file.read_text(encoding="utf-8").splitlines()
            self.assertEqual(
                lines,
                [
                    "http://localhost/s1",
                    "http://localhost/c1",
                    "http://localhost/s2",
                    "http://localhost/c1 http://localhost/c2 http://localhost/img.png",
                    "http://localhost/c1",
                    "http://localhost/d1",
                    "http://localhost/c2",
                    "http://localhost/notfound",
                ],
            )
            self.assertEqual(forms_file.read_text(encoding="utf-8"), "")

    def test_crawl_deduplicates_redirects_and_skips_off_domain_redirects(self):
        def get_handler(url, kwargs, sess):
            if url == "http://localhost/a":
                return _make_response(
                    "http://localhost/canon",
                    '<a href="/alias">alias</a><a href="/ext">ext</a>',
                )
            if url == "http://localhost/alias":
                return _make_response("http://localhost/canon", "<p>dup</p>")
            if url == "http://localhost/ext":
                return _make_response("https://outside.example/home", "<p>ext</p>")
            raise AssertionError(url)

        with tempfile.TemporaryDirectory() as tmp:
            seeds_file = Path(tmp) / "seeds.txt"
            crawled_file = Path(tmp) / "crawled.txt"
            forms_file = Path(tmp) / "forms.txt"
            seeds_file.write_text("5\nhttp://localhost/a\n", encoding="utf-8")

            session = _FakeSession(get_handler=get_handler)
            with patch.object(crawler, "create_session", return_value=session):
                crawler.crawl(
                    str(seeds_file), str(crawled_file), str(forms_file)
                )

            self.assertEqual(
                crawled_file.read_text(encoding="utf-8").splitlines(),
                [
                    "http://localhost/canon",
                    "http://localhost/alias http://localhost/ext",
                ],
            )


class TestFormsAndDomReflection(unittest.TestCase):
    def test_get_eligible_forms_filters_domain_denylist_and_post_auth_security(self):
        html = """
        <html><body>
          <form action=""></form>
          <form action="https://external.example/submit"></form>
          <form action="javascript:alert(1)"></form>
          <form action="/logout.php"></form>
          <form action="/setup.php"></form>
          <form action="/security.php"></form>
          <form action="/change-pass"><input type="password" name="pw"></form>
          <form action="/search?keep=1#frag"></form>
        </body></html>
        """
        soup = BeautifulSoup(html, "html.parser")
        forms_auth = crawler.get_eligible_forms(
            soup, "http://localhost/app/index.php", {"localhost"}, True
        )
        self.assertEqual(
            [action for _, action in forms_auth],
            [
                "http://localhost/app/index.php",
                "http://localhost/search?keep=1",
            ],
        )

        forms_unauth = crawler.get_eligible_forms(
            soup, "http://localhost/app/index.php", {"localhost"}, False
        )
        self.assertEqual(len(forms_unauth), 4)

    def test_extract_form_payload_controls_and_button_rules(self):
        html = """
        <form method="post">
          <input type="hidden" name="user_token" value="csrf123">
          <input name="default_type">
          <input type="search" name="q">
          <input type="email" name="mail">
          <input type="url" name="site">
          <textarea name="mtx"></textarea>
          <input type="text" name="disabled_txt" disabled>
          <input type="checkbox" name="agree" value="1">
          <input type="checkbox" name="opt_in" value="yes" checked>
          <input type="radio" name="dir" value="encode">
          <input type="radio" name="dir" value="decode" checked>
          <input type="radio" name="mode" value="fast">
          <input type="radio" name="mode" value="slow">
          <input type="reset" name="rst" value="Reset">
          <input type="button" name="btn" value="Click">
          <input type="submit" name="btnClear" value="Clear Guestbook">
          <button type="reset" name="btnRst">Reset</button>
          <button name="btnGo">Go</button>
          <input type="submit" name="Submit2" value="Second">
          <select name="level">
            <option value="low">Low</option>
            <option value="high" selected>High</option>
          </select>
          <select name="fallback">
            <option value="skip_me" disabled>Disabled</option>
            <option>first_text</option>
            <option>second_text</option>
          </select>
        </form>
        """
        soup = BeautifulSoup(html, "html.parser")
        probe = crawler.build_probe("deadbeef")
        payload = crawler.extract_form_payload(soup.find("form"), probe)
        self.assertEqual(
            payload,
            {
                "user_token": "csrf123",
                "default_type": probe,
                "q": probe,
                "mail": probe,
                "site": probe,
                "mtx": probe,
                "opt_in": "yes",
                "dir": "decode",
                "mode": "fast",
                "btnGo": "Go",
                "level": "high",
                "fallback": "first_text",
            },
        )

    def test_submit_form_get_strips_query_and_post_keeps_action(self):
        session = _FakeSession(
            get_handler=lambda url, kw, s: _make_response(url, "ok"),
            post_handler=lambda url, kw, s: _make_response(
                url, "err", status_code=500
            ),
        )
        get_res = crawler.submit_form(
            session,
            "GET",
            "http://localhost/xss?old=1",
            {"name": "p"},
            "http://localhost/xss",
        )
        self.assertIsNotNone(get_res)
        self.assertEqual(get_res[0], "http://localhost/xss")
        self.assertEqual(
            session.get_calls[0],
            (
                "http://localhost/xss",
                {
                    "params": {"name": "p"},
                    "headers": {"Referer": "http://localhost/xss"},
                    "timeout": 10,
                },
            ),
        )

        post_res = crawler.submit_form(
            session,
            "POST",
            "http://localhost/sqli?mode=1",
            {"id": "p"},
            "http://localhost/sqli",
        )
        self.assertIsNotNone(post_res)
        self.assertEqual(post_res[0], "http://localhost/sqli?mode=1")
        self.assertEqual(post_res[1].status_code, 500)

        err_session = _FakeSession(
            get_handler=lambda url, kw, s: (_ for _ in ()).throw(
                requests.RequestException("boom")
            )
        )
        self.assertIsNone(
            crawler.submit_form(
                err_session, "GET", "http://localhost/x", {}, "http://localhost/x"
            )
        )

    def test_has_unencoded_reflection_breakouts_and_inert_contexts(self):
        token = "a1b2c3d4"
        probe = crawler.build_probe(token)
        self.assertLessEqual(len(probe), 80)

        self.assertTrue(
            crawler.has_unencoded_reflection(f"<div>{probe}</div>", token)
        )
        self.assertTrue(
            crawler.has_unencoded_reflection(f'<input value="{probe}">', token)
        )
        self.assertTrue(
            crawler.has_unencoded_reflection(f"<input value='{probe}'>", token)
        )
        self.assertTrue(
            crawler.has_unencoded_reflection(
                f'<textarea name="x" {probe}></textarea>', token
            )
        )
        self.assertTrue(
            crawler.has_unencoded_reflection(
                f'<script>var x = "{probe}";</script>', token
            )
        )
        self.assertTrue(
            crawler.has_unencoded_reflection(f"<textarea>{probe}</textarea>", token)
        )

        self.assertFalse(
            crawler.has_unencoded_reflection(
                "<div>&lt;xss-a1b2c3d4&gt;</div>", token
            )
        )
        self.assertFalse(
            crawler.has_unencoded_reflection(
                '<input value="p&quot; data-xss-a1b2c3d4=1">',
                token,
            )
        )
        for inert in (
                f"<textarea><xss-{token}></textarea>",
                "<textarea>&lt;/textarea&gt;&lt;xss-a1b2c3d4&gt;</textarea>",
                f"<title>{probe}</title>",
                f"<style>{probe}</style>",
                f"<noscript>{probe}</noscript>",
                f"<iframe><xss-{token}></iframe>",
                f"<xmp><xss-{token}></xmp>",
                f"<noembed><xss-{token}></noembed>",
                f"<noframes><xss-{token}></noframes>",
                f"<!-- {probe} -->",
                "<div><xss-99999999></div>",
        ):
            with self.subTest(inert=inert):
                self.assertFalse(crawler.has_unencoded_reflection(inert, token))

    def test_post_submit_redirects_out_of_scope_or_to_auth_are_skipped(self):
        html = (
            '<form method="post" action="/off"><input name="q"></form>'
            '<form method="post" action="/expired"><input name="q"></form>'
            '<form method="post" action="/ok"><input name="q"></form>'
        )
        soup = BeautifulSoup(html, "html.parser")

        def post_handler(url, kw, sess):
            if url == "http://localhost/off":
                return _make_response("https://other.example/land", "<xss-0>")
            if url == "http://localhost/expired":
                return _make_response(
                    "http://localhost/login.php",
                    "login",
                    history=[_make_response("http://localhost/expired")],
                )
            return _make_response("http://localhost/ok", "ok")

        session = _FakeSession(post_handler=post_handler)
        results = crawler.inspect_and_submit_forms(
            session, soup, "http://localhost/page", {"localhost"}, True
        )
        self.assertEqual([r.action for r in results], ["http://localhost/ok"])

    def test_sensitive_form_prompting_url_only_post_auth_and_safe_defaults(self):
        html = (
            '<form method="post" action="/brute"><input type="password" name="pw"></form>'
            '<form method="post" action="/brute"><input type="password" name="pw2"></form>'
            '<form method="post" action="/security.php"><input type="text" name="sec"></form>'
            '<form method="post" action="/logout.php"><input type="text" name="x"></form>'
            '<form method="post" action="/setup.php"><input type="text" name="y"></form>'
        )
        soup = BeautifulSoup(html, "html.parser")

        def post_handler(url, kw, sess):
            return _make_response(url, "submitted")

        # "y" on /brute (cached for second /brute form), "" (skip) on /security.php,
        # "a" (allow all) on /logout.php -> submits /brute (x2), /logout.php, /setup.php.
        session = _FakeSession(post_handler=post_handler)
        state = crawler.SensitivePromptState()
        with (
            patch("builtins.input", side_effect=["invalid", "y", "", "a"]) as mock_input,
            patch("builtins.print") as mock_print,
        ):
            results = crawler.inspect_and_submit_forms(
                session, soup, "http://localhost/page", {"localhost"}, True, prompt_state=state
            )

        self.assertEqual(
            [r.action for r in results],
            [
                "http://localhost/brute",
                "http://localhost/brute",
                "http://localhost/logout.php",
                "http://localhost/setup.php",
            ],
        )
        self.assertEqual(mock_input.call_count, 4)

        printed = "\n".join(" ".join(str(a) for a in call.args) for call in mock_print.call_args_list)
        self.assertIn("http://localhost/brute", printed)
        self.assertNotIn("POST", printed)
        self.assertNotIn("pw", printed)

        # EOFError safely skips all remaining sensitive forms.
        eof_session = _FakeSession(post_handler=post_handler)
        eof_state = crawler.SensitivePromptState()
        with (
            patch("builtins.input", side_effect=EOFError),
            patch("builtins.print"),
        ):
            eof_results = crawler.inspect_and_submit_forms(
                eof_session, soup, "http://localhost/page", {"localhost"}, True, prompt_state=eof_state
            )
        self.assertEqual(eof_results, [])
        self.assertEqual(eof_state.mode, "skip_all")

        # KeyboardInterrupt propagates during sensitive URL prompt.
        with (
            patch("builtins.input", side_effect=KeyboardInterrupt),
            patch("builtins.print"),
            self.assertRaises(KeyboardInterrupt),
        ):
            crawler._prompt_sensitive_url("http://localhost/security.php")

    def test_crawl_prompts_denylisted_url_post_auth(self):
        calls = 0

        def get_handler(url, kwargs, sess):
            nonlocal calls
            calls += 1
            if url == "http://localhost/gate":
                if sess.cookies.get("PHPSESSID") == "good":
                    return _make_response("http://localhost/gate", "<html>ok</html>")
                return _make_response("http://localhost/gate", status_code=401)
            if url == "http://localhost/setup.php":
                return _make_response("http://localhost/setup.php", "<html>setup</html>")
            raise AssertionError(url)

        with tempfile.TemporaryDirectory() as tmp:
            seeds_file = Path(tmp) / "seeds.txt"
            crawled_file = Path(tmp) / "crawled.txt"
            forms_file = Path(tmp) / "forms.txt"
            seeds_file.write_text(
                "5\nhttp://localhost/gate\nhttp://localhost/setup.php\n",
                encoding="utf-8",
            )
            session = _FakeSession(get_handler=get_handler)
            with (
                patch.object(crawler, "create_session", return_value=session),
                patch("builtins.input", side_effect=["1", "PHPSESSID=good", "y"]),
                patch("builtins.print"),
            ):
                crawler.crawl(
                    str(seeds_file), str(crawled_file), str(forms_file)
                )

            crawled_text = crawled_file.read_text(encoding="utf-8")
            self.assertIn("http://localhost/gate", crawled_text)
            self.assertIn("http://localhost/setup.php", crawled_text)

    def test_crawl_writes_forms_txt_with_multi_form_separator_and_verdicts(self):
        vuln_page = (
            "<html><body>"
            '<form method="get" action="/xss_r"><input type="text" name="name"></form>'
            "</body></html>"
        )
        multi_safe_page = (
            "<html><body>"
            '<form method="get" action="/multi"><input type="text" name="q"></form>'
            '<form method="post" action="/multi/post"><input type="text" name="msg"></form>'
            "</body></html>"
        )

        def get_handler(url, kwargs, sess):
            if "params" in kwargs:
                if url == "http://localhost/xss_r":
                    return _make_response(
                        url, f"Hello {kwargs['params']['name']}"
                    )
                return _make_response(url, "Safe encoded output")
            if url == "http://localhost/xss_r":
                return _make_response(
                    url, vuln_page + '<a href="/multi">multi</a>'
                )
            if url == "http://localhost/multi":
                return _make_response(url, multi_safe_page)
            raise AssertionError(url)

        def post_handler(url, kwargs, sess):
            return _make_response(
                url, "DB error for input: escaped", status_code=500
            )

        with tempfile.TemporaryDirectory() as tmp:
            seeds_file = Path(tmp) / "seeds.txt"
            crawled_file = Path(tmp) / "crawled.txt"
            forms_file = Path(tmp) / "forms.txt"
            seeds_file.write_text(
                "5\nhttp://localhost/xss_r\n", encoding="utf-8"
            )

            session = _FakeSession(
                get_handler=get_handler, post_handler=post_handler
            )
            with patch.object(crawler, "create_session", return_value=session):
                crawler.crawl(
                    str(seeds_file), str(crawled_file), str(forms_file)
                )

            forms_output = forms_file.read_text(encoding="utf-8")
            sep = crawler.FORMS_ENTRY_SEPARATOR
            self.assertIn(
                f"{sep}\nhttp://localhost/xss_r\n{crawler.VULNERABLE_VERDICT}\n"
                "--- Form 1/1 (GET http://localhost/xss_r) ---\n",
                forms_output,
            )
            self.assertIn(
                f"{sep}\nhttp://localhost/multi\n{crawler.SAFE_VERDICT}\n"
                "--- Form 1/2 (GET http://localhost/multi) ---\n"
                "Safe encoded output\n"
                "--- Form 2/2 (POST http://localhost/multi/post) ---\n"
                "DB error for input: escaped\n",
                forms_output,
            )

    def test_stale_stored_xss_token_does_not_trigger_false_positive(self):
        stored_page = (
            "<html><body>"
            "<div><xss-old11111></div>"
            '<form method="post" action="/xss_s"><input type="text" name="mtx"></form>'
            "</body></html>"
        )

        def get_handler(url, kwargs, sess):
            return _make_response(url, stored_page)

        def post_handler(url, kwargs, sess):
            return _make_response(
                url,
                "<div><xss-old11111></div><div>encoded &lt;entry&gt;</div>",
            )

        with tempfile.TemporaryDirectory() as tmp:
            seeds_file = Path(tmp) / "seeds.txt"
            crawled_file = Path(tmp) / "crawled.txt"
            forms_file = Path(tmp) / "forms.txt"
            seeds_file.write_text("5\nhttp://localhost/xss_s\n", encoding="utf-8")

            session = _FakeSession(
                get_handler=get_handler, post_handler=post_handler
            )
            with patch.object(crawler, "create_session", return_value=session):
                crawler.crawl(
                    str(seeds_file), str(crawled_file), str(forms_file)
                )

            forms_output = forms_file.read_text(encoding="utf-8")
            self.assertIn(crawler.SAFE_VERDICT, forms_output)
            self.assertNotIn(crawler.VULNERABLE_VERDICT, forms_output)


class TestLogging(unittest.TestCase):
    def test_configure_logging_uses_stderr_compact_format_without_duplicates(self):
        original_handlers = list(crawler.logger.handlers)
        original_level = crawler.logger.level
        try:
            crawler.logger.handlers = [logging.NullHandler()]
            with patch("sys.stderr", new=io.StringIO()) as fake_stderr:
                crawler.configure_logging()
                crawler.configure_logging()
                stream_handlers = [
                    h
                    for h in crawler.logger.handlers
                    if isinstance(h, logging.StreamHandler)
                ]
                self.assertEqual(len(stream_handlers), 1)
                self.assertEqual(crawler.logger.level, logging.INFO)
                crawler.logger.info("hello world")
                self.assertEqual(fake_stderr.getvalue(), "[INFO] hello world\n")
        finally:
            crawler.logger.handlers = original_handlers
            crawler.logger.setLevel(original_level)

    def test_configure_logging_reads_log_level_env_var(self):
        original_handlers = list(crawler.logger.handlers)
        original_level = crawler.logger.level
        try:
            crawler.logger.handlers = [logging.NullHandler()]
            with (
                patch.dict(os.environ, {"LOG_LEVEL": "debug"}),
                patch("sys.stderr", new=io.StringIO()) as fake_stderr,
            ):
                crawler.configure_logging()
                self.assertEqual(crawler.logger.level, logging.DEBUG)
                crawler.logger.debug("trace detail")
                self.assertEqual(
                    fake_stderr.getvalue(), "[DEBUG] trace detail\n"
                )

            crawler.logger.handlers = [logging.NullHandler()]
            with (
                patch.dict(os.environ, {"LOG_LEVEL": "invalid"}),
                patch("sys.stderr", new=io.StringIO()) as fake_stderr,
            ):
                crawler.configure_logging()
                self.assertEqual(crawler.logger.level, logging.INFO)
                self.assertIn(
                    "[WARNING] Unknown LOG_LEVEL 'INVALID'; defaulting to INFO",
                    fake_stderr.getvalue(),
                )
        finally:
            crawler.logger.handlers = original_handlers
            crawler.logger.setLevel(original_level)

    def test_crawl_emits_info_summary_and_verdict_logs(self):
        page_html = (
            "<html><body>"
            '<a href="/next">next</a>'
            '<form method="get" action="/xss_r"><input type="text" name="name"></form>'
            "</body></html>"
        )

        def get_handler(url, kwargs, sess):
            if "params" in kwargs:
                return _make_response(url, f"Hi {kwargs['params']['name']}")
            if url == "http://localhost/xss_r":
                return _make_response(url, page_html)
            return _make_response(url, "<html><body>leaf</body></html>")

        with tempfile.TemporaryDirectory() as tmp:
            seeds_file = Path(tmp) / "seeds.txt"
            crawled_file = Path(tmp) / "crawled.txt"
            forms_file = Path(tmp) / "forms.txt"
            seeds_file.write_text("5\nhttp://localhost/xss_r\n", encoding="utf-8")

            session = _FakeSession(get_handler=get_handler)
            with (
                patch.object(crawler, "create_session", return_value=session),
                self.assertLogs(crawler.logger, level="INFO") as logs,
            ):
                crawler.crawl(
                    str(seeds_file), str(crawled_file), str(forms_file)
                )

        joined = "\n".join(logs.output)
        self.assertIn("Starting crawl: max_pages=5, seeds=1, domains=localhost", joined)
        self.assertIn("[1/5] Crawled http://localhost/xss_r (1 links)", joined)
        self.assertIn("Testing 1 eligible form(s) on http://localhost/xss_r", joined)
        self.assertIn("Form GET http://localhost/xss_r -> HTTP 200 (REFLECTED XSS)", joined)
        self.assertIn(
            "Crawl finished: 2 page(s) crawled, 1 form(s) tested, 1 vulnerable URL(s)",
            joined,
        )

    def test_auth_logging_includes_reason_and_redacts_cookie_values(self):
        secret_value = "super_secret_session_token_999"
        calls = 0

        def get_handler(url, kwargs, sess):
            nonlocal calls
            calls += 1
            if calls == 1:
                return _make_response(
                    "http://localhost/login.php",
                    history=[_make_response("http://localhost/priv")],
                )
            return _make_response("http://localhost/priv", "<html>ok</html>")

        with tempfile.TemporaryDirectory() as tmp:
            seeds_file = Path(tmp) / "seeds.txt"
            crawled_file = Path(tmp) / "crawled.txt"
            forms_file = Path(tmp) / "forms.txt"
            seeds_file.write_text("5\nhttp://localhost/priv\n", encoding="utf-8")

            session = _FakeSession(get_handler=get_handler)
            with (
                patch.object(crawler, "create_session", return_value=session),
                patch(
                    "builtins.input",
                    side_effect=["1", f"PHPSESSID={secret_value}; security=low"],
                ),
                patch("builtins.print"),
                self.assertLogs(crawler.logger, level="INFO") as logs,
            ):
                crawler.crawl(
                    str(seeds_file), str(crawled_file), str(forms_file)
                )

        joined = "\n".join(logs.output)
        self.assertIn("Auth required for http://localhost/priv (redirect to login/signin URL", joined)
        self.assertIn("Loaded 2 cookie(s) for domain localhost.local", joined)
        self.assertNotIn(secret_value, joined)

    def test_request_failures_and_skipped_auth_emit_warning_logs(self):
        def get_handler(url, kwargs, sess):
            if url == "http://localhost/fail":
                raise requests.RequestException("timed out")
            return _make_response("http://localhost/locked", status_code=401)

        with tempfile.TemporaryDirectory() as tmp:
            seeds_file = Path(tmp) / "seeds.txt"
            crawled_file = Path(tmp) / "crawled.txt"
            forms_file = Path(tmp) / "forms.txt"
            seeds_file.write_text(
                "5\nhttp://localhost/fail\nhttp://localhost/locked\n",
                encoding="utf-8",
            )

            session = _FakeSession(get_handler=get_handler)
            with (
                patch.object(crawler, "create_session", return_value=session),
                patch("builtins.input", side_effect=[""]),
                patch("builtins.print"),
                self.assertLogs(crawler.logger, level="WARNING") as logs,
            ):
                crawler.crawl(
                    str(seeds_file), str(crawled_file), str(forms_file)
                )

        joined = "\n".join(logs.output)
        self.assertIn("Request failed for http://localhost/fail: timed out", joined)
        self.assertIn("Authentication skipped for http://localhost/locked", joined)


if __name__ == "__main__":
    unittest.main()
