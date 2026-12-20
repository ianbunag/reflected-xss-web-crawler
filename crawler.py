from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import logging
import os
import sys
from urllib.parse import urldefrag, urljoin, urlparse
import uuid

from bs4 import BeautifulSoup, Comment, Tag
import requests

USER_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)
DENYLIST_PATH_TOKENS = ("logout", "signout", "setup")
AUTH_FORM_SKIP_PATH_TOKENS = ("security", "logout", "signout", "setup")
ALLOWED_SCHEMES = frozenset({"http", "https"})
FORM_CONTROL_TAGS = ("input", "select", "textarea", "button")
INERT_HTML_TAGS = frozenset(
    {
        "textarea",
        "title",
        "style",
        "noscript",
        "iframe",
        "xmp",
        "noembed",
        "noframes",
    }
)
TEXT_INPUT_TYPES = frozenset({"", "text", "search", "email", "url"})
REQUEST_TIMEOUT_SECONDS = 10
CRAWLED_OUTPUT_PATH = "crawled.txt"
FORMS_OUTPUT_PATH = "forms.txt"
FORMS_ENTRY_SEPARATOR = "=" * 80
VULNERABLE_VERDICT = "The above URL has reflected XSS vulnerability"
SAFE_VERDICT = "The above URL has no reflected XSS vulnerability"
LOG_LEVELS = {
    "DEBUG": logging.DEBUG,
    "INFO": logging.INFO,
    "WARNING": logging.WARNING,
    "ERROR": logging.ERROR,
}

logger = logging.getLogger(__name__)
logger.addHandler(logging.NullHandler())
BROWSER_CHOICES = {
    "1": "chrome",
    "chrome": "chrome",
    "2": "firefox",
    "firefox": "firefox",
    "3": "other",
    "other": "other",
}
BROWSER_COOKIE_STEPS = {
    "chrome": (
        "1. Open {url} in Chrome and log in, then complete any post-login setup (e.g., set DVWA security level to low).",
        "2. Open DevTools (Cmd+Option+I on macOS / Ctrl+Shift+I on Linux/Windows) -> Network tab.",
        "3. Reload or click an authenticated request to this host.",
        "4. Under Headers -> Request Headers, copy the full 'Cookie' value.",
    ),
    "firefox": (
        "1. Open {url} in Firefox and log in, then complete any post-login setup (e.g., set DVWA security level to low).",
        "2. Open DevTools (Cmd+Option+I on macOS / Ctrl+Shift+I on Linux/Windows) -> Network tab.",
        "3. Reload or click an authenticated request to this host.",
        "4. Under Headers -> Request Headers, toggle 'Raw' if truncated and copy the 'Cookie' value.",
    ),
    "other": (
        "1. Open {url} in your browser and log in, then complete any post-login setup (e.g., set DVWA security level to low).",
        "2. Open Developer Tools -> Network tab.",
        "3. Reload or select an authenticated request to this host.",
        "4. Inspect Request Headers and copy the full 'Cookie' value.",
    ),
}


@dataclass(frozen=True)
class FormSubmissionResult:
    method: str
    action: str
    response_text: str
    is_reflected: bool


@dataclass
class SensitivePromptState:
    mode: str = "ask"  # "ask", "allow_all", or "skip_all"
    decisions: dict[str, bool] = field(default_factory=dict)


def main(argv: list[str] | None = None) -> int:
    configure_logging()
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("Usage: python crawler.py <input_file>", file=sys.stderr)
        return 1

    try:
        crawl(args[0])
    except KeyboardInterrupt:
        print(file=sys.stderr)
        logger.info("Crawl interrupted by user; exiting.")
        return 130
    except (OSError, ValueError) as exc:
        logger.error("Failed to run crawler: %s", exc)
        return 1
    return 0


def configure_logging(level: int | None = None) -> None:
    if not any(
            isinstance(handler, logging.StreamHandler)
            for handler in logger.handlers
    ):
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("[%(levelname)s] %(message)s"))
        logger.addHandler(handler)

    if level is not None:
        logger.setLevel(level)
        return

    raw_level = os.environ.get("LOG_LEVEL", "INFO").strip().upper()
    resolved = LOG_LEVELS.get(raw_level)
    if resolved is None:
        logger.setLevel(logging.INFO)
        logger.warning(
            "Unknown LOG_LEVEL %r; defaulting to INFO", raw_level
        )
        return

    logger.setLevel(resolved)


def crawl(
        input_path: str,
        crawled_output_path: str = CRAWLED_OUTPUT_PATH,
        forms_output_path: str = FORMS_OUTPUT_PATH,
) -> None:
    max_pages, seeds, allowed_domains = parse_input_file(input_path)
    logger.info(
        "Starting crawl: max_pages=%d, seeds=%d, domains=%s",
        max_pages,
        len(seeds),
        ", ".join(sorted(allowed_domains)),
    )
    queue: deque[str] = deque()
    seen: set[str] = set()
    for seed in seeds:
        queue.append(seed)
        seen.add(seed)

    crawled_urls: set[str] = set()
    pages_crawled = 0
    forms_tested = 0
    vulnerable_urls = 0
    has_authenticated = False
    auth_declined = False
    prompt_state = SensitivePromptState()
    session = create_session()

    with (
        open(crawled_output_path, "w", encoding="utf-8", errors="replace") as crawled_file,
        open(forms_output_path, "w", encoding="utf-8", errors="replace") as forms_file,
    ):
        while queue and pages_crawled < max_pages:
            url = queue.popleft()
            if is_denylisted(url) and (
                    not has_authenticated
                    or not _should_probe_sensitive_url(url, prompt_state)
            ):
                logger.debug("Skipping denylisted URL: %s", url)
                continue

            response, has_authenticated, auth_declined = _fetch_with_auth(
                session,
                url,
                has_authenticated,
                allowed_domains=allowed_domains,
                auth_declined=auth_declined,
            )
            if response is None:
                continue

            final_url = urldefrag(response.url).url
            if not _has_allowed_domain(final_url, allowed_domains):
                logger.debug(
                    "Skipping out-of-scope final URL: %s",
                    final_url,
                )
                continue
            if is_denylisted(final_url) and (
                    not has_authenticated
                    or not _should_probe_sensitive_url(final_url, prompt_state)
            ):
                logger.debug(
                    "Skipping denylisted final URL: %s",
                    final_url,
                )
                continue

            seen.add(final_url)
            if final_url in crawled_urls:
                logger.debug("Skipping already crawled URL: %s", final_url)
                continue

            if not _is_html_200(response):
                logger.debug(
                    "Skipping non-HTML or non-200 response (%d) for %s",
                    response.status_code,
                    final_url,
                )
                continue

            crawled_urls.add(final_url)
            pages_crawled += 1

            soup = BeautifulSoup(response.text, "html.parser")
            links = extract_valid_links(soup, final_url, allowed_domains)
            crawled_file.write(f"{final_url}\n{' '.join(links)}\n")
            logger.info(
                "[%d/%d] Crawled %s (%d links)",
                pages_crawled,
                max_pages,
                final_url,
                len(links),
            )

            for link in links:
                if link not in seen:
                    seen.add(link)
                    queue.append(link)

            form_results = inspect_and_submit_forms(
                session,
                soup,
                final_url,
                allowed_domains,
                has_authenticated,
                prompt_state=prompt_state,
            )
            if form_results:
                forms_tested += len(form_results)
                if any(result.is_reflected for result in form_results):
                    vulnerable_urls += 1
                _write_forms_entry(forms_file, final_url, form_results)

    logger.info(
        "Crawl finished: %d page(s) crawled, %d form(s) tested, %d vulnerable URL(s)",
        pages_crawled,
        forms_tested,
        vulnerable_urls,
    )


def parse_input_file(input_path: str) -> tuple[int, list[str], set[str]]:
    with open(input_path, encoding="utf-8") as handle:
        raw_lines = handle.read().splitlines()

    if not raw_lines:
        raise ValueError("Input file is empty.")

    try:
        max_pages = int(raw_lines[0].strip())
    except ValueError as exc:
        raise ValueError("First line must be an integer max_pages.") from exc

    if max_pages < 0:
        raise ValueError("max_pages must be non-negative.")

    raw_seeds: list[str] = []
    for line in raw_lines[1:]:
        stripped = line.strip()
        if not stripped:
            continue
        normalized = urldefrag(stripped).url
        parsed = urlparse(normalized)
        if parsed.scheme not in ALLOWED_SCHEMES or not parsed.netloc:
            raise ValueError(f"Invalid seed URL: {stripped}")
        raw_seeds.append(normalized)

    seeds = list(dict.fromkeys(raw_seeds))
    if not seeds:
        raise ValueError("Input file must contain at least one seed URL.")

    allowed_domains = {urlparse(seed).netloc.lower() for seed in seeds}
    return max_pages, seeds, allowed_domains


def create_session() -> requests.Session:
    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT})
    return session


def should_prompt_auth(
        response: requests.Response, has_authenticated: bool
) -> bool:
    return _auth_trigger_reason(response, has_authenticated) is not None


def load_cookie_header(
        session: requests.Session, raw_cookie: str, target_url: str
) -> bool:
    cleaned = raw_cookie.strip()
    if cleaned.lower().startswith("cookie:"):
        cleaned = cleaned[len("cookie:"):].strip()
    if not cleaned:
        return False

    parsed_pairs: list[tuple[str, str]] = []
    for pair in cleaned.split(";"):
        segment = pair.strip()
        if "=" not in segment:
            continue
        name, value = segment.split("=", 1)
        name = name.strip()
        value = value.strip()
        if name:
            parsed_pairs.append((name, value))

    if not parsed_pairs:
        return False

    hostname = urlparse(target_url).hostname
    cookie_domain = _effective_cookie_domain(hostname)
    if hostname and cookie_domain:
        _clear_host_cookies(session, hostname.lower(), cookie_domain)

    for name, value in parsed_pairs:
        if cookie_domain:
            session.cookies.set(name, value, domain=cookie_domain)
        else:
            session.cookies.set(name, value)

    logger.info(
        "Loaded %d cookie(s) for domain %s",
        len(parsed_pairs),
        cookie_domain or "<host>",
    )
    return True


def extract_valid_links(
        soup: BeautifulSoup, base_url: str, allowed_domains: set[str]
) -> list[str]:
    links: list[str] = []
    for tag in soup.find_all("a", href=True):
        raw_href = tag.get("href")
        if not isinstance(raw_href, str):
            continue
        href = raw_href.strip()
        if not href or any(ch.isspace() for ch in href):
            continue

        resolved = urldefrag(urljoin(base_url, href)).url
        if any(ch.isspace() for ch in resolved):
            continue
        parsed = urlparse(resolved)
        if parsed.scheme not in ALLOWED_SCHEMES:
            continue
        if parsed.netloc.lower() not in allowed_domains:
            continue
        if is_denylisted(resolved):
            continue
        links.append(resolved)

    return list(dict.fromkeys(links))


def inspect_and_submit_forms(
        session: requests.Session,
        soup: BeautifulSoup,
        final_url: str,
        allowed_domains: set[str],
        has_authenticated: bool,
        prompt_state: SensitivePromptState | None = None,
) -> list[FormSubmissionResult]:
    classified_forms = _classify_forms(
        soup, final_url, allowed_domains, has_authenticated
    )
    eligible_forms: list[tuple[Tag, str]] = []
    for form, action, is_sensitive in classified_forms:
        if is_sensitive:
            if (
                    not has_authenticated
                    or prompt_state is None
                    or not _should_probe_sensitive_url(action, prompt_state)
            ):
                logger.debug("Skipping sensitive form action: %s", action)
                continue
        eligible_forms.append((form, action))

    if eligible_forms:
        logger.info(
            "Testing %d eligible form(s) on %s",
            len(eligible_forms),
            final_url,
        )

    results: list[FormSubmissionResult] = []
    for form, action in eligible_forms:
        method = _normalize_form_method(form)
        token = uuid.uuid4().hex[:8]
        probe = build_probe(token)
        payload = extract_form_payload(form, probe)

        submitted = submit_form(session, method, action, payload, final_url)
        if submitted is None:
            continue
        submitted_action, response = submitted

        final_submit_url = urldefrag(response.url).url
        if not _has_allowed_domain(final_submit_url, allowed_domains):
            logger.warning(
                "Skipping form result for %s: redirected out of scope to %s",
                submitted_action,
                final_submit_url,
            )
            continue

        submit_auth_reason = _auth_trigger_reason(response, True)
        if submit_auth_reason is not None:
            logger.warning(
                "Skipping form result for %s: %s at %s",
                submitted_action,
                submit_auth_reason,
                final_submit_url,
            )
            continue

        reflected = has_unencoded_reflection(response.text, token)
        logger.info(
            "Form %s %s -> HTTP %d (%s)",
            method,
            submitted_action,
            response.status_code,
            "REFLECTED XSS" if reflected else "no reflection",
        )
        results.append(
            FormSubmissionResult(
                method=method,
                action=submitted_action,
                response_text=response.text,
                is_reflected=reflected,
            )
        )
    return results


def get_eligible_forms(
        soup: BeautifulSoup,
        final_url: str,
        allowed_domains: set[str],
        has_authenticated: bool,
) -> list[tuple[Tag, str]]:
    return [
        (form, action)
        for form, action, is_sensitive in _classify_forms(
            soup, final_url, allowed_domains, has_authenticated
        )
        if not is_sensitive
    ]


def build_probe(token: str) -> str:
    return (
        f'p" data-xss-{token}=1 '
        f"' data-xss-{token}=1></script></textarea><xss-{token}>"
    )


def extract_form_payload(form: Tag, probe: str) -> dict[str, str]:
    data: dict[str, str] = {}
    submit_added = False

    for control in form.find_all(FORM_CONTROL_TAGS):
        if control.has_attr("disabled"):
            continue
        raw_name = control.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            continue
        name = raw_name.strip()
        tag_name = control.name.lower()

        if tag_name == "textarea":
            data[name] = probe
            continue

        if tag_name == "select":
            selected = _select_option_value(control)
            if selected is not None:
                data[name] = selected
            continue

        if tag_name == "button":
            btn_type = _normalized_attr(control, "type")
            if btn_type in ("", "submit") and not submit_added:
                val = (
                    control.get("value")
                    if control.has_attr("value")
                    else control.get_text(strip=True)
                )
                val_str = val if isinstance(val, str) else ""
                if not _is_destructive_submit(
                        name, val_str, control.get_text(" ", strip=True)
                ):
                    data[name] = val_str
                    submit_added = True
            continue

        if tag_name == "input":
            input_type = _normalized_attr(control, "type")
            if input_type == "hidden":
                raw_val = control.get("value", "")
                data[name] = raw_val if isinstance(raw_val, str) else ""
            elif input_type == "submit":
                if not submit_added:
                    raw_val = control.get("value", "")
                    val_str = raw_val if isinstance(raw_val, str) else ""
                    if not _is_destructive_submit(name, val_str, ""):
                        data[name] = val_str
                        submit_added = True
            elif input_type == "checkbox":
                if control.has_attr("checked"):
                    raw_val = control.get("value")
                    data[name] = raw_val if isinstance(raw_val, str) else "on"
            elif input_type == "radio":
                raw_val = control.get("value")
                val_str = raw_val if isinstance(raw_val, str) else "on"
                if control.has_attr("checked") or name not in data:
                    data[name] = val_str
            elif input_type in TEXT_INPUT_TYPES:
                data[name] = probe

    return data


def submit_form(
        session: requests.Session,
        method: str,
        action: str,
        data: dict[str, str],
        referer: str,
) -> tuple[str, requests.Response] | None:
    submit_action = (
        urlparse(action)._replace(query="").geturl()
        if method == "GET"
        else action
    )
    headers = {"Referer": referer}

    try:
        if method == "POST":
            response = session.post(
                submit_action,
                data=data,
                headers=headers,
                timeout=REQUEST_TIMEOUT_SECONDS,
            )
        else:
            response = session.get(
                submit_action,
                params=data,
                headers=headers,
                timeout=REQUEST_TIMEOUT_SECONDS,
            )
    except requests.RequestException as exc:
        logger.warning("Form submission failed for %s: %s", submit_action, exc)
        return None

    return submit_action, response


def has_unencoded_reflection(html_text: str, token: str) -> bool:
    soup = BeautifulSoup(html_text, "html.parser")
    probe_tag_name = f"xss-{token}"
    probe_attr_name = f"data-xss-{token}"

    for tag in soup.find_all(True):
        if _is_inside_inert_context(tag):
            continue
        if tag.name == probe_tag_name or probe_attr_name in tag.attrs:
            return True

    return False


def is_denylisted(url: str) -> bool:
    return _path_matches_tokens(urlparse(url).path, DENYLIST_PATH_TOKENS)


def _fetch_with_auth(
        session: requests.Session,
        url: str,
        has_authenticated: bool,
        allowed_domains: set[str] | None = None,
        auth_declined: bool = False,
) -> tuple[requests.Response | None, bool, bool]:
    try:
        response = session.get(url, timeout=REQUEST_TIMEOUT_SECONDS)
    except requests.RequestException as exc:
        logger.warning("Request failed for %s: %s", url, exc)
        return None, has_authenticated, auth_declined

    if allowed_domains is not None and not _has_allowed_domain(
            response.url, allowed_domains
    ):
        return response, has_authenticated, auth_declined

    reason = _auth_trigger_reason(response, has_authenticated)
    if reason is None:
        return response, has_authenticated, auth_declined

    if auth_declined:
        logger.debug(
            "Skipping auth prompt for %s (%s); auth previously skipped",
            url,
            reason,
        )
        return response, has_authenticated, True

    logger.info(
        "Auth required for %s (%s at %s)",
        url,
        reason,
        response.url,
    )
    if not _prompt_and_load_cookies(session, response.url):
        logger.warning(
            "Authentication skipped for %s; continuing unauthenticated", url
        )
        return response, has_authenticated, True

    try:
        retry_response = session.get(url, timeout=REQUEST_TIMEOUT_SECONDS)
    except requests.RequestException as exc:
        logger.warning("Auth retry failed for %s: %s", url, exc)
        return None, has_authenticated, False

    if allowed_domains is not None and not _has_allowed_domain(
            retry_response.url, allowed_domains
    ):
        return retry_response, has_authenticated, False

    retry_reason = _auth_trigger_reason(retry_response, True)
    if retry_reason is not None:
        logger.warning(
            "Authentication retry for %s still triggered auth (%s at %s)",
            url,
            retry_reason,
            retry_response.url,
        )
        return retry_response, has_authenticated, False

    return retry_response, True, False


def _classify_forms(
        soup: BeautifulSoup,
        final_url: str,
        allowed_domains: set[str],
        has_authenticated: bool,
) -> list[tuple[Tag, str, bool]]:
    classified: list[tuple[Tag, str, bool]] = []
    for form in soup.find_all("form"):
        raw_action = form.get("action")
        action_input = raw_action.strip() if isinstance(raw_action, str) else ""
        action = urldefrag(urljoin(final_url, action_input)).url
        parsed = urlparse(action)

        if parsed.scheme not in ALLOWED_SCHEMES:
            continue
        if parsed.netloc.lower() not in allowed_domains:
            continue

        is_sensitive_path = is_denylisted(action) or _path_matches_tokens(
            parsed.path, AUTH_FORM_SKIP_PATH_TOKENS
        )
        if not has_authenticated:
            if is_denylisted(action):
                continue
            classified.append((form, action, False))
            continue

        is_sensitive = _form_has_password_input(form) or is_sensitive_path
        classified.append((form, action, is_sensitive))

    return classified


def _should_probe_sensitive_url(
        url: str, prompt_state: SensitivePromptState
) -> bool:
    if prompt_state.mode == "allow_all":
        return True
    if prompt_state.mode == "skip_all":
        return False
    if url in prompt_state.decisions:
        return prompt_state.decisions[url]

    decision = _prompt_sensitive_url(url)
    if decision == "allow_all":
        prompt_state.mode = "allow_all"
        return True
    if decision == "skip_all":
        prompt_state.mode = "skip_all"
        return False

    allowed = decision == "allow_one"
    prompt_state.decisions[url] = allowed
    return allowed


def _prompt_sensitive_url(url: str) -> str:
    print(f"\n[prompt] Sensitive URL: {url}")
    while True:
        try:
            choice = input(
                "Probe this URL? [y] Yes / [n] No (default) / "
                "[a] Yes to all / [s] No to all: "
            )
        except EOFError:
            print()
            return "skip_all"

        normalized = choice.strip().lower()
        if not normalized or normalized in ("n", "no"):
            return "skip_one"
        if normalized in ("y", "yes"):
            return "allow_one"
        if normalized in ("a", "all"):
            return "allow_all"
        if normalized in ("s", "skip"):
            return "skip_all"
        print("Invalid selection. Enter y, n, a, s, or leave blank to skip.")


def _auth_trigger_reason(
        response: requests.Response, has_authenticated: bool
) -> str | None:
    if response.status_code in (401, 403):
        return f"HTTP {response.status_code}"

    final_lower = response.url.lower()
    if len(response.history) > 0 and (
            "login" in final_lower or "signin" in final_lower
    ):
        return "redirect to login/signin URL"

    if (
            not has_authenticated
            and _is_html_content(response)
            and _has_password_form(response.text)
    ):
        return "pre-auth password form"

    return None


def _prompt_and_load_cookies(
        session: requests.Session, target_url: str
) -> bool:
    print(f"\n[auth] Authentication required at: {target_url}")
    browser = _prompt_browser_choice()
    if browser is None:
        return False

    print()
    for step in BROWSER_COOKIE_STEPS[browser]:
        print(step.format(url=target_url))

    try:
        raw_cookie = input("\nPaste Cookie header (leave blank to skip): ")
    except EOFError:
        print()
        return False

    return load_cookie_header(session, raw_cookie, target_url)


def _prompt_browser_choice() -> str | None:
    print("Which browser are you using to extract the cookie?")
    print("  1) Chrome")
    print("  2) Firefox")
    print("  3) Other")

    while True:
        try:
            choice = input("Select browser [1-3] (leave blank to skip): ")
        except EOFError:
            print()
            return None

        normalized = choice.strip().lower()
        if not normalized:
            return None
        if normalized in BROWSER_CHOICES:
            return BROWSER_CHOICES[normalized]
        print("Invalid selection. Enter 1, 2, 3, or leave blank to skip.")


def _write_forms_entry(
        forms_file, final_url: str, results: list[FormSubmissionResult]
) -> None:
    verdict = (
        VULNERABLE_VERDICT
        if any(result.is_reflected for result in results)
        else SAFE_VERDICT
    )
    forms_file.write(f"{FORMS_ENTRY_SEPARATOR}\n")
    forms_file.write(f"{final_url}\n")
    forms_file.write(f"{verdict}\n")

    total = len(results)
    for idx, result in enumerate(results, start=1):
        forms_file.write(
            f"--- Form {idx}/{total} ({result.method} {result.action}) ---\n"
        )
        forms_file.write(result.response_text)
        if result.response_text and not result.response_text.endswith("\n"):
            forms_file.write("\n")


def _is_html_200(response: requests.Response) -> bool:
    return response.status_code == 200 and _is_html_content(response)


def _is_html_content(response: requests.Response) -> bool:
    content_type = response.headers.get("Content-Type", "").lower()
    return "text/html" in content_type


def _has_password_form(html_text: str) -> bool:
    soup = BeautifulSoup(html_text, "html.parser")
    return any(_form_has_password_input(form) for form in soup.find_all("form"))


def _form_has_password_input(form: Tag) -> bool:
    return any(
        _normalized_attr(field, "type") == "password"
        for field in form.find_all("input")
    )


def _has_allowed_domain(url: str, allowed_domains: set[str]) -> bool:
    return urlparse(url).netloc.lower() in allowed_domains


def _normalize_form_method(form: Tag) -> str:
    method = _normalized_attr(form, "method").upper()
    return method if method in ("GET", "POST") else "GET"


def _normalized_attr(tag: Tag, attr_name: str) -> str:
    value = tag.get(attr_name)
    return value.strip().lower() if isinstance(value, str) else ""


def _is_destructive_submit(name: str, value: str, text: str) -> bool:
    combined = f"{name} {value} {text}".lower()
    return "clear" in combined or "reset" in combined


def _select_option_value(select: Tag) -> str | None:
    options = select.find_all("option")
    if not options:
        return None
    enabled = [opt for opt in options if not opt.has_attr("disabled")]
    candidates = enabled if enabled else options
    chosen = next(
        (opt for opt in candidates if opt.has_attr("selected")), candidates[0]
    )
    if chosen.has_attr("value") and isinstance(chosen.get("value"), str):
        return chosen["value"]
    return chosen.get_text(strip=True)


def _path_matches_tokens(path: str, tokens: tuple[str, ...]) -> bool:
    segments = [segment for segment in path.lower().split("/") if segment]
    return any(
        segment == token or segment.startswith(f"{token}.")
        for segment in segments
        for token in tokens
    )


def _is_inside_inert_context(tag: Tag) -> bool:
    if isinstance(tag, Comment):
        return True
    return any(parent.name in INERT_HTML_TAGS for parent in tag.parents)


def _effective_cookie_domain(hostname: str | None) -> str | None:
    if not hostname:
        return None
    lower = hostname.lower()
    return f"{lower}.local" if "." not in lower else lower


def _clear_host_cookies(
        session: requests.Session, hostname: str, cookie_domain: str
) -> None:
    domains_to_clear = {
        cookie.domain
        for cookie in list(session.cookies)
        if cookie.domain.lstrip(".").lower() in (hostname, cookie_domain)
    }
    for domain in domains_to_clear:
        session.cookies.clear(domain=domain)


if __name__ == "__main__":
    sys.exit(main())
