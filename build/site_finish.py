"""Finishes the site built by DocFX and checks it.

DocFX does not know that the site has two languages and that docs/ links to repository files outside the site. So:
- links to such files point to GitHub;
- Russian pages get the Russian menu, home link and labels;
- every page gets its canonical address, documents also get a link to the other language and a description;
- links to styles and landing page scripts carry a content hash, so that a cached old file never meets a new page;
- the landing pages are added to the sitemap;
- a link to a missing page, file or anchor fails the build.

Usage: python3 build/site_finish.py <site directory>
"""

from __future__ import annotations

import hashlib
import html
import posixpath
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit

REPOSITORY = Path(__file__).resolve().parent.parent
GITHUB = "https://github.com/gardasar-code/levante-keyshift"
SITE_URL = "https://dargan.org/levante-keyshift/"

LABELS = {
    "inThisArticle": "На этой странице",
    "searchResultsCount": "Найдено по запросу «{query}»: {count}",
    "searchNoResults": "По запросу «{query}» ничего не найдено",
    "tocFilter": "Фильтр по названию",
    "nextArticle": "Дальше",
    "prevArticle": "Назад",
    "pagePrev": "Назад",
    "pageNext": "Вперёд",
    "anchor": "Ссылка на раздел",
    "themeLight": "Светлая",
    "themeDark": "Тёмная",
    "themeAuto": "Как в системе",
    "changeTheme": "Сменить тему",
    "copy": "Копировать",
}
TEXTS = {
    'placeholder="Search"': 'placeholder="Поиск"',
    'aria-label="Search"': 'aria-label="Поиск"',
    'aria-label="Close"': 'aria-label="Закрыть"',
    'aria-label="Toggle navigation"': 'aria-label="Открыть меню"',
    'aria-label="Show table of contents"': 'aria-label="Показать содержание"',
    ">Table of Contents<": ">Содержание<",
}


class Page(HTMLParser):
    """Collects links and anchors of a page."""

    def __init__(self, text: str) -> None:
        super().__init__()
        self.links: list[str] = []
        self.anchors: set[str] = set()
        self.feed(text)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for name, value in attrs:
            if value is None:
                continue
            if name == "id" or (tag == "a" and name == "name"):
                self.anchors.add(value)
            elif name in ("href", "src"):
                self.links.append(value)


def is_local(link: str) -> bool:
    parts = urlsplit(link)
    return not parts.scheme and not parts.netloc


def resolve(page: str, link: str) -> str:
    """Path of the link target from the site root. An empty path is the page itself."""
    path = unquote(urlsplit(link).path)
    if not path:
        return page
    target = posixpath.normpath(posixpath.join(posixpath.dirname(page), path))
    return posixpath.normpath(posixpath.join(target, "index.html")) if path.endswith("/") else target


def link_to_github(site: Path, page: str, text: str) -> str:
    def replace(match: re.Match[str]) -> str:
        link = html.unescape(match[1])
        if not is_local(link):
            return match[0]
        target = resolve(page, link)
        source = REPOSITORY / target
        if target.startswith("..") or (site / target).exists() or not source.exists():
            return match[0]
        kind = "tree" if source.is_dir() else "blob"
        fragment = urlsplit(link).fragment
        url = f"{GITHUB}/{kind}/main/{target}" + (f"#{fragment}" if fragment else "")
        return f'href="{html.escape(url)}"'

    return re.sub(r'href="([^"]*)"', replace, text)


def translate(text: str) -> str:
    text = re.sub(r'(<meta name="docfx:navrel" content="(?:\.\./)*)toc\.html"', r'\1ru/toc.html"', text)
    text = re.sub(r'(<a class="navbar-brand" href="(?:\.\./)*)index\.html"', r'\1ru/index.html"', text)
    for name, label in LABELS.items():
        text, count = re.subn(rf'(<meta name="loc:{name}" content=")[^"]*"', lambda m: f'{m[1]}{label}"', text)
        if not count:
            raise SystemExit(f"DocFX template has no label {name}: update build/site_finish.py.")
    for source, label in TEXTS.items():
        text = text.replace(source, label)
    return text


def describe(name: str, text: str) -> str:
    """Decision records have no description in docfx.json: it is their first paragraph after the status."""
    if 'name="description"' in text or not name.startswith("docs/") or name.endswith("toc.html"):
        return text
    article = text.partition("<article")[2]
    paragraphs = (html.unescape(re.sub(r"<[^>]+>", "", p)) for p in re.findall(r"<p>(.*?)</p>", article, re.S))
    found = next((p for p in paragraphs if not re.match(r"Status:|Статус:|(Русский|English) \|", p)), None)
    if not found:
        raise SystemExit(f"{name}: no description, add it to site/docfx.json.")
    description = " ".join(found.split())
    if len(description) > 160:
        description = description[:160].rsplit(" ", 1)[0].rstrip(",;:.") + "…"
    return text.replace("</title>", f'</title>\n      <meta name="description" content="{html.escape(description)}">', 1)


def add_addresses(site: Path, name: str, text: str) -> str:
    """Canonical address and language versions. The landing pages have them in the source, toc.html is a menu, not a page."""
    if 'rel="canonical"' in text or name.endswith("toc.html"):
        return text
    links = [f'<link rel="canonical" href="{SITE_URL}{name}">']
    english = name.replace(".ru.html", ".html")
    russian = english.removesuffix(".html") + ".ru.html"
    if (site / english).exists() and (site / russian).exists():
        for language, page in (("en", english), ("ru", russian), ("x-default", english)):
            links.append(f'<link rel="alternate" hreflang="{language}" href="{SITE_URL}{page}">')
    return text.replace("</title>", "</title>" + "".join(f"\n      {link}" for link in links), 1)


def add_versions(site: Path, page: str, text: str) -> str:
    """The template's own scripts import each other without a hash, so they stay as they are."""
    def replace(match: re.Match[str]) -> str:
        target = site / resolve(page, match[2])
        if not is_local(match[2]) or not target.is_file():
            return match[0]
        return f'{match[1]}"{match[2]}?v={hashlib.sha256(target.read_bytes()).hexdigest()[:10]}"'

    return re.sub(r'((?:href|src)=)"([^"?#]+\.css|[^"?#]*assets/[^"?#]+\.js)"', replace, text)


def add_landing_pages(sitemap: Path) -> None:
    text = sitemap.read_text(encoding="utf-8-sig")
    urls = "".join(f"  <url>\n    <loc>{SITE_URL}{path}</loc>\n  </url>\n" for path in ("", "ru/"))
    head, separator, tail = text.partition("  <url>")
    if not separator:
        raise SystemExit("The sitemap is empty.")
    sitemap.write_text(head + urls + separator + tail, encoding="utf-8")


def check(site: Path, pages: dict[str, Page]) -> list[str]:
    errors = []
    for name, page in pages.items():
        for link in page.links:
            if not is_local(link):
                continue
            target = resolve(name, link)
            fragment = unquote(urlsplit(link).fragment)
            if not (site / target).is_file():
                errors.append(f"{name}: no target for {link}")
            elif fragment and target in pages and fragment not in pages[target].anchors:
                errors.append(f"{name}: no anchor for {link}")
    return errors


def main() -> None:
    site = Path(sys.argv[1]).resolve()
    pages = {}
    for path in sorted(site.rglob("*.html")):
        name = path.relative_to(site).as_posix()
        source = path.read_text(encoding="utf-8-sig")
        text = link_to_github(site, name, source)
        if name.endswith(".ru.html"):
            text = translate(text)
        text = add_versions(site, name, add_addresses(site, name, describe(name, text)))
        if text != source:
            path.write_text(text, encoding="utf-8")
        pages[name] = Page(text)
    add_landing_pages(site / "sitemap.xml")

    errors = check(site, pages)
    for error in errors:
        print(f"::error::{error}")
    if errors:
        raise SystemExit(1)
    print(f"Site is ready: {len(pages)} pages, all links work.")


if __name__ == "__main__":
    main()
