#!/usr/bin/env python3
"""Generates the lab's static site (www.lab.test) into a folder.

Usage: gen_static.py DIR

Synthetic notes pages, docs, CSS, JS, SVG images, PDFs, robots.txt and a
sitemap; the personas crawl, revalidate and range-request it.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import labdata as d  # noqa: E402

rng = d.make_rng(7)


def page(title, body):
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>{title} - Lab Notes</title>
<link rel="stylesheet" href="/css/site.css?v=3"><script src="/js/site.js?v=3" defer></script></head>
<body><header><a href="/">Lab Notes</a> <a href="/notes/">Notes</a> <a href="/docs/">Docs</a>
<form action="/search"><input name="q" placeholder="Search"><input type="hidden" name="lang" value="en"></form></header>
<main><h1>{title}</h1>
{body}
</main><footer>Synthetic content for the benign lab.</footer></body></html>
"""


def write(root, rel, data):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode())


def main():
    root = sys.argv[1]
    urls = ["/", "/notes/", "/docs/", "/about.html"]
    notes = []
    for i in range(1, 41):
        lang = rng.choice(["en", "en", "cs", "de", "es", "ja"])
        title = d.words(rng, lang, 3).title()
        notes.append((i, title))
        body = "".join(f"<p>{d.paragraph(rng, lang)}</p>\n" for _ in range(rng.randint(2, 8)))
        body += f'<p><img src="/img/{rng.randint(1, 12)}.svg" alt="{d.words(rng)}"></p>'
        body += f'<p><a href="/notes/{rng.randint(1, 40)}.html">Next</a> | <a href="/files/guide-{rng.randint(1, 5)}.pdf">PDF</a></p>'
        write(root, f"notes/{i}.html", page(title, body))
        urls.append(f"/notes/{i}.html")
    write(root, "notes/index.html", page("Notes", "<ul>" + "".join(f'<li><a href="/notes/{i}.html">{t}</a></li>' for i, t in notes) + "</ul>"))
    for i in range(1, 9):
        write(root, f"docs/chapter-{i}.html", page(f"Chapter {i}", "".join(f"<p>{d.paragraph(rng)}</p>" for _ in range(5))))
        urls.append(f"/docs/chapter-{i}.html")
    write(root, "docs/index.html", page("Docs", "<ol>" + "".join(f'<li><a href="/docs/chapter-{i}.html">Chapter {i}</a></li>' for i in range(1, 9)) + "</ol>"))
    write(root, "index.html", page("Welcome", f"<p>{d.paragraph(rng)}</p>" + "".join(f'<p><a href="/notes/{i}.html">{t}</a></p>' for i, t in notes[:10])))
    write(root, "about.html", page("About", f"<p>{d.paragraph(rng)}</p>"))
    write(root, "search.html", page("Search", "<p>No results. Try another word.</p>"))
    write(root, "404.html", page("Not found", "<p>This page does not exist.</p>"))
    write(root, "css/site.css", "body{font-family:sans-serif;max-width:50em;margin:auto}header a{margin-right:1em}\n" * 20)
    write(root, "js/site.js", "document.addEventListener('DOMContentLoaded',function(){console.log('lab');});\n" * 30)
    for i in range(1, 13):
        write(root, f"img/{i}.svg", f'<svg xmlns="http://www.w3.org/2000/svg" width="120" height="80"><rect width="120" height="80" fill="#{rng.randint(0, 0xFFFFFF):06x}"/></svg>')
    for i in range(1, 6):
        write(root, f"files/guide-{i}.pdf", d.pdf(rng) + bytes(rng.getrandbits(8) for _ in range(20000)))
    write(root, "favicon.ico", d.png(rng, 16, 16))
    write(root, "robots.txt", "User-agent: *\nDisallow: /search\nSitemap: http://www.lab.test/sitemap.xml\n")
    write(root, "sitemap.xml", '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
          + "".join(f"<url><loc>http://www.lab.test{u}</loc></url>\n" for u in urls) + "</urlset>\n")


if __name__ == "__main__":
    main()
