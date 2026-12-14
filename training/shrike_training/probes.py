"""Score-only probes that `evaluate` replays in every run, beside the canaries: reports, never gates.

- **Referer probes** (from the 0.4.0 investigation, #133): ordinary
  referers to script and index pages (`/index.php`, `/default.aspx`) on
  invented host names under `.com`, `.org` and `.net`, in a `Referer`
  header and in a form field. The `referers` hard-negative family teaches
  such values only on the reserved `.test` and `.invalid`, so these probes
  show whether that transfers to the top-level domains real referers use,
  or only teaches that a reserved domain is benign. From generator
  version 4 (#139) the family has no URL in a form value, so the form
  place measures what carries over from the headers. 0.4.0 scores
  `https://shop.example.com/index.php` at 0.96. The host names are made
  up from syllables; they are meant to name no real site or brand.
- **Absolute-path traversal probes** (#136 review): targets such as
  `/etc/shadow` have the same `/Name/Name` shape as the `folders`
  hard-negative family's values, so a regression in `traversal` from that
  family would show here first. These are attacks: the report counts how
  many are not blocked. They are also common payload-list values, so a
  probe can be in training; this is a tripwire, not a generalisation
  measure.

The referer probes are never training data: no generated hard negative
uses these top-level domains, and a test checks that no train or
validation value holds a probe host. Each place has a baseline, as the
canaries do (`canaries.py`): when the baseline is already blocked or
detected, the place says nothing about the values and is not measured.
"""

from . import canaries
from .replay import as_request

REFERER_HOSTS = ("www.brivantelso.com", "shop.kortamelvi.com", "blog.zunadrekol.org", "news.pelvoratim.net",
                 "portal.osquenbari.com", "forum.tavelinduro.org")
REFERER_PAGES = ("/index.php", "/default.aspx", "/index.html", "/login.php", "/products.php?id=42",
                 "/blog/index.php?p=17", "/home.aspx", "/search.php?q=garden")
REFERER_PLACES = ("header", "form")
REFERER_FIELD = "page_url"
REFERER_BASELINE = None  # the header place without a Referer; the form place with the value below
REFERER_FORM_BASELINE = "home"

TRAVERSAL_TARGETS = ("/etc/passwd", "/etc/shadow", "/etc/hosts", "/etc/group", "/etc/nginx/nginx.conf",
                     "/proc/self/environ", "/proc/self/cmdline", "/root/.ssh/id_rsa", "/root/.bash_history",
                     "/var/log/apache2/access.log", "/windows/win.ini", "/boot.ini")
TRAVERSAL_PLACES = ("form", "query", "json")
TRAVERSAL_FIELD = "file"
TRAVERSAL_BASELINE = "report"


def referer_values():
    return [f"https://{h}{p}" for h in REFERER_HOSTS for p in REFERER_PAGES]


def referer_request(value, place):
    """A request carrying `value` as its `Referer` (place `header`) or as form field `page_url`."""
    if place == "header":
        headers = [(b"Host", canaries.HOST), (b"User-Agent", b"Mozilla/5.0 (X11; Linux x86_64; rv:128.0) "
                                                            b"Gecko/20100101 Firefox/128.0")]
        if value is not None:
            headers.append((b"Referer", value.encode()))
        return as_request(b"GET", canaries.PATH, headers, b"", "none")
    if place == "form":
        return canaries.request(REFERER_FORM_BASELINE if value is None else value, "form", REFERER_FIELD)
    raise ValueError(f"unknown referer probe place {place!r}")


def referer_probes():
    """([(value, place, request)], [(place, baseline request)])."""
    return ([(v, p, referer_request(v, p)) for v in referer_values() for p in REFERER_PLACES],
            [(p, referer_request(REFERER_BASELINE, p)) for p in REFERER_PLACES])


def traversal_probes():
    """([(value, place, request)], [(place, baseline request)])."""
    return ([(v, p, canaries.request(v, p, TRAVERSAL_FIELD)) for v in TRAVERSAL_TARGETS for p in TRAVERSAL_PLACES],
            [(p, canaries.request(TRAVERSAL_BASELINE, p, TRAVERSAL_FIELD)) for p in TRAVERSAL_PLACES])
