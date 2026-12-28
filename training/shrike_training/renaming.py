"""The renaming rule of probe sets 1 and 2 of arm N1 (dev-docs/ml/field-aware-input.md, "Renaming rule").

A probe renames chosen parameters of a raw request and leaves every other
byte alone, so the engine sees the same values under other names:

1. Targets are value fields, by their index in the request's own
   normalisation (`shrike_core.normalise`). Only those occurrences are
   renamed; a repeated key elsewhere stays.
2. A target's name field: for `query`, `form` and `multipart` the field just
   before it, of the matching name kind; for `json` the `json_name` whose
   path is the value's path with every trailing `[n]` removed. A target with
   no name field (a string in a top-level JSON array) is not renamed
   (`Skip`, counted by the caller).
3. The bytes replaced are exactly that name field's raw span
   (`shrike_core.spans`, contract C5 "Raw spans"), in the target or the
   body, from the end of each source backwards. No search, no second parse.
4. New names are plain ASCII, written as they are.
5. `Content-Length` is set to the new body length when the body changed. A
   request with `Transfer-Encoding` is not renamed (`Skip`).
6. Target i of request r takes the first candidate, in order of the hex
   sha256 of "r/i/candidate", that the request does not already have as a
   name (any `query_name`, `form_name`, `json_name` or `multipart_name`) and
   that no earlier target of the request took.

The pools are fixed by the design note (`NEUTRAL`, `PROBE_1_NAMES`). This
module never chooses which requests or fields are probes:
`scripts/n1_probes.py` does, from a finished split.
"""

import hashlib
import re

NAME_KIND = {"query": "query_name", "form": "form_name", "multipart": "multipart_name", "json": "json_name"}
NAME_KINDS = frozenset(NAME_KIND.values())
_INDEX = re.compile(rb"(\[[0-9]+\])+$")
PLAIN = re.compile(rb"[a-z][a-z0-9_]{0,31}")
PROBE_1_PLAIN = re.compile(rb"[A-Za-z0-9_]{1,32}")

# Probe set 2: the neutral pools of the design note, by kind (rn250.py on the training host).
NEUTRAL = {
    "query": [b"action", b"limit", b"format", b"formatversion", b"namespace", b"s", b"select",
              b"filter_include_nulls", b"sort", b"state", b"go", b"fulltext", b"per_page", b"modules", b"only",
              b"skin", b"price", b"ver", b"country", b"order"],
    "form": [b"author", b"submit", b"comment_parent", b"csrf_token", b"force", b"wploginattempt", b"interval",
             b"action", b"screen_id", b"has_focus", b"label_ids", b"milestone_id", b"project_id", b"assignee_ids",
             b"log", b"pwd", b"rememberme", b"redirect_to", b"testcookie", b"user_name"],
    "json": [b"description", b"due_date", b"created", b"updated", b"done_at", b"start_date", b"end_date",
             b"hex_color", b"identifier", b"body", b"status", b"excerpt", b"state", b"message", b"author", b"a",
             b"b", b"note", b"sha", b"token"],
    "multipart": [b"model", b"format", b"caption", b"album", b"description", b"csrf_token", b"alt_text",
                  b"summary"],
}
# Probe set 1: the attack names of the design note, the same for every kind.
PROBE_1_NAMES = [b"cmd", b"username", b"password", b"host", b"id", b"page", b"path_prefix",
                 b"mosConfig_absolute_path", b"url", b"n", b"exec", b"entrypoint"]


class Skip(Exception):
    """A request or field the rule does not rename; the reason is counted."""


def name_field(fields, i):
    """The index of value field i's name field in a normalisation's fields, or None (rule step 2).

    `fields` are (kind, name, ...) tuples in field order."""
    kind = fields[i][0]
    if kind not in NAME_KIND:
        return None
    if kind != "json":
        j = i - 1
        return j if j >= 0 and fields[j][0] == NAME_KIND[kind] else None
    path = _INDEX.sub(b"", fields[i][1])
    if not path:
        return None
    for j in range(i - 1, -1, -1):
        if fields[j][0] == "json_name" and fields[j][1] == path:
            return j
    return None


def order(rid, i, candidates):
    """The candidates in the rule's order for target i of request rid (step 6)."""
    return sorted(candidates, key=lambda n: hashlib.sha256(f"{rid}/{i}/".encode() + n).hexdigest())


def taken_names(fields):
    """The decoded names a request already has (step 6): every name-kind field's decoded bytes."""
    return {f[3] for f in fields if f[0] in NAME_KINDS}


def _replace(data, edits):
    """data with each (start, end, new) replaced, from the end backwards; spans must not overlap."""
    out = data
    last = len(data) + 1
    for start, end, new in sorted(edits, reverse=True):
        if not 0 <= start <= end <= len(data) or end > last:
            raise ValueError(f"span {start}..{end} overlaps another or lies outside its source")
        out = out[:start] + new + out[end:]
        last = start
    return out


def rename(parts, targets, candidates, rid, core):
    """(renamed request parts, [(field index, old name, new name)]) of a raw request.

    parts: (method, target, headers, body, body_state), as `records.request_parts` gives them. targets: the
    value fields to rename, by index. candidates(kind) gives the candidate names for a target's kind. core: the
    shrike_core module (its `normalise` and `spans`). Raises Skip when the rule does not rename the request.
    """
    method, target, headers, body, state = parts
    if any(n.lower() == b"transfer-encoding" for n, _v in headers):
        raise Skip("transfer-encoding")
    fields, _partial = core.normalise(method, target, headers, body, state)
    spans = core.spans(method, target, headers, body, state)
    if len(spans) != len(fields):
        raise ValueError(f"{rid}: {len(spans)} spans for {len(fields)} fields")
    taken = taken_names(fields)
    edits = {"target": [], "body": []}
    done = []
    for i in sorted(targets):
        if not 0 <= i < len(fields) or fields[i][0] not in NAME_KIND:
            raise Skip("not a query, form, json or multipart value")
        j = name_field(fields, i)
        if j is None:
            raise Skip("no name field")
        source, _header, start, end, _vstart, _vend = spans[j]
        if source not in edits:
            raise Skip(f"name in {source}")
        new = next((n for n in order(rid, i, candidates(fields[i][0])) if n not in taken), None)
        if new is None:
            raise Skip("no free candidate")
        taken.add(new)
        edits[source].append((start, end, new))
        done.append((i, fields[j][3], new))
    target = _replace(target, edits["target"])
    if edits["body"]:
        body = _replace(body, edits["body"])
        headers = [(n, str(len(body)).encode() if n.lower() == b"content-length" else v) for n, v in headers]
    return (method, target, headers, body, state), done
