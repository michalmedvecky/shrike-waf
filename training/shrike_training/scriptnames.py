"""Uploads of server-side scripts, by file name: training records (issue #226).

Decision 0016 scores an upload of a server-side script as cmdi: the attack is
the file's content, which the engine never reads (spec 3.2), but its name is
in the request. 254 cmdi test requests without commix are such uploads, and
training had none. The extensions come from PayloadsAllTheThings' `Upload
Insecure Files/Extension */extensions.lst` (MIT; the adapter gives them
location `multipart_filename`). augment builds PER_EXTENSION uploads per
extension: a base from `hardneg.upload_base`, the extension as its list has
it, in a request from `hardneg.named_upload`. The benign family
`upload_names` uses the same two functions with ordinary extensions, so only
the extension tells the classes apart. No name of a test request is used;
augment's leak checks drop a name equal to a field of a validation or test
attack.

The false-positive cost of these names cannot be measured on our benign data:
no benign request of train, validation or test uploads a script name.
"""

import shrike_core

from . import augment, hardneg
from .extract import extracted

PLACEMENT = "multipart_filename"
PER_EXTENSION = 50


def variant_id(of, copy):
    return f"{of}#script{copy}@{PLACEMENT}"


def wanted(rec):
    """Whether rec is an extension record of the train split (an attack value record for file names)."""
    return augment.is_attack_value(rec) and rec["fields"][0]["kind"] == PLACEMENT


def record(rec, extension, copy, table):
    """The training record of one upload whose name ends in extension; None when the name is not one field."""
    rng = augment._rng(rec["id"], f"script{copy}")
    name = hardneg.upload_base(rng) + extension.decode("utf-8")
    method, target, headers, body, state = hardneg.named_upload(rng, name)
    fields, partial = shrike_core.normalise(method.encode(), target.encode(),
                                            [(k.encode(), v.encode()) for k, v in headers], body, state)
    fields = [(k, n, d) for k, n, _raw, d in fields]
    want = shrike_core.decode(PLACEMENT, extension)
    hits = [i for i, (k, _n, d) in enumerate(fields) if k == PLACEMENT and d.endswith(want)]
    if len(hits) != 1:
        return None
    out = extracted(dict(rec, id=variant_id(rec["id"], copy)), fields, partial, hits, table)
    out["augment"] = {"of": rec["id"], "transform": "plain", "placement": PLACEMENT, "copy": copy, "payload_offset": 0}
    return out


def training_records(values, table):
    """(record or None) per upload: values are [(extracted extension record, extension bytes)] of the train split."""
    for rec, extension in sorted(values, key=lambda v: v[0]["id"]):
        for copy in range(PER_EXTENSION):
            yield record(rec, extension.strip(), copy, table)
