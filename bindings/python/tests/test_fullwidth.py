"""Fullwidth ASCII folds in the normaliser, and only there (decision 0021).

`normalise` and `decode` fold U+FF01 to U+FF5E and U+3000 to ASCII after
percent-decoding (contract C5, "Decoding" step 4). `tokens` takes a decoded
value and does not fold: the model's inputs change only because the
normalised values change. The golden vectors (test_golden.py) pin the exact
fields; this file checks the training-side view of the same rule.

Run with `scripts/check python`. Standard library only.
"""

import unittest

import shrike_core

FULLWIDTH = "".join(chr(c) for c in range(0xFF01, 0xFF5F)) + "\u3000"
ASCII = bytes(range(0x21, 0x7F)) + b" "


def fields(target, headers=(), body=b"", body_state="none"):
    out, _ = shrike_core.normalise(b"POST", target, list(headers), body, body_state)
    return [(kind, name, decoded) for kind, name, _raw, decoded in out]


class Fullwidth(unittest.TestCase):
    def test_version(self):
        self.assertEqual(shrike_core.NORMALISER_VERSION, 3)

    def test_decode_folds_every_kind(self):
        for kind in shrike_core.LOCATION_KINDS:
            with self.subTest(kind=kind):
                self.assertEqual(shrike_core.decode(kind, FULLWIDTH.encode()), ASCII)

    def test_after_percent_decoding_once(self):
        self.assertEqual(shrike_core.decode("query", b"%EF%BC%9Cscript%EF%BC%9E"), b"<script>")
        self.assertEqual(shrike_core.decode("query", b"%25EF%25BC%2587"), b"'")
        # An escape made by folding is not decoded; a fullwidth plus stays a plus.
        self.assertEqual(shrike_core.decode("query", "\uff05\uff12\uff17".encode()), b"%27")
        self.assertEqual(shrike_core.decode("form", "1\uff0b1".encode()), b"1+1")

    def test_nothing_else_folds(self):
        for kept in ["\uff00", "\uff5f", "\uff61", "\ufb01", "\u2460", "\u65e5\u672c", "e\u0301"]:
            with self.subTest(kept=kept):
                self.assertEqual(shrike_core.decode("path", kept.encode()), kept.encode())

    def test_request_equals_its_ascii_twin(self):
        """A fullwidth request normalises to the fields of its ASCII twin."""
        wide = fields(
            "/\uff41\uff50\uff49?\uff51=\uff1cscript\uff1e".encode(),
            [(b"Content-Type", b"application/json")],
            '{"id":"1\uff07\u3000OR\u30001\uff1d1"}'.encode(),
            "complete",
        )
        plain = fields(
            b"/api?q=<script>",
            [(b"Content-Type", b"application/json")],
            b'{"id":"1\' OR 1=1"}',
            "complete",
        )
        self.assertEqual(wide, plain)

    def test_tokens_change_only_through_the_normalised_value(self):
        target = "/?q=\uff1cscript\uff1ealert(1)\uff1c/script\uff1e".encode()
        (_, _, decoded), = [f for f in fields(target) if f[0] == "query"]
        self.assertEqual(decoded, b"<script>alert(1)</script>")
        self.assertEqual(
            shrike_core.tokens("query", decoded),
            shrike_core.tokens("query", b"<script>alert(1)</script>"),
        )
        # tokens() reads the bytes it is given: it does not fold by itself.
        wide = "\uff1cscript\uff1e".encode()
        self.assertNotEqual(shrike_core.tokens("query", wide), shrike_core.tokens("query", b"<script>"))


if __name__ == "__main__":
    unittest.main()
