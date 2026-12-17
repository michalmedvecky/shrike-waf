"""Tests of the API reference generator. Run with:
python3 -I -B -m unittest discover -s tools/apidocs -t tools/apidocs
"""

import copy
import pathlib
import unittest

import yaml

import generate

ROOT = pathlib.Path(__file__).resolve().parents[2]
CONTRACT = ROOT / "dev-docs/contracts/admin-api/openapi.yaml"

MINIMAL = {
    "openapi": "3.1.0",
    "info": {"title": "T API", "version": "1.0.0", "summary": "S.", "description": "D."},
    "tags": [{"name": "things", "description": "Things."}],
    "paths": {
        "/v1/things/{name}": {
            "parameters": [{"name": "name", "in": "path", "required": True,
                            "schema": {"type": "string", "maxLength": 3}}],
            "get": {
                "operationId": "getThing",
                "summary": "Read a thing",
                "tags": ["things"],
                "responses": {
                    "200": {"description": "The thing.", "content": {"application/json": {
                        "schema": {"$ref": "#/components/schemas/Thing"}}}},
                    "404": {"$ref": "#/components/responses/NotFound"},
                },
            },
        },
    },
    "components": {
        "responses": {"NotFound": {
            "description": "`urn:shrike:problem:not-found`: nothing there.",
            "content": {"application/problem+json": {"schema": {"type": "object"}}}}},
        "schemas": {"Thing": {
            "description": "A thing.",
            "type": "object",
            "required": ["size"],
            "properties": {
                "size": {"type": "integer", "minimum": 1, "description": "How big."},
                "color": {"type": "string", "enum": ["red", "blue"]},
                "inner": {"type": "object", "properties": {"x": {"type": ["string", "null"]}}},
            },
        }},
    },
}


def render(doc):
    return generate.Reference(copy.deepcopy(doc)).render()


class Contract(unittest.TestCase):
    def test_contract_renders_deterministically(self):
        text = CONTRACT.read_text(encoding="utf-8")
        first = generate.generate(text)
        self.assertEqual(first, generate.generate(text))
        self.assertIn("Do not edit it by hand", first.split("\n## ")[0])

    def test_every_operation_and_schema_is_present(self):
        doc = yaml.safe_load(CONTRACT.read_text(encoding="utf-8"))
        out = generate.generate(CONTRACT.read_text(encoding="utf-8"))
        for path, item in doc["paths"].items():
            for method in item:
                if method != "parameters":
                    self.assertIn(f"### `{method.upper()} {path}`", out)
        for name in doc["components"]["schemas"]:
            self.assertIn(f"\n### {name}\n", out)


class Minimal(unittest.TestCase):
    def test_renders_operation_and_fields(self):
        out = render(MINIMAL)
        self.assertIn("### `GET /v1/things/{name}`", out)
        self.assertIn("- `name` (path, required): string; max length 3.", out)
        self.assertIn("| `404` | [NotFound](#response-notfound): `not-found` |", out)
        self.assertIn("| `size` | integer | yes | How big.<br>Minimum 1. |", out)
        self.assertIn("| `color` | string, one of `red`, `blue` | no |  |", out)
        self.assertIn("| `inner.x` | string or null | no |  |", out)

    def test_unknown_schema_keyword_fails(self):
        doc = copy.deepcopy(MINIMAL)
        doc["components"]["schemas"]["Thing"]["properties"]["size"]["multipleOf"] = 2
        with self.assertRaisesRegex(generate.Unsupported, "multipleOf"):
            render(doc)

    def test_unknown_operation_keyword_fails(self):
        doc = copy.deepcopy(MINIMAL)
        doc["paths"]["/v1/things/{name}"]["get"]["callbacks"] = {}
        with self.assertRaisesRegex(generate.Unsupported, "callbacks"):
            render(doc)

    def test_dangling_ref_fails(self):
        doc = copy.deepcopy(MINIMAL)
        doc["components"]["schemas"]["Thing"]["properties"]["size"] = {
            "$ref": "#/components/schemas/Missing"}
        with self.assertRaisesRegex(generate.Unsupported, "does not resolve"):
            render(doc)

    def test_block_markdown_in_a_table_cell_fails(self):
        doc = copy.deepcopy(MINIMAL)
        doc["components"]["schemas"]["Thing"]["properties"]["size"]["description"] = "a\n- b"
        with self.assertRaisesRegex(generate.Unsupported, "table cell"):
            render(doc)

    def test_inline_object_where_it_cannot_be_flattened_fails(self):
        doc = copy.deepcopy(MINIMAL)
        doc["paths"]["/v1/things/{name}"]["get"]["responses"]["200"]["content"][
            "application/json"]["schema"] = {"type": "object", "properties": {"a": {"type": "string"}}}
        with self.assertRaisesRegex(generate.Unsupported, "inline object"):
            render(doc)


if __name__ == "__main__":
    unittest.main()
