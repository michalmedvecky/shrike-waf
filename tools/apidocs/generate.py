"""Generates the admin API reference (docs/api-reference.md) from the
OpenAPI contract (dev-docs/contracts/admin-api/openapi.yaml).

Usage: python3 tools/apidocs/generate.py SPEC OUT

It handles exactly the OpenAPI and JSON Schema constructs the contract
uses and raises Unsupported on anything else, so a contract change that
needs more is noticed at regeneration rather than silently dropped. The
output depends only on the contract: same input, same bytes.

Needs Python 3.10 or later and PyYAML (tools/apidocs/requirements.lock).
"""

import json
import re
import sys

import yaml


class Unsupported(Exception):
    """A construct of the contract that this generator does not render."""


HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
PROBLEM_PREFIX = "urn:shrike:problem:"
PROBLEM_RE = re.compile(r"urn:shrike:problem:([a-z][a-z-]*)")

# Keywords each object may carry. Anything else raises Unsupported.
SCHEMA_KEYS = {
    "type", "description", "$ref", "properties", "required", "items",
    "minimum", "maximum", "enum", "additionalProperties", "anyOf", "oneOf",
    "allOf", "examples", "example", "pattern", "not", "maxLength",
    "minLength", "default", "contentEncoding", "contentMediaType", "format",
    "const", "readOnly", "uniqueItems", "if", "then", "minItems", "maxItems",
    "minProperties", "dependentRequired", "discriminator",
}
# Keywords that only constrain validation and have no column of their own:
# rendered as a note under the schema, pointing at the contract.
RULE_KEYS = ("not", "if", "then")
DOC_KEYS = {"openapi", "info", "servers", "security", "tags", "paths", "components"}
INFO_KEYS = {"title", "version", "summary", "license", "description", "contact"}
COMPONENT_KEYS = {"securitySchemes", "headers", "parameters", "responses", "schemas"}
OPERATION_KEYS = {
    "operationId", "summary", "description", "tags", "parameters",
    "requestBody", "responses", "security",
}
PARAMETER_KEYS = {"name", "in", "required", "description", "schema", "example"}
REQUEST_BODY_KEYS = {"required", "content", "description"}
RESPONSE_KEYS = {"description", "headers", "content"}
MEDIA_KEYS = {"schema", "example", "examples"}
HEADER_KEYS = {"description", "required", "schema", "example"}


def check_keys(obj, allowed, where):
    if not isinstance(obj, dict):
        raise Unsupported(f"{where}: expected a mapping, got {type(obj).__name__}")
    extra = sorted(set(obj) - allowed)
    if extra:
        raise Unsupported(f"{where}: unsupported keys {extra}")


def anchor(prefix, name):
    return prefix + "-" + re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


def one_line(text):
    """Text for a table cell: paragraphs joined by <br>, '|' escaped."""
    if text is None:
        return ""
    text = text.strip()
    for line in text.splitlines():
        s = line.strip()
        if s.startswith(("- ", "* ", "|", "```", "#")) or re.match(r"^\d+\. ", s):
            raise Unsupported(f"block Markdown in a table cell: {s!r}")
    paragraphs = [" ".join(p.split()) for p in re.split(r"\n\s*\n", text)]
    return "<br><br>".join(paragraphs).replace("|", "\\|")


def code(value):
    """A value as inline code, in JSON spelling for scalars."""
    if value is None:
        s = "null"
    elif value is True:
        s = "true"
    elif value is False:
        s = "false"
    elif isinstance(value, str):
        s = value if value else '""'
    elif isinstance(value, (int, float)):
        s = repr(value)
    elif value == {}:
        s = "{}"
    elif value == []:
        s = "[]"
    else:
        raise Unsupported(f"value {value!r} cannot be shown inline")
    if "`" in s:
        raise Unsupported(f"backtick in value {s!r}")
    return f"`{s}`"


def json_default(value):
    raise Unsupported(f"example value {value!r} has no JSON spelling")


def example_block(value, media):
    """An example as a fenced block: JSON with stable formatting, or a
    string example of a non-JSON media type as plain text."""
    if isinstance(value, str) and not media.endswith("json"):
        body, lang = value.rstrip("\n"), "text"
    else:
        body = json.dumps(value, indent=2, ensure_ascii=False, default=json_default)
        lang = "json"
    if "```" in body:
        raise Unsupported(f"code fence in an example: {body!r}")
    return f"```{lang}\n{body}\n```"


def media_examples(mt, where):
    """(label, value) of a media type's example(s), in contract order."""
    if "example" in mt and "examples" in mt:
        raise Unsupported(f"{where}: both example and examples")
    if "example" in mt:
        return [(None, mt["example"])]
    out = []
    for name, ex in mt.get("examples", {}).items():
        check_keys(ex, {"summary", "value"}, f"{where} examples.{name}")
        out.append((ex.get("summary", name), ex["value"]))
    return out


def block(text, demote=0):
    """Block Markdown from the contract, with headings demoted by `demote`."""
    lines = []
    for line in text.strip().splitlines():
        if line.startswith("#"):
            line = "#" * demote + line
        lines.append(line.rstrip())
    return "\n".join(lines)


def cap(text):
    """Upper-cases the first letter only (str.capitalize lowers the rest)."""
    return text[:1].upper() + text[1:]


def indent(text):
    """Block Markdown nested under a list item."""
    return "\n".join(("  " + line) if line else "" for line in text.splitlines())


class Reference:
    def __init__(self, doc):
        check_keys(doc, DOC_KEYS, "document")
        if doc["openapi"] != "3.1.0":
            raise Unsupported(f"openapi {doc['openapi']}: only 3.1.0 is handled")
        check_keys(doc["info"], INFO_KEYS, "info")
        check_keys(doc["components"], COMPONENT_KEYS, "components")
        self.doc = doc
        self.comp = doc["components"]
        self.out = []

    # --- References and types ------------------------------------------

    def resolve(self, obj, section):
        """Follows a $ref into components/<section>; returns (name, target)."""
        if isinstance(obj, dict) and "$ref" in obj:
            if set(obj) != {"$ref"}:
                raise Unsupported(f"$ref with siblings outside a schema: {obj}")
            prefix = f"#/components/{section}/"
            ref = obj["$ref"]
            if not ref.startswith(prefix):
                raise Unsupported(f"$ref {ref} is not under {prefix}")
            name = ref[len(prefix):]
            if name not in self.comp.get(section, {}):
                raise Unsupported(f"$ref {ref} does not resolve")
            return name, self.comp[section][name]
        return None, obj

    def schema_name(self, ref):
        prefix = "#/components/schemas/"
        if not ref.startswith(prefix) or ref[len(prefix):] not in self.comp["schemas"]:
            raise Unsupported(f"schema $ref {ref} does not resolve")
        return ref[len(prefix):]

    def schema_link(self, ref):
        name = self.schema_name(ref)
        return f"[{name}](#{anchor('schema', name)})"

    def type_of(self, s, where, inline_ok=False):
        """A short Markdown description of a schema's type."""
        if s is True:
            return "any"
        if not isinstance(s, dict):
            raise Unsupported(f"{where}: schema {s!r}")
        check_keys(s, SCHEMA_KEYS, where)
        if "$ref" in s:
            return self.schema_link(s["$ref"])
        if "const" in s:
            return code(s["const"])
        if "anyOf" in s or "oneOf" in s:
            key = "anyOf" if "anyOf" in s else "oneOf"
            if "type" in s:
                raise Unsupported(f"{where}: {key} next to type")
            parts = [self.type_of(x, f"{where}.{key}[{i}]") for i, x in enumerate(s[key])]
            return (" or " if key == "anyOf" else ", ").join(parts) if key == "anyOf" \
                else "one of " + ", ".join(parts)
        if "allOf" in s:
            return "all of " + ", ".join(
                self.type_of(x, f"{where}.allOf[{i}]") for i, x in enumerate(s["allOf"]))
        t = s.get("type")
        if t is None:
            if "properties" in s or "items" in s or "additionalProperties" in s:
                raise Unsupported(f"{where}: properties, items or additionalProperties without a type")
            if "enum" in s:
                return "one of " + ", ".join(code(v) for v in s["enum"])
            return "any"
        types = t if isinstance(t, list) else [t]
        names = []
        for ty in types:
            if ty == "array":
                if "items" not in s:
                    raise Unsupported(f"{where}: array without items")
                names.append("array of " + self.type_of(s["items"], where + ".items", inline_ok))
            elif ty == "object":
                ap = s.get("additionalProperties")
                if isinstance(ap, dict):
                    names.append("map of string to " + self.type_of(ap, where + ".additionalProperties"))
                elif "properties" in s and not inline_ok:
                    raise Unsupported(f"{where}: inline object with properties here")
                else:
                    names.append("object")
            elif ty in ("string", "integer", "number", "boolean", "null"):
                name = ty
                if "format" in s and ty != "null":
                    name += f" ({s['format']})"
                if "contentEncoding" in s and ty == "string":
                    name += f" ({s['contentEncoding']})"
                names.append(name)
            else:
                raise Unsupported(f"{where}: type {ty}")
        if "enum" in s:
            return " or ".join(names) + ", one of " + ", ".join(code(v) for v in s["enum"])
        return " or ".join(names)

    def constraints(self, s):
        """Constraints and default of a schema, for the Notes column."""
        if not isinstance(s, dict):
            return []
        out = []
        if "default" in s:
            out.append("default " + code(s["default"]))
        for key, label in (("minimum", "minimum"), ("maximum", "maximum"),
                           ("minLength", "min length"), ("maxLength", "max length"),
                           ("minItems", "min items"), ("maxItems", "max items")):
            if key in s:
                out.append(f"{label} {s[key]}")
        if s.get("uniqueItems"):
            out.append("unique items")
        if "pattern" in s:
            out.append("pattern " + code(s["pattern"]))
        if s.get("readOnly"):
            out.append("read only")
        if "contentMediaType" in s:
            out.append("media type " + code(s["contentMediaType"]))
        return out

    def describe(self, s):
        """A property's description; a $ref to a scalar or enum borrows its
        target's (an object's is one click away and would repeat at length)."""
        if not isinstance(s, dict):
            return ""
        if "description" in s:
            return s["description"]
        if "$ref" in s:
            target = self.comp["schemas"][self.schema_name(s["$ref"])]
            if target.get("type") != "object":
                return target.get("description", "")
        return ""

    # --- Output ---------------------------------------------------------

    def w(self, *lines):
        self.out.extend(lines)

    def render(self):
        info = self.doc["info"]
        self.w(
            f"# {info['title']} reference",
            "",
            "<!-- Generated by scripts/generate-api-docs from "
            "dev-docs/contracts/admin-api/openapi.yaml. Do not edit by hand. -->",
            "",
            "> This page is generated from the OpenAPI contract "
            "[`dev-docs/contracts/admin-api/openapi.yaml`](../dev-docs/contracts/admin-api/openapi.yaml) "
            "by `scripts/generate-api-docs`. Do not edit it by hand: change the "
            "contract and regenerate.",
            "",
            f"API version {info['version']}. {info['summary']}",
            "",
        )
        servers = self.doc.get("servers", [])
        for srv in servers:
            check_keys(srv, {"url", "description"}, "servers[]")
            self.w(f"- Server: `{srv['url']}`: {srv.get('description', '')}".rstrip(": "))
        schemes = self.comp.get("securitySchemes", {})
        for name, sch in schemes.items():
            check_keys(sch, {"type", "scheme", "description"}, f"securitySchemes.{name}")
            if sch["type"] != "http":
                raise Unsupported(f"security scheme type {sch['type']}")
            self.w(f"- Authentication: HTTP `{sch['scheme']}` ({one_line(sch['description'])})")
        self.w("")
        self.default_security = self.doc.get("security", [])
        self.default_schemes = {k for req in self.default_security for k in req}
        if self.default_schemes - set(schemes):
            raise Unsupported(f"security names undeclared schemes {sorted(self.default_schemes - set(schemes))}")

        self.w("## Contents", "", "- [Overview](#overview)")
        tags = self.doc["tags"]
        for t in tags:
            self.w(f"- [{t['name']}](#{anchor('tag', t['name'])}): {t['description']}")
        self.w("- [Shared responses](#shared-responses)", "- [Headers](#headers)",
               "- [Schemas](#schemas)", "")

        self.w("## Overview", "", block(info["description"], demote=1), "")

        ops = self.operations()
        for t in tags:
            check_keys(t, {"name", "description"}, "tags[]")
            self.w(f'<a id="{anchor("tag", t["name"])}"></a>', "", f"## {t['name']}", "",
                   t["description"], "")
            for path, method, op, path_params in ops:
                if op["tags"][0] == t["name"]:
                    self.operation(path, method, op, path_params)

        self.shared_responses()
        self.headers()
        self.schemas()
        return "\n".join(self.out).rstrip("\n") + "\n"

    def operations(self):
        tag_names = [t["name"] for t in self.doc["tags"]]
        ops = []
        for path, item in self.doc["paths"].items():
            check_keys(item, set(HTTP_METHODS) | {"parameters"}, f"paths.{path}")
            for method in HTTP_METHODS:
                if method not in item:
                    continue
                op = item[method]
                check_keys(op, OPERATION_KEYS, f"{method} {path}")
                if len(op.get("tags", [])) != 1 or op["tags"][0] not in tag_names:
                    raise Unsupported(f"{method} {path}: needs exactly one declared tag")
                ops.append((path, method, op, item.get("parameters", [])))
        return ops

    def operation(self, path, method, op, path_params):
        where = f"{method.upper()} {path}"
        self.w(f'<a id="{anchor("op", op["operationId"])}"></a>', "",
               f"### `{method.upper()} {path}`", "", f"**{op['summary']}.**", "")
        if "description" in op:
            self.w(block(op["description"], demote=3), "")
        security = op.get("security", self.default_security)
        other = {k for req in security for k in req} - self.default_schemes
        if other:
            raise Unsupported(f"{where}: security names a scheme other than the default: {sorted(other)}")
        if {} in security:
            self.w("Authentication: optional (see the description).", "")
        elif not security:
            self.w("Authentication: none.", "")

        params = [self.resolve(p, "parameters")[1] for p in path_params + op.get("parameters", [])]
        if params:
            self.w("Parameters:", "")
            for p in params:
                check_keys(p, PARAMETER_KEYS, f"{where} parameter")
                schema = p["schema"]
                notes = self.constraints(schema)
                if isinstance(schema, dict) and "$ref" in schema:
                    target = self.comp["schemas"][self.schema_name(schema["$ref"])]
                    notes = self.constraints(target) + notes
                req = "required" if p.get("required") else "optional"
                line = (f"- `{p['name']}` ({p['in']}, {req}): "
                        f"{self.type_of(schema, where + ' parameter ' + p['name'])}")
                if notes:
                    line += "; " + "; ".join(notes)
                self.w(line + ".")
                if p.get("description"):
                    self.w("", indent(block(p["description"])), "")
            if self.out[-1] != "":
                self.w("")

        if "requestBody" in op:
            body = op["requestBody"]
            check_keys(body, REQUEST_BODY_KEYS, f"{where} requestBody")
            req = "required" if body.get("required") else "optional"
            self.w(f"Request body ({req}):", "")
            for media, mt in body["content"].items():
                check_keys(mt, MEDIA_KEYS, f"{where} requestBody {media}")
                self.w(f"- `{media}`: {self.type_of(mt['schema'], where + ' requestBody')}")
            if "description" in body:
                self.w("", one_line(body["description"]))
            self.w("")
            for media, mt in body["content"].items():
                self.examples("Request example", media, mt, f"{where} requestBody {media}")

        self.w("Responses:", "", "| Status | Description | Body |", "| --- | --- | --- |")
        for status, resp in op["responses"].items():
            name, r = self.resolve(resp, "responses")
            if name:
                desc = f"[{name}](#{anchor('response', name)})"
                problems = self.problem_types(r)
                if problems:
                    desc += ": " + ", ".join(code(p) for p in problems)
            else:
                check_keys(r, RESPONSE_KEYS, f"{where} response {status}")
                desc = one_line(r["description"])
            self.w(f"| `{status}` | {desc} | {self.response_body(r, where)} |")
        self.w("")
        # Examples of the operation's own success responses; those of shared
        # responses are shown once, under Shared responses.
        for status, resp in op["responses"].items():
            if status.startswith("2") and "$ref" not in resp:
                for media, mt in resp.get("content", {}).items():
                    self.examples(f"Response example (`{status}`)", media, mt,
                                  f"{where} response {status} {media}")

    def examples(self, title, media, mt, where):
        for label, value in media_examples(mt, where):
            heading = f"{title}, {label}:" if label else f"{title}:"
            self.w(heading, "", example_block(value, media), "")

    def response_body(self, r, where, sep="<br>"):
        parts = []
        for media, mt in r.get("content", {}).items():
            check_keys(mt, MEDIA_KEYS, f"{where} {media}")
            parts.append(f"`{media}`: {self.type_of(mt['schema'], where + ' ' + media)}")
        for h, hv in r.get("headers", {}).items():
            hname, header = self.resolve(hv, "headers")
            check_keys(header, HEADER_KEYS, f"header {h}")
            if hname:
                parts.append(f"header [`{h}`](#{anchor('header', hname)})")
            else:
                parts.append(f"header `{h}`")
        return sep.join(parts) or "none"

    def problem_types(self, r):
        found = set(PROBLEM_RE.findall(r.get("description", "")))
        for media, mt in r.get("content", {}).items():
            examples = [mt["example"]] if "example" in mt else [
                e["value"] for e in mt.get("examples", {}).values()]
            for e in examples:
                if isinstance(e, dict) and str(e.get("type", "")).startswith(PROBLEM_PREFIX):
                    found.add(e["type"][len(PROBLEM_PREFIX):])
        return sorted(found)

    def shared_responses(self):
        self.w("## Shared responses", "",
               "Responses that many operations return. Error bodies are "
               f"[Problem](#{anchor('schema', 'Problem')}) details; the problem type is "
               f"`{PROBLEM_PREFIX}` followed by the name shown.", "")
        for name, r in self.comp.get("responses", {}).items():
            check_keys(r, RESPONSE_KEYS, f"responses.{name}")
            self.w(f'<a id="{anchor("response", name)}"></a>', "", f"### {name}", "",
                   block(r["description"]), "", f"Body: {self.response_body(r, 'responses.' + name, '; ')}.")
            for h, hv in r.get("headers", {}).items():
                hname, header = self.resolve(hv, "headers")
                label = f"[`{h}`](#{anchor('header', hname)})" if hname else f"`{h}`"
                self.w("", f"Header {label}: {one_line(header.get('description'))}")
            problems = self.problem_types(r)
            if problems:
                self.w("", "Problem types: " + ", ".join(code(p) for p in problems))
            self.w("")
            for media, mt in r.get("content", {}).items():
                self.examples("Example", media, mt, f"responses.{name} {media}")

    def header_wire_names(self):
        """Component header name -> the header name responses send it as."""
        names = {}
        responses = list(self.comp.get("responses", {}).values())
        for item in self.doc["paths"].values():
            for method in HTTP_METHODS:
                responses += item.get(method, {}).get("responses", {}).values()
        for r in responses:
            if "$ref" in r:
                continue
            for h, hv in r.get("headers", {}).items():
                hname, _ = self.resolve(hv, "headers")
                if hname:
                    names.setdefault(hname, set()).add(h)
        for hname, wire in names.items():
            if len(wire) != 1:
                raise Unsupported(f"headers.{hname} is sent under several names {sorted(wire)}")
        return {k: v.pop() for k, v in names.items()}

    def headers(self):
        self.w("## Headers", "", "Response headers that operations return.", "")
        wire = self.header_wire_names()
        for name, h in self.comp.get("headers", {}).items():
            where = f"headers.{name}"
            check_keys(h, HEADER_KEYS, where)
            req = "always sent" if h.get("required") else "optional"
            self.w(f'<a id="{anchor("header", name)}"></a>', "", f"### `{wire.get(name, name)}`", "",
                   block(h["description"]), "",
                   f"Type: {self.type_of(h['schema'], where)}; {req}.")
            notes = self.constraints(h["schema"])
            if notes:
                self.w("", cap("; ".join(notes)) + ".")
            if "example" in h:
                self.w("", "Example: " + code(h["example"]))
            self.w("")

    def schemas(self):
        self.w("## Schemas", "")
        for name, s in self.comp["schemas"].items():
            where = f"schemas.{name}"
            check_keys(s, SCHEMA_KEYS, where)
            self.w(f'<a id="{anchor("schema", name)}"></a>', "", f"### {name}", "")
            if "description" in s:
                self.w(block(s["description"]), "")
            if "allOf" in s:
                bases = [x for x in s["allOf"] if "$ref" in x]
                own = [x for x in s["allOf"] if "$ref" not in x]
                if len(own) > 1 or set(s) - {"description", "allOf"}:
                    raise Unsupported(f"{where}: allOf shape")
                self.w("All fields of " + ", ".join(self.schema_link(b["$ref"]) for b in bases)
                       + (", and:" if own else "."), "")
                if own:
                    self.fields(own[0], where + ".allOf")
                continue
            if "oneOf" in s:
                if set(s) - {"description", "oneOf", "discriminator"}:
                    raise Unsupported(f"{where}: oneOf shape")
                self.w("One of " + ", ".join(self.type_of(x, where) for x in s["oneOf"]) + ".")
                if "discriminator" in s:
                    d = s["discriminator"]
                    check_keys(d, {"propertyName", "mapping"}, where + ".discriminator")
                    self.w("", f"Selected by the field `{d['propertyName']}`.")
                    if "mapping" in d:
                        self.w("")
                        for value, ref in d["mapping"].items():
                            self.w(f"- {code(value)}: {self.schema_link(ref)}")
                self.w("")
                continue
            if s.get("type") == "object" and "properties" in s:
                self.fields(s, where)
                continue
            else:
                line = f"Type: {self.type_of(s, where)}"
                notes = self.constraints(s)
                if notes:
                    line += ". " + cap("; ".join(notes))
                self.w(line + ".", "")
            self.rules(s, where)

    def fields(self, s, where):
        rows = []
        self.collect(s, "", where, rows)
        self.w("| Field | Type | Required | Description |", "| --- | --- | --- | --- |")
        self.w(*rows, "")
        self.rules(s, where)

    def collect(self, s, prefix, where, rows):
        """Table rows for an object's properties; inline objects are flattened."""
        check_keys(s, SCHEMA_KEYS, where)
        required = set(s.get("required", []))
        unknown = required - set(s.get("properties", {}))
        if unknown:
            raise Unsupported(f"{where}: required names no property: {sorted(unknown)}")
        for pname, p in s.get("properties", {}).items():
            pwhere = f"{where}.{pname}"
            if not isinstance(p, dict):
                raise Unsupported(f"{pwhere}: boolean schema as a property")
            check_keys(p, SCHEMA_KEYS, pwhere)
            notes = self.constraints(p)
            desc = one_line(self.describe(p))
            if notes:
                desc = (desc + "<br>" if desc else "") + cap("; ".join(notes)).replace("|", "\\|") + "."
            rows.append(f"| `{prefix}{pname}` | {self.type_of(p, pwhere, inline_ok=True)} | "
                        f"{'yes' if pname in required else 'no'} | {desc} |")
            for key in ("not", "if", "then", "dependentRequired", "minProperties"):
                if key in p:
                    raise Unsupported(f"{pwhere}: {key} on a property")
            if p.get("type") == "object" and "properties" in p:
                self.collect(p, f"{prefix}{pname}.", pwhere, rows)
            elif p.get("type") == "array" and isinstance(p.get("items"), dict) \
                    and p["items"].get("type") == "object" and "properties" in p["items"]:
                self.collect(p["items"], f"{prefix}{pname}[].", pwhere + ".items", rows)

    def rules(self, s, where):
        notes = []
        if "minProperties" in s:
            notes.append(f"At least {s['minProperties']} of the fields must be present.")
        for k, v in s.get("dependentRequired", {}).items():
            notes.append(f"`{k}` requires " + ", ".join(f"`{x}`" for x in v) + ".")
        extra = [k for k in RULE_KEYS if k in s]
        if extra:
            notes.append("Further validation rules (" + ", ".join(f"`{k}`" for k in extra)
                         + ") are stated in the description above and defined in the contract.")
        if s.get("additionalProperties") is False:
            notes.append("Unknown fields are rejected.")
        for note in notes:
            self.w(note, "")


def generate(spec_text):
    return Reference(yaml.safe_load(spec_text)).render()


def main(argv):
    if len(argv) != 3:
        print("usage: generate.py SPEC OUT", file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as f:
        text = generate(f.read())
    with open(argv[2], "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
