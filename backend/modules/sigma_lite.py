"""Phase 4A — Zero-Dependency, RAM-Only, Air-Gap Compatible Sigma-Lite Rule Engine.

Security & Operational Invariants:
- Pure Python standard library only for rule parsing, condition evaluation, and matching
  (no PyYAML, no pySigma, no external packages). Optional read-only psutil snapshot only
  when include_live=True and scan_context has no process records.
- Zero disk writes; no shell=True, no eval(), no exec().
- Hard bounds on custom rule input: max 1 MB raw text, max 100 custom rules, max 256-char
  regex patterns with safe re.error handling.
- All user profile paths in evidence and matched_fields are masked as C:\\Users\\<REDACTED>\\...
"""

from __future__ import annotations

import base64
import ipaddress
import json
import re
import time
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

try:
    import psutil  # Optional, already in environment for live process snapshot
except ImportError:  # pragma: no cover
    psutil = None  # type: ignore[assignment]

# ---------------------------------------------------------------------------
# Constants & Guardrails
# ---------------------------------------------------------------------------

MAX_CUSTOM_RULES_BYTES = 1024 * 1024  # 1 MB
MAX_CUSTOM_RULES = 100
MAX_REGEX_LENGTH = 256

_SEVERITY_RANK: Dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
}

_VALID_LEVELS = frozenset({"critical", "high", "medium", "low"})

_WINDOWS_USER_PATH_RE = re.compile(
    r"(?i)([A-Z]:[\\/]Users[\\/])(?!Public(?:[\\/]|$)|Default(?:[\\/]|$)|All Users(?:[\\/]|$)|<REDACTED>(?:[\\/]|$))([^\\/\r\n\"'<>|]+)"
)

_MITRE_TAG_RE = re.compile(r"(?i)^attack\.(t\d{4}(?:\.\d{3})?)$")


def mask_user_path(value: Any) -> Any:
    """Recursively mask Windows user profile names as C:\\Users\\<REDACTED>\\."""
    if isinstance(value, str):
        return _WINDOWS_USER_PATH_RE.sub(r"\1<REDACTED>", value)
    if isinstance(value, list):
        return [mask_user_path(item) for item in value]
    if isinstance(value, dict):
        return {k: mask_user_path(v) for k, v in value.items()}
    return value


def _is_public_ip(ip_str: str) -> bool:
    """Return True iff ip_str is a valid globally routable (public) IP address."""
    raw = (ip_str or "").strip()
    if not raw:
        return False
    # Strip IPv6 zone index or brackets if present
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    if "%" in raw:
        raw = raw.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return False
    return bool(
        addr.is_global
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
    )


# ---------------------------------------------------------------------------
# Pure-Python Minimal Sigma-YAML Subset Parser (Zero External Dependencies)
# ---------------------------------------------------------------------------


def _strip_yaml_comment(line: str) -> str:
    """Strip an unquoted '#' comment from a YAML line."""
    in_single = False
    in_double = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == "'" and not in_double:
            if in_single and i + 1 < n and line[i + 1] == "'":
                i += 2
                continue
            in_single = not in_single
        elif ch == '"' and not in_single:
            if ch == '"' and i > 0 and line[i - 1] == "\\":
                i += 1
                continue
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if i == 0 or line[i - 1] in (" ", "\t"):
                return line[:i].rstrip()
        i += 1
    return line.rstrip()


def _parse_yaml_scalar(raw: str) -> Any:
    """Parse a YAML scalar value (quoted string, inline list, bool, int, null, or plain string)."""
    s = raw.strip()
    if not s:
        return ""

    # Single-quoted string
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        return s[1:-1].replace("''", "'")

    # Double-quoted string
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        inner = s[1:-1]
        out: List[str] = []
        i = 0
        while i < len(inner):
            ch = inner[i]
            if ch == "\\" and i + 1 < len(inner):
                nxt = inner[i + 1]
                if nxt == "n":
                    out.append("\n")
                elif nxt == "t":
                    out.append("\t")
                elif nxt == "r":
                    out.append("\r")
                elif nxt == '"':
                    out.append('"')
                elif nxt == "\\":
                    out.append("\\")
                else:
                    # Preserve Windows backslash sequences like \Temp in double quotes
                    out.append("\\" + nxt)
                i += 2
            else:
                out.append(ch)
                i += 1
        return "".join(out)

    # Inline flow list: [a, b, c]
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        items: List[Any] = []
        buf: List[str] = []
        in_sq = False
        in_dq = False
        for idx, ch in enumerate(inner):
            if ch == "'" and not in_dq:
                in_sq = not in_sq
                buf.append(ch)
            elif ch == '"' and not in_sq and (idx == 0 or inner[idx - 1] != "\\"):
                in_dq = not in_dq
                buf.append(ch)
            elif ch == "," and not in_sq and not in_dq:
                items.append(_parse_yaml_scalar("".join(buf)))
                buf = []
            else:
                buf.append(ch)
        if buf:
            items.append(_parse_yaml_scalar("".join(buf)))
        return items

    low = s.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "~"):
        return None

    if re.fullmatch(r"-?\d+", s):
        try:
            return int(s)
        except ValueError:
            pass

    return s


def _split_yaml_key_value(content: str) -> Optional[Tuple[str, str]]:
    """Split 'key: value' respecting quotes and Windows paths (e.g. C:\\Temp)."""
    in_sq = False
    in_dq = False
    n = len(content)
    for i, ch in enumerate(content):
        if ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == '"' and not in_sq and (i == 0 or content[i - 1] != "\\"):
            in_dq = not in_dq
        elif ch == ":" and not in_sq and not in_dq:
            if i + 1 == n or content[i + 1] in (" ", "\t"):
                key = content[:i].strip()
                if (key.startswith("'") and key.endswith("'")) or (
                    key.startswith('"') and key.endswith('"')
                ):
                    key = str(_parse_yaml_scalar(key))
                val = content[i + 1 :].strip()
                return key, val
    return None


def _parse_yaml_block(
    lines: List[Tuple[int, str]], start_idx: int, min_indent: int
) -> Tuple[Any, int]:
    """Recursively parse an indented YAML mapping or sequence block."""
    if start_idx >= len(lines):
        return {}, start_idx

    first_indent, first_text = lines[start_idx]
    if first_indent < min_indent:
        return {}, start_idx

    is_list = first_text == "-" or first_text.startswith("- ")
    if is_list:
        result_list: List[Any] = []
        idx = start_idx
        while idx < len(lines):
            indent, text = lines[idx]
            if indent < first_indent:
                break
            if indent > first_indent:
                raise ValueError(f"Unexpected indentation in YAML list at line '{text}'")
            if not (text == "-" or text.startswith("- ")):
                break

            item_body = text[1:].strip() if len(text) > 1 else ""
            if not item_body:
                # Nested block on following lines
                if idx + 1 < len(lines) and lines[idx + 1][0] > indent:
                    nested_val, idx = _parse_yaml_block(lines, idx + 1, indent + 1)
                    result_list.append(nested_val)
                else:
                    result_list.append(None)
                    idx += 1
                continue

            kv = _split_yaml_key_value(item_body)
            if kv is not None:
                # Inline mapping inside list item: "- key: val" (+ optional sibling keys indented deeper)
                k, v = kv
                item_dict: Dict[str, Any] = {}
                next_idx = idx + 1
                if v == "":
                    if next_idx < len(lines) and lines[next_idx][0] > indent + 2:
                        nested_val, next_idx = _parse_yaml_block(lines, next_idx, indent + 2)
                        item_dict[k] = nested_val
                    else:
                        item_dict[k] = ""
                else:
                    item_dict[k] = _parse_yaml_scalar(v)

                # Consume additional keys belonging to this list-item mapping
                item_key_indent = indent + 2
                while next_idx < len(lines) and lines[next_idx][0] >= item_key_indent:
                    sub_indent, sub_text = lines[next_idx]
                    if sub_indent != item_key_indent:
                        break
                    sub_kv = _split_yaml_key_value(sub_text)
                    if sub_kv is None:
                        break
                    sk, sv = sub_kv
                    next_idx += 1
                    if sv == "":
                        if next_idx < len(lines) and lines[next_idx][0] > sub_indent:
                            sub_val, next_idx = _parse_yaml_block(lines, next_idx, sub_indent + 1)
                            item_dict[sk] = sub_val
                        else:
                            item_dict[sk] = ""
                    else:
                        item_dict[sk] = _parse_yaml_scalar(sv)

                result_list.append(item_dict)
                idx = next_idx
            else:
                result_list.append(_parse_yaml_scalar(item_body))
                idx += 1
        return result_list, idx

    # Mapping block
    result_dict: Dict[str, Any] = {}
    idx = start_idx
    while idx < len(lines):
        indent, text = lines[idx]
        if indent < first_indent:
            break
        if indent > first_indent:
            raise ValueError(f"Unexpected indentation in YAML mapping at '{text}'")
        if text == "-" or text.startswith("- "):
            break

        kv = _split_yaml_key_value(text)
        if kv is None:
            raise ValueError(f"Invalid YAML mapping line: '{text}'")
        key, val_str = kv
        idx += 1

        if val_str in ("|", ">", "|-", ">-"):
            # Multiline scalar block
            block_lines: List[str] = []
            block_indent: Optional[int] = None
            while idx < len(lines) and lines[idx][0] > indent:
                if block_indent is None:
                    block_indent = lines[idx][0]
                block_lines.append(lines[idx][1])
                idx += 1
            joiner = "\n" if val_str.startswith("|") else " "
            result_dict[key] = joiner.join(block_lines)
        elif val_str == "":
            if idx < len(lines) and lines[idx][0] > indent:
                nested_val, idx = _parse_yaml_block(lines, idx, indent + 1)
                result_dict[key] = nested_val
            elif (
                idx < len(lines)
                and lines[idx][0] == indent
                and (lines[idx][1] == "-" or lines[idx][1].startswith("- "))
            ):
                # YAML allows sequence items at same indent as parent key
                nested_val, idx = _parse_yaml_block(lines, idx, indent)
                result_dict[key] = nested_val
            else:
                result_dict[key] = ""
        else:
            result_dict[key] = _parse_yaml_scalar(val_str)

    return result_dict, idx


def parse_minimal_sigma_yaml(raw_text: str) -> Tuple[List[Any], List[str]]:
    """Parse one or more YAML documents separated by '---' without PyYAML."""
    docs: List[Any] = []
    errors: List[str] = []

    raw_docs: List[List[str]] = []
    current_doc: List[str] = []
    for raw_line in raw_text.splitlines():
        if re.match(r"^\s*---\s*(?:#.*)?$", raw_line):
            if current_doc:
                raw_docs.append(current_doc)
                current_doc = []
            continue
        if re.match(r"^\s*\.\.\.\s*(?:#.*)?$", raw_line):
            if current_doc:
                raw_docs.append(current_doc)
                current_doc = []
            continue
        current_doc.append(raw_line)
    if current_doc:
        raw_docs.append(current_doc)

    for doc_idx, doc_lines in enumerate(raw_docs, start=1):
        parsed_lines: List[Tuple[int, str]] = []
        for raw_line in doc_lines:
            expanded = raw_line.replace("\t", "  ")
            cleaned = _strip_yaml_comment(expanded)
            if not cleaned.strip():
                continue
            indent = len(cleaned) - len(cleaned.lstrip(" "))
            parsed_lines.append((indent, cleaned.strip()))

        if not parsed_lines:
            continue

        try:
            obj, next_idx = _parse_yaml_block(parsed_lines, 0, parsed_lines[0][0])
            if next_idx < len(parsed_lines):
                errors.append(
                    f"YAML document #{doc_idx}: trailing unparsed content near '{parsed_lines[next_idx][1]}'"
                )
            docs.append(obj)
        except Exception as exc:
            errors.append(f"YAML document #{doc_idx} parse error: {exc}")

    return docs, errors


# ---------------------------------------------------------------------------
# Safe Boolean Condition Parser & Evaluator (Recursive Descent, NO eval())
# ---------------------------------------------------------------------------


class _ConditionError(ValueError):
    """Raised when a Sigma detection condition expression is syntactically invalid."""


def _tokenize_condition(expr: str) -> List[str]:
    """Tokenize a Sigma condition expression into safe tokens."""
    tokens: List[str] = []
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if ch.isspace():
            i += 1
            continue
        if ch in ("(", ")"):
            tokens.append(ch)
            i += 1
            continue
        # Word / identifier / wildcard pattern (letters, digits, _, -, *)
        j = i
        while j < n and not expr[j].isspace() and expr[j] not in ("(", ")"):
            j += 1
        tokens.append(expr[i:j])
        i = j
    return tokens


class _ConditionParser:
    """Recursive-descent parser for Sigma boolean condition expressions."""

    def __init__(self, tokens: List[str]) -> None:
        self.tokens = tokens
        self.pos = 0

    def _peek(self) -> Optional[str]:
        if self.pos < len(self.tokens):
            return self.tokens[self.pos]
        return None

    def _consume(self) -> str:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse(self) -> Any:
        if not self.tokens:
            raise _ConditionError("Empty condition expression")
        node = self._parse_or()
        if self.pos < len(self.tokens):
            raise _ConditionError(f"Unexpected token '{self.tokens[self.pos]}' in condition")
        return node

    def _parse_or(self) -> Any:
        left = self._parse_and()
        while (self._peek() or "").lower() == "or":
            self._consume()
            right = self._parse_and()
            left = ("or", left, right)
        return left

    def _parse_and(self) -> Any:
        left = self._parse_not()
        while (self._peek() or "").lower() == "and":
            self._consume()
            right = self._parse_not()
            left = ("and", left, right)
        return left

    def _parse_not(self) -> Any:
        if (self._peek() or "").lower() == "not":
            self._consume()
            return ("not", self._parse_not())
        return self._parse_primary()

    def _parse_primary(self) -> Any:
        tok = self._peek()
        if tok is None:
            raise _ConditionError("Unexpected end of condition expression")

        if tok == "(":
            self._consume()
            node = self._parse_or()
            if self._peek() != ")":
                raise _ConditionError("Missing closing ')' in condition")
            self._consume()
            return node

        if tok == ")":
            raise _ConditionError("Unexpected ')' in condition")

        low = tok.lower()
        # Quantifier: "1 of <pattern|them>" or "all of <pattern|them>"
        if low in ("1", "all") and self.pos + 2 < len(self.tokens) and self.tokens[self.pos + 1].lower() == "of":
            quant = self._consume().lower()
            self._consume()  # "of"
            target = self._consume()
            return ("quant", quant, target)

        if low in ("and", "or", "of"):
            raise _ConditionError(f"Unexpected operator '{tok}' in condition")

        self._consume()
        return ("ident", tok)


def _wildcard_to_regex(pattern: str) -> re.Pattern[str]:
    """Convert a simple '*' wildcard pattern into a full-match compiled regex."""
    escaped = re.escape(pattern).replace(r"\*", ".*")
    return re.compile(f"^{escaped}$", re.IGNORECASE | re.DOTALL)


def _eval_condition_ast(ast: Any, selection_results: Dict[str, bool]) -> bool:
    """Evaluate a parsed condition AST against boolean selection results."""
    kind = ast[0]
    if kind == "ident":
        return bool(selection_results.get(ast[1], False))
    if kind == "not":
        return not _eval_condition_ast(ast[1], selection_results)
    if kind == "and":
        return _eval_condition_ast(ast[1], selection_results) and _eval_condition_ast(ast[2], selection_results)
    if kind == "or":
        return _eval_condition_ast(ast[1], selection_results) or _eval_condition_ast(ast[2], selection_results)
    if kind == "quant":
        _, quant, target = ast
        if target.lower() == "them":
            matched_keys = list(selection_results.keys())
        else:
            pat_re = _wildcard_to_regex(target)
            matched_keys = [k for k in selection_results.keys() if pat_re.match(k)]
        if not matched_keys:
            return False
        if quant == "1":
            return any(selection_results[k] for k in matched_keys)
        if quant == "all":
            return all(selection_results[k] for k in matched_keys)
        return False
    return False


# ---------------------------------------------------------------------------
# Field Matching & Rule Compilation
# ---------------------------------------------------------------------------


def _match_single_value(
    field_val: str,
    expected: Any,
    *,
    match_type: str,
    cased: bool,
    compiled_re: Optional[re.Pattern[str]] = None,
) -> bool:
    """Match a single normalized record field value against one expected pattern."""
    if expected is None:
        return field_val == ""

    if match_type == "re":
        if compiled_re is None:
            return False
        return bool(compiled_re.search(field_val))

    exp_str = str(expected)
    hay = field_val if cased else field_val.lower()
    needle = exp_str if cased else exp_str.lower()

    if match_type == "contains":
        return needle in hay
    if match_type == "startswith":
        return hay.startswith(needle)
    if match_type == "endswith":
        return hay.endswith(needle)

    # Default exact match (with '*' wildcard support)
    if "*" in needle:
        flags = re.DOTALL if cased else (re.IGNORECASE | re.DOTALL)
        pat = "^" + re.escape(exp_str).replace(r"\*", ".*") + "$"
        return bool(re.match(pat, field_val, flags))
    return hay == needle


def _compile_field_spec(field_spec: str, expected_val: Any) -> Dict[str, Any]:
    """Parse field modifiers and pre-validate regexes for a single selection criterion."""
    parts = field_spec.split("|")
    field_name = parts[0].strip()
    modifiers = [p.strip().lower() for p in parts[1:] if p.strip()]

    cased = "cased" in modifiers
    require_all = "all" in modifiers

    match_type = "exact"
    for mod in modifiers:
        if mod in ("contains", "startswith", "endswith", "re"):
            match_type = mod
            break

    values = expected_val if isinstance(expected_val, list) else [expected_val]
    compiled_patterns: List[Optional[re.Pattern[str]]] = []

    if match_type == "re":
        flags = 0 if cased else re.IGNORECASE
        for item in values:
            pat_str = str(item)
            if len(pat_str) > MAX_REGEX_LENGTH:
                raise ValueError(
                    f"Regex pattern in '{field_spec}' exceeds max length ({MAX_REGEX_LENGTH} chars)"
                )
            try:
                compiled_patterns.append(re.compile(pat_str, flags))
            except re.error as exc:
                raise ValueError(f"Invalid regex in '{field_spec}': {exc}") from exc
    else:
        compiled_patterns = [None] * len(values)

    return {
        "field": field_name,
        "match_type": match_type,
        "cased": cased,
        "require_all": require_all,
        "values": values,
        "compiled_re": compiled_patterns,
    }


def _compile_selection(sel_name: str, sel_body: Any) -> Dict[str, Any]:
    """Compile a single detection selection block (dict, list of dicts, or keyword list)."""
    if isinstance(sel_body, dict):
        criteria = [_compile_field_spec(k, v) for k, v in sel_body.items()]
        return {"kind": "dict", "criteria": criteria}

    if isinstance(sel_body, list):
        if all(isinstance(item, dict) for item in sel_body):
            branches = [
                [_compile_field_spec(k, v) for k, v in item.items()]
                for item in sel_body
            ]
            return {"kind": "list_of_dicts", "branches": branches}
        # List of keyword strings -> match any against RawText
        return {
            "kind": "keywords",
            "keywords": [str(item).lower() for item in sel_body if item is not None],
        }

    raise ValueError(f"Unsupported selection structure for '{sel_name}'")


def _eval_criteria_dict(
    criteria: List[Dict[str, Any]], record: Dict[str, str]
) -> Tuple[bool, Dict[str, str]]:
    """Evaluate an AND-joined dict of compiled field criteria against a normalized record."""
    matched_fields: Dict[str, str] = {}
    for crit in criteria:
        field_name = crit["field"]
        field_val = record.get(field_name, "")
        match_type = crit["match_type"]
        cased = crit["cased"]
        require_all = crit["require_all"]
        values = crit["values"]
        compiled_re = crit["compiled_re"]

        if not values:
            return False, {}

        if require_all:
            ok = all(
                _match_single_value(
                    field_val,
                    val,
                    match_type=match_type,
                    cased=cased,
                    compiled_re=cre,
                )
                for val, cre in zip(values, compiled_re)
            )
        else:
            ok = any(
                _match_single_value(
                    field_val,
                    val,
                    match_type=match_type,
                    cased=cased,
                    compiled_re=cre,
                )
                for val, cre in zip(values, compiled_re)
            )

        if not ok:
            return False, {}

        if field_val:
            matched_fields[field_name] = field_val

    return True, matched_fields


def _eval_compiled_selection(
    compiled_sel: Dict[str, Any], record: Dict[str, str]
) -> Tuple[bool, Dict[str, str]]:
    kind = compiled_sel["kind"]
    if kind == "dict":
        return _eval_criteria_dict(compiled_sel["criteria"], record)
    if kind == "list_of_dicts":
        for branch in compiled_sel["branches"]:
            ok, mf = _eval_criteria_dict(branch, record)
            if ok:
                return True, mf
        return False, {}
    if kind == "keywords":
        raw_low = record.get("RawText", "").lower()
        for kw in compiled_sel["keywords"]:
            if kw and kw in raw_low:
                return True, {"RawText": record.get("RawText", "")[:240]}
        return False, {}
    return False, {}


def _extract_mitre_techniques(rule_dict: Dict[str, Any]) -> List[str]:
    """Extract MITRE ATT&CK technique IDs from mitre_techniques or Sigma tags."""
    out: List[str] = []
    seen: Set[str] = set()

    raw_mt = rule_dict.get("mitre_techniques")
    if isinstance(raw_mt, list):
        for item in raw_mt:
            val = str(item or "").strip().upper()
            if val and val not in seen:
                seen.add(val)
                out.append(val)

    raw_tags = rule_dict.get("tags")
    if isinstance(raw_tags, list):
        for tag in raw_tags:
            m = _MITRE_TAG_RE.match(str(tag or "").strip())
            if m:
                tech = m.group(1).upper()
                if tech not in seen:
                    seen.add(tech)
                    out.append(tech)

    return out


def _compile_rule(
    rule_dict: Any, *, builtin: bool, fallback_idx: int
) -> Dict[str, Any]:
    """Validate and compile a Sigma-Lite rule dictionary."""
    if not isinstance(rule_dict, dict):
        raise ValueError(f"Rule #{fallback_idx}: expected a rule object/mapping")

    title = str(rule_dict.get("title") or "").strip()
    if not title:
        raise ValueError(f"Rule #{fallback_idx}: missing required field 'title'")

    detection = rule_dict.get("detection")
    if not isinstance(detection, dict):
        raise ValueError(f"Rule '{title}': missing or invalid 'detection' block")

    condition = str(detection.get("condition") or "").strip()
    if not condition:
        raise ValueError(f"Rule '{title}': missing required field 'detection.condition'")

    # Parse condition AST
    tokens = _tokenize_condition(condition)
    try:
        condition_ast = _ConditionParser(tokens).parse()
    except _ConditionError as exc:
        raise ValueError(f"Rule '{title}': invalid condition '{condition}': {exc}") from exc

    # Compile selections (all keys in detection except 'condition' and 'timeframe')
    compiled_selections: Dict[str, Dict[str, Any]] = {}
    for sel_name, sel_body in detection.items():
        if sel_name in ("condition", "timeframe"):
            continue
        compiled_selections[sel_name] = _compile_selection(sel_name, sel_body)

    if not compiled_selections:
        raise ValueError(f"Rule '{title}': detection block has no selection criteria")

    rule_id = str(rule_dict.get("id") or f"custom-{fallback_idx:03d}").strip()
    raw_level = str(rule_dict.get("level") or "medium").strip().lower()
    if raw_level == "informational":
        level = "low"
    elif raw_level in _VALID_LEVELS:
        level = raw_level
    else:
        level = "medium"

    logsource = rule_dict.get("logsource")
    if not isinstance(logsource, dict):
        logsource = {}
    category = str(logsource.get("category") or "").strip().lower()

    raw_fp = rule_dict.get("falsepositives")
    if isinstance(raw_fp, list):
        falsepositives = [str(x).strip() for x in raw_fp if str(x or "").strip()]
    elif isinstance(raw_fp, str) and raw_fp.strip():
        falsepositives = [raw_fp.strip()]
    else:
        falsepositives = []

    return {
        "id": rule_id,
        "title": title,
        "level": level,
        "description": str(rule_dict.get("description") or "").strip(),
        "mitre_techniques": _extract_mitre_techniques(rule_dict),
        "logsource": logsource,
        "category": category,
        "detection": detection,
        "falsepositives": falsepositives,
        "builtin": builtin,
        "_compiled_selections": compiled_selections,
        "_condition_ast": condition_ast,
    }


def parse_custom_rules(custom_rules_text: str) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Parse and compile custom Sigma rules from JSON or Minimal YAML text."""
    if not custom_rules_text or not custom_rules_text.strip():
        return [], []

    encoded_size = len(custom_rules_text.encode("utf-8"))
    if encoded_size > MAX_CUSTOM_RULES_BYTES:
        raise ValueError(
            f"Custom rules payload exceeds maximum allowed size of 1 MB ({encoded_size} bytes)."
        )

    text = custom_rules_text.lstrip("\ufeff").strip()
    raw_rules: List[Any] = []
    errors: List[str] = []

    if text.startswith("{") or text.startswith("["):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                if isinstance(parsed.get("rules"), list):
                    raw_rules = parsed["rules"]
                else:
                    raw_rules = [parsed]
            elif isinstance(parsed, list):
                raw_rules = parsed
            else:
                errors.append("Custom JSON rules must be an object or array of rule objects.")
        except json.JSONDecodeError as exc:
            errors.append(f"Invalid JSON in custom rules: {exc}")
            return [], errors
    else:
        raw_rules, yaml_errors = parse_minimal_sigma_yaml(text)
        errors.extend(yaml_errors)

    if len(raw_rules) > MAX_CUSTOM_RULES:
        errors.append(
            f"Custom rules count ({len(raw_rules)}) exceeds limit of {MAX_CUSTOM_RULES}; extra rules skipped."
        )
        raw_rules = raw_rules[:MAX_CUSTOM_RULES]

    compiled_rules: List[Dict[str, Any]] = []
    for idx, raw_rule in enumerate(raw_rules, start=1):
        try:
            compiled = _compile_rule(raw_rule, builtin=False, fallback_idx=idx)
            compiled_rules.append(compiled)
        except Exception as exc:
            errors.append(str(exc))

    return compiled_rules, errors


# ---------------------------------------------------------------------------
# Built-in High-Signal DFIR Rule Pack (21 Rules — FP & Blindness Balanced)
# ---------------------------------------------------------------------------

BUILTIN_SIGMA_RULES_RAW: Tuple[Dict[str, Any], ...] = (
    # 1. Encoded / Hidden PowerShell Execution
    {
        "id": "sigma-builtin-001",
        "title": "Encoded or Hidden PowerShell Execution",
        "level": "high",
        "description": "Detects PowerShell invoked with Base64 encoded commands (-enc/-encodedcommand/-e <b64>) or combined hidden window + execution policy bypass.",
        "mitre_techniques": ["T1059.001"],
        "logsource": {"category": "process_creation"},
        "detection": {
            "selection_img": {
                "Image|endswith": ["powershell.exe", "pwsh.exe"],
            },
            "selection_enc_flag": {
                "CommandLine|re": r"(?i)(?:^|\s)[-/](?:encodedcommand|enc|ec)\s+\S+",
            },
            "selection_short_e": {
                "CommandLine|re": r"(?i)(?:^|\s)[-/]e\s+[A-Za-z0-9+/]{16,}={0,2}(?:\s|$)",
            },
            "selection_hidden_bypass": {
                "CommandLine|re": r"(?i)(?:-[wW](?:indowstyle)?\s+hidden.*-(?:ep|exec(?:utionpolicy)?)\s+bypass|-(?:ep|exec(?:utionpolicy)?)\s+bypass.*-[wW](?:indowstyle)?\s+hidden)",
            },
            "condition": "selection_img and (selection_enc_flag or selection_short_e or selection_hidden_bypass)",
        },
        "falsepositives": ["Legitimate administrative deployment scripts using encoded commands"],
    },
    # 2. PowerShell Download Cradle
    {
        "id": "sigma-builtin-002",
        "title": "PowerShell Download Cradle Execution",
        "level": "critical",
        "description": "Detects PowerShell download cradles using WebClient DownloadString/DownloadFile or Invoke-WebRequest/irm piped into Invoke-Expression.",
        "mitre_techniques": ["T1059.001", "T1105"],
        "logsource": {"category": "process_creation"},
        "detection": {
            "selection_img": {
                "Image|endswith": ["powershell.exe", "pwsh.exe"],
            },
            "selection_webclient": {
                "CommandLine|contains": ["downloadstring", "downloadfile", "downloaddata", "net.webclient"],
            },
            "selection_iwr": {
                "CommandLine|contains": ["invoke-webrequest", "iwr ", "irm ", "invoke-restmethod"],
            },
            "selection_iex": {
                "CommandLine|contains": ["iex", "invoke-expression"],
            },
            "condition": "selection_img and (selection_webclient or (selection_iwr and selection_iex))",
        },
        "falsepositives": ["Developer package installers (e.g. Chocolatey/Scoop bootstrap scripts)"],
    },
    # 3. Shadow Copy / Recovery Deletion
    {
        "id": "sigma-builtin-003",
        "title": "Shadow Copy or System Recovery Deletion",
        "level": "critical",
        "description": "Detects ransomware-associated inhibition of system recovery via vssadmin, wmic shadowcopy, wbadmin, or bcdedit.",
        "mitre_techniques": ["T1490"],
        "logsource": {"category": "process_creation"},
        "detection": {
            "selection_vss": {
                "CommandLine|contains|all": ["vssadmin", "delete", "shadows"],
            },
            "selection_wmic": {
                "CommandLine|contains|all": ["shadowcopy", "delete"],
            },
            "selection_wbadmin": {
                "CommandLine|contains|all": ["wbadmin", "delete", "catalog"],
            },
            "selection_bcdedit_rec": {
                "CommandLine|contains|all": ["bcdedit", "recoveryenabled", "no"],
            },
            "selection_bcdedit_fail": {
                "CommandLine|contains|all": ["bcdedit", "ignoreallfailures"],
            },
            "condition": "1 of selection_*",
        },
        "falsepositives": ["Authorized backup maintenance scripts"],
    },
    # 4. Windows Event Log Clearing
    {
        "id": "sigma-builtin-004",
        "title": "Windows Event Log Clearing",
        "level": "critical",
        "description": "Detects clearing of Windows Security or System event logs via Event ID 1102/104, wevtutil cl, or Clear-EventLog.",
        "mitre_techniques": ["T1070.001"],
        "logsource": {},
        "detection": {
            "selection_eid": {
                "Category": "event_log",
                "EventID": ["1102", "104"],
            },
            "selection_wevtutil": {
                "CommandLine|re": r"(?i)\bwevtutil(?:\.exe)?\s+(?:cl|clear-log)\b",
            },
            "selection_ps_clear": {
                "CommandLine|contains": ["clear-eventlog", "remove-eventlog"],
            },
            "condition": "1 of selection_*",
        },
        "falsepositives": ["Planned log rotation by administrators"],
    },
    # 5. LSASS Memory Dumping / Credential Access
    {
        "id": "sigma-builtin-005",
        "title": "LSASS Memory Dumping or Credential Access",
        "level": "critical",
        "description": "Detects LSASS memory dumping via comsvcs.dll MiniDump, ProcDump, Mimikatz/NanoDump, or Sysmon Event ID 10 targeting lsass.exe.",
        "mitre_techniques": ["T1003.001"],
        "logsource": {},
        "detection": {
            "selection_comsvcs": {
                "CommandLine|contains|all": ["comsvcs", "minidump"],
            },
            "selection_procdump": {
                "CommandLine|contains|all": ["procdump", "lsass"],
            },
            "selection_tools": {
                "CommandLine|contains": ["sekurlsa", "lsadump", "nanodump", "pypykatz", "dumpert"],
            },
            "selection_sysmon10_details": {
                "Category": "event_log",
                "EventID": "10",
                "Details|contains": "lsass.exe",
            },
            "selection_sysmon10_target": {
                "Category": "event_log",
                "EventID": "10",
                "TargetFilename|endswith": "lsass.exe",
            },
            "condition": "1 of selection_*",
        },
        "falsepositives": ["Authorized EDR/AV telemetry agents inspecting LSASS (Sysmon EID 10)"],
    },
    # 6. Office / Script Host Spawning Shell
    {
        "id": "sigma-builtin-006",
        "title": "Office Application Spawning Command Shell or LOLBin",
        "level": "high",
        "description": "Detects Microsoft Office applications spawning PowerShell, cmd, mshta, wscript, or certutil (macro/phishing execution).",
        "mitre_techniques": ["T1566.001", "T1059"],
        "logsource": {"category": "process_creation"},
        "detection": {
            "selection_parent": {
                "ParentImage|endswith": [
                    "winword.exe",
                    "excel.exe",
                    "powerpnt.exe",
                    "outlook.exe",
                    "msaccess.exe",
                    "onenote.exe",
                    "eqnedt32.exe",
                ],
            },
            "selection_child": {
                "Image|endswith": [
                    "powershell.exe",
                    "pwsh.exe",
                    "cmd.exe",
                    "mshta.exe",
                    "wscript.exe",
                    "cscript.exe",
                    "certutil.exe",
                    "bitsadmin.exe",
                    "rundll32.exe",
                ],
            },
            "condition": "selection_parent and selection_child",
        },
        "falsepositives": ["Legitimate enterprise Excel/Word macros invoking helper scripts"],
    },
    # 7. Certutil Download / Decode Abuse
    {
        "id": "sigma-builtin-007",
        "title": "Certutil Download or Decode Abuse",
        "level": "high",
        "description": "Detects certutil.exe abused to download remote payloads (-urlcache/-split) or decode staged files (-decode).",
        "mitre_techniques": ["T1105", "T1140"],
        "logsource": {"category": "process_creation"},
        "detection": {
            "selection_img": {
                "Image|endswith": "certutil.exe",
            },
            "selection_flags": {
                "CommandLine|contains": [
                    "-urlcache",
                    "/urlcache",
                    "-decode",
                    "/decode",
                    "-decodehex",
                    "/decodehex",
                    "-split",
                    "/split",
                ],
            },
            "condition": "selection_img and selection_flags",
        },
        "falsepositives": ["Certificate troubleshooting by PKI administrators"],
    },
    # 8. MSHTA Remote / Script Execution
    {
        "id": "sigma-builtin-008",
        "title": "MSHTA Remote or Inline Script Execution",
        "level": "high",
        "description": "Detects mshta.exe executing remote URLs, inline JavaScript/VBScript, or payloads from user-writable staging directories.",
        "mitre_techniques": ["T1218.005"],
        "logsource": {"category": "process_creation"},
        "detection": {
            "selection_img": {
                "Image|endswith": "mshta.exe",
            },
            "selection_cmd": {
                "CommandLine|contains": [
                    "http://",
                    "https://",
                    "javascript:",
                    "vbscript:",
                    "\\temp\\",
                    "\\appdata\\",
                    "\\users\\public\\",
                ],
            },
            "condition": "selection_img and selection_cmd",
        },
        "falsepositives": ["Legacy internal HTA administrative tools"],
    },
    # 9. Bitsadmin Transfer Abuse
    {
        "id": "sigma-builtin-009",
        "title": "Bitsadmin File Transfer Abuse",
        "level": "high",
        "description": "Detects bitsadmin.exe used to transfer or stage remote payloads via /transfer or /addfile with HTTP URLs.",
        "mitre_techniques": ["T1197"],
        "logsource": {"category": "process_creation"},
        "detection": {
            "selection_img": {
                "Image|endswith": "bitsadmin.exe",
            },
            "selection_transfer": {
                "CommandLine|contains": ["/transfer", "-transfer"],
            },
            "selection_addfile": {
                "CommandLine|contains|all": ["/addfile", "http"],
            },
            "condition": "selection_img and (selection_transfer or selection_addfile)",
        },
        "falsepositives": ["Legacy software updaters using bitsadmin"],
    },
    # 10. Regsvr32 / Rundll32 Proxy Execution
    {
        "id": "sigma-builtin-010",
        "title": "Regsvr32 or Rundll32 Suspicious Proxy Execution",
        "level": "high",
        "description": "Detects Squiblydoo (regsvr32 scrobj.dll/URL) or rundll32 executing scripts or DLLs from Temp/Public directories.",
        "mitre_techniques": ["T1218.010", "T1218.011"],
        "logsource": {"category": "process_creation"},
        "detection": {
            "selection_regsvr": {
                "Image|endswith": "regsvr32.exe",
                "CommandLine|contains": ["scrobj.dll", "http://", "https://", "/i:http", "-i:http"],
            },
            "selection_rundll": {
                "Image|endswith": "rundll32.exe",
                "CommandLine|contains": [
                    "javascript:",
                    "vbscript:",
                    "\\temp\\",
                    "\\users\\public\\",
                    "http://",
                    "https://",
                ],
            },
            "condition": "selection_regsvr or selection_rundll",
        },
        "falsepositives": ["Installers temporarily registering DLLs from Temp"],
    },
    # 11. Windows Defender Tampering / Exclusion Abuse
    {
        "id": "sigma-builtin-011",
        "title": "Windows Defender Tampering or Exclusion Abuse",
        "level": "high",
        "description": "Detects Windows Defender real-time protection disabled (Event ID 5001) or Defender exclusions/disabling via Add-MpPreference/Set-MpPreference.",
        "mitre_techniques": ["T1562.001"],
        "logsource": {},
        "detection": {
            "selection_eid": {
                "Category": "event_log",
                "EventID": ["5001", "5010", "5012"],
            },
            "selection_excl": {
                "CommandLine|contains|all": ["add-mppreference", "-exclusion"],
            },
            "selection_disable_rt": {
                "CommandLine|contains|all": ["set-mppreference", "-disablerealtimemonitoring"],
            },
            "selection_disable_ioav": {
                "CommandLine|contains|all": ["set-mppreference", "-disableioavprotection"],
            },
            "condition": "1 of selection_*",
        },
        "falsepositives": ["Authorized AV migration or enterprise exclusion provisioning"],
    },
    # 12. Suspicious Service Installation
    {
        "id": "sigma-builtin-012",
        "title": "Suspicious Windows Service Installation",
        "level": "high",
        "description": "Detects Event ID 7045/4697 service installations executing from Temp/AppData/Public or invoking PowerShell, cmd /c, or mshta.",
        "mitre_techniques": ["T1543.003"],
        "logsource": {"category": "event_log"},
        "detection": {
            "selection_eid": {
                "EventID": ["7045", "4697"],
            },
            "selection_susp": {
                "RawText|contains": [
                    "\\temp\\",
                    "\\appdata\\",
                    "\\users\\public\\",
                    "powershell",
                    "cmd /c",
                    "cmd.exe /c",
                    "mshta",
                    "wscript",
                    "cscript",
                    "%comspec%",
                ],
            },
            "condition": "selection_eid and selection_susp",
        },
        "falsepositives": ["Transient installer services extracting into Temp"],
    },
    # 13. Suspicious Persistence in Staging / LOLBin
    {
        "id": "sigma-builtin-013",
        "title": "Suspicious Persistence in Staging Path or LOLBin",
        "level": "high",
        "description": "Detects persistence entries pointing to Temp, AppData\\Local\\Temp, Users\\Public, or invoking LOLBins (PowerShell, mshta, wscript).",
        "mitre_techniques": ["T1547.001"],
        "logsource": {"category": "persistence"},
        "detection": {
            "selection_susp": {
                "RawText|contains": [
                    "\\temp\\",
                    "\\appdata\\local\\temp\\",
                    "\\users\\public\\",
                    "powershell",
                    "mshta",
                    "wscript",
                    "cscript",
                    "rundll32",
                    "regsvr32",
                    "certutil",
                ],
            },
            "condition": "selection_susp",
        },
        "falsepositives": ["Custom logon scripts using PowerShell or WScript"],
    },
    # 14. Local Account Creation / Privileged Group Addition
    {
        "id": "sigma-builtin-014",
        "title": "Local Account Creation or Privileged Group Modification",
        "level": "medium",
        "description": "Detects local user creation or privileged group additions via Security Event IDs 4720/4728/4732 or net user / net localgroup commands.",
        "mitre_techniques": ["T1136.001", "T1098"],
        "logsource": {},
        "detection": {
            "selection_eid": {
                "Category": "event_log",
                "EventID": ["4720", "4728", "4732"],
            },
            "selection_net_user": {
                "CommandLine|re": r"(?i)\bnet1?(?:\.exe)?\s+user\s+\S+.*\/add\b",
            },
            "selection_net_admin": {
                "CommandLine|re": r"(?i)\bnet1?(?:\.exe)?\s+localgroup\s+.*administrators.*\/add\b",
            },
            "condition": "1 of selection_*",
        },
        "falsepositives": ["Legitimate IT onboarding or helpdesk account provisioning"],
    },
    # 15. WMI / Scheduled Task Suspicious Execution
    {
        "id": "sigma-builtin-015",
        "title": "Suspicious WMI or Scheduled Task Execution",
        "level": "high",
        "description": "Detects WMI process creation (wmic process call create) or schtasks /create launching shells or binaries in staging paths.",
        "mitre_techniques": ["T1047", "T1053.005"],
        "logsource": {"category": "process_creation"},
        "detection": {
            "selection_wmic": {
                "CommandLine|contains|all": ["wmic", "process", "call", "create"],
            },
            "selection_schtasks_create": {
                "CommandLine|contains|all": ["schtasks", "/create"],
            },
            "selection_schtasks_payload": {
                "CommandLine|contains": [
                    "powershell",
                    "cmd",
                    "mshta",
                    "wscript",
                    "cscript",
                    "\\temp\\",
                    "\\users\\public\\",
                    "\\appdata\\",
                ],
            },
            "condition": "selection_wmic or (selection_schtasks_create and selection_schtasks_payload)",
        },
        "falsepositives": ["Administrative maintenance scheduled tasks"],
    },
    # 16. LOLBin Outbound Public Network Connection
    {
        "id": "sigma-builtin-016",
        "title": "LOLBin Outbound Public Network Connection",
        "level": "high",
        "description": "Detects living-off-the-land binaries (PowerShell, cmd, rundll32, mshta, certutil, wscript) connecting to public Internet IP addresses (excludes loopback/RFC1918).",
        "mitre_techniques": ["T1105", "T1071"],
        "logsource": {"category": "network_connection"},
        "detection": {
            "selection_lolbin": {
                "Image|endswith": [
                    "powershell.exe",
                    "pwsh.exe",
                    "cmd.exe",
                    "rundll32.exe",
                    "mshta.exe",
                    "certutil.exe",
                    "wscript.exe",
                    "cscript.exe",
                    "regsvr32.exe",
                    "bitsadmin.exe",
                ],
            },
            "selection_public": {
                "DestinationIsPublic": "true",
            },
            "condition": "selection_lolbin and selection_public",
        },
        "falsepositives": ["PowerShell Gallery module updates or authorized cloud automation scripts"],
    },
    # 17. ClickFix / RunMRU & PSReadLine Suspicious Command
    {
        "id": "sigma-builtin-017",
        "title": "Suspicious Command in Execution Artifacts (ClickFix / RunMRU / PSReadLine)",
        "level": "high",
        "description": "Detects suspicious download/execution commands (mshta, irm, iwr, certutil -urlcache, -enc) recorded in RunMRU, PSReadLine, or execution artifacts.",
        "mitre_techniques": ["T1204.002"],
        "logsource": {"category": "execution_artifact"},
        "detection": {
            "selection_cmd": {
                "RawText|contains": [
                    "mshta",
                    "irm ",
                    "iwr ",
                    "invoke-webrequest",
                    "invoke-restmethod",
                    "certutil -urlcache",
                    "certutil /urlcache",
                    "-enc ",
                    "-encodedcommand",
                    "downloadstring",
                ],
            },
            "condition": "selection_cmd",
        },
        "falsepositives": ["Security researchers or admins testing commands interactively"],
    },
    # 18. Uninstalled RMM / Tunneling Remnant Detected
    {
        "id": "sigma-builtin-018",
        "title": "Uninstalled RMM or Tunneling Tool Remnant Detected",
        "level": "high",
        "description": "Detects uninstalled RMM remnants (possible attacker cleanup/anti-forensics) or presence of tunneling tools (ngrok, cloudflared, chisel, etc.).",
        "mitre_techniques": ["T1219", "T1572", "T1070.004"],
        "logsource": {"category": "rmm_remnant"},
        "detection": {
            "selection_uninstalled": {
                "Status": "remnant_uninstalled",
            },
            "selection_tunnel": {
                "Details|contains": "tunnel",
            },
            "condition": "selection_uninstalled or selection_tunnel",
        },
        "falsepositives": ["Previously decommissioned corporate remote support tools"],
    },
    # 19. Active Reconnaissance / AD Credential Tooling
    {
        "id": "sigma-builtin-019",
        "title": "Active Directory Reconnaissance or Credential Tooling",
        "level": "high",
        "description": "Detects AD trust enumeration (nltest /domain_trusts) or well-known offensive AD/credential tools (SharpHound, BloodHound, Rubeus, AdFind, Mimikatz).",
        "mitre_techniques": ["T1082", "T1087"],
        "logsource": {"category": "process_creation"},
        "detection": {
            "selection_nltest": {
                "CommandLine|contains|all": ["nltest", "/domain_trusts"],
            },
            "selection_tools": {
                "RawText|contains": [
                    "sharphound",
                    "bloodhound",
                    "rubeus",
                    "adfind",
                    "mimikatz",
                ],
            },
            "condition": "selection_nltest or selection_tools",
        },
        "falsepositives": ["Authorized red team assessments or AD domain troubleshooting"],
    },
    # 20. Firewall Tampering / Netsh PortProxy Pivot
    {
        "id": "sigma-builtin-020",
        "title": "Windows Firewall Tampering or Netsh PortProxy Pivot",
        "level": "high",
        "description": "Detects disabling Windows Firewall via netsh advfirewall or establishing lateral movement tunnels with netsh interface portproxy add.",
        "mitre_techniques": ["T1562.004", "T1090"],
        "logsource": {"category": "process_creation"},
        "detection": {
            "selection_fw_off": {
                "CommandLine|contains|all": ["netsh", "advfirewall", "state off"],
            },
            "selection_portproxy": {
                "CommandLine|contains|all": ["netsh", "interface", "portproxy", "add"],
            },
            "condition": "selection_fw_off or selection_portproxy",
        },
        "falsepositives": ["Authorized network troubleshooting or lab port forwarding"],
    },
    # 21. Registry SAM / SECURITY Hive Save
    {
        "id": "sigma-builtin-021",
        "title": "Registry SAM, SYSTEM, or SECURITY Hive Export",
        "level": "critical",
        "description": "Detects reg.exe save dumping sensitive credential hives (HKLM\\SAM, HKLM\\SYSTEM, HKLM\\SECURITY) for offline password cracking.",
        "mitre_techniques": ["T1003.002"],
        "logsource": {"category": "process_creation"},
        "detection": {
            "selection_reg": {
                "CommandLine|contains|all": ["reg", "save"],
            },
            "selection_hive": {
                "CommandLine|contains": [
                    "hklm\\sam",
                    "hklm\\system",
                    "hklm\\security",
                    "hkey_local_machine\\sam",
                    "hkey_local_machine\\system",
                    "hkey_local_machine\\security",
                ],
            },
            "condition": "selection_reg and selection_hive",
        },
        "falsepositives": ["Offline forensic backup utilities"],
    },
)

_COMPILED_BUILTIN_RULES: Tuple[Dict[str, Any], ...] = tuple(
    _compile_rule(rule, builtin=True, fallback_idx=i)
    for i, rule in enumerate(BUILTIN_SIGMA_RULES_RAW, start=1)
)


def list_builtin_rules() -> List[Dict[str, Any]]:
    """Return metadata list of all built-in Sigma-Lite rules."""
    return [
        {
            "id": r["id"],
            "title": r["title"],
            "level": r["level"],
            "category": r["category"] or "any",
            "mitre_techniques": list(r["mitre_techniques"]),
            "description": r["description"],
        }
        for r in _COMPILED_BUILTIN_RULES
    ]


# ---------------------------------------------------------------------------
# scan_context Normalization into Sigma-Compatible Flat Records
# ---------------------------------------------------------------------------


def _str_val(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, list):
        return " ".join(str(x) for x in val if x is not None).strip()
    return str(val).strip()


def _make_record(
    *,
    source_module: str,
    category: str,
    image: str = "",
    parent_image: str = "",
    command_line: str = "",
    event_id: str = "",
    channel: str = "",
    target_filename: str = "",
    destination_ip: str = "",
    destination_hostname: str = "",
    destination_port: str = "",
    service_name: str = "",
    registry_key: str = "",
    tool_name: str = "",
    status: str = "",
    user: str = "",
    details: str = "",
    timestamp: str = "",
    extra_raw: str = "",
) -> Dict[str, str]:
    dest_is_public = "true" if _is_public_ip(destination_ip) else "false"
    parts = [
        image,
        parent_image,
        command_line,
        event_id,
        channel,
        target_filename,
        destination_ip,
        destination_hostname,
        destination_port,
        service_name,
        registry_key,
        tool_name,
        status,
        user,
        details,
        extra_raw,
    ]
    raw_text = " | ".join(p for p in parts if p)
    return {
        "SourceModule": source_module,
        "Category": category,
        "Image": image,
        "ParentImage": parent_image,
        "CommandLine": command_line,
        "EventID": event_id,
        "Channel": channel,
        "TargetFilename": target_filename,
        "DestinationIp": destination_ip,
        "DestinationHostname": destination_hostname,
        "DestinationPort": destination_port,
        "DestinationIsPublic": dest_is_public,
        "ServiceName": service_name,
        "RegistryKey": registry_key,
        "ToolName": tool_name,
        "Status": status,
        "User": user,
        "Details": details,
        "Timestamp": timestamp,
        "RawText": raw_text,
    }


def _collect_items(container: Any, keys: Sequence[str]) -> List[Dict[str, Any]]:
    """Extract a flat list of dict items from a list or dict wrapper."""
    out: List[Dict[str, Any]] = []
    if isinstance(container, list):
        out.extend(x for x in container if isinstance(x, dict))
    elif isinstance(container, dict):
        matched_any = False
        for key in keys:
            val = container.get(key)
            if isinstance(val, list):
                matched_any = True
                out.extend(x for x in val if isinstance(x, dict))
        if not matched_any and container:
            # Single record dict fallback
            out.append(container)
    return out


def _normalize_process_item(
    item: Dict[str, Any], source_module: str, parent_fallback: str = ""
) -> Dict[str, str]:
    image = _str_val(
        item.get("Image")
        or item.get("exe")
        or item.get("path")
        or item.get("image")
        or item.get("name")
        or item.get("process_name")
    )
    parent = _str_val(
        item.get("ParentImage")
        or item.get("parent_image")
        or item.get("parent_exe")
        or item.get("parent_name")
        or item.get("parent")
        or parent_fallback
    )
    cmdline = _str_val(
        item.get("CommandLine")
        or item.get("cmdline")
        or item.get("command_line")
        or item.get("command")
    )
    return _make_record(
        source_module=source_module,
        category="process_creation",
        image=image,
        parent_image=parent,
        command_line=cmdline,
        user=_str_val(item.get("User") or item.get("user") or item.get("username")),
        details=_str_val(item.get("details") or item.get("detail") or item.get("title")),
        timestamp=_str_val(item.get("timestamp") or item.get("create_time") or item.get("Timestamp")),
    )


def _collect_live_processes() -> List[Dict[str, str]]:
    """Read-only lightweight live process snapshot when scan_context has no processes."""
    if psutil is None:
        return []
    raw_procs: List[Dict[str, Any]] = []
    pid_to_exe: Dict[int, str] = {}
    try:
        proc_iter = psutil.process_iter(["pid", "ppid", "name", "exe", "cmdline", "username"])
    except Exception:
        return []

    while True:
        try:
            proc = next(proc_iter)
        except StopIteration:
            break
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            continue
        except Exception:
            break

        try:
            info = proc.info if isinstance(proc.info, dict) else {}
            pid = info.get("pid")
            ppid = info.get("ppid")
            name = _str_val(info.get("name"))
            exe = _str_val(info.get("exe"))
            cmdline = _str_val(info.get("cmdline"))
            username = _str_val(info.get("username"))
            if isinstance(pid, int):
                pid_to_exe[pid] = exe or name
            raw_procs.append(
                {
                    "pid": pid,
                    "ppid": ppid,
                    "exe": exe or name,
                    "cmdline": cmdline,
                    "username": username,
                }
            )
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            continue
        except Exception:
            continue

    records: List[Dict[str, str]] = []
    for p in raw_procs:
        ppid = p.get("ppid")
        parent_img = pid_to_exe.get(ppid, "") if isinstance(ppid, int) else ""
        records.append(
            _make_record(
                source_module="live:processes",
                category="process_creation",
                image=p["exe"],
                parent_image=parent_img,
                command_line=p["cmdline"],
                user=p["username"],
            )
        )
    return records


def normalize_scan_context(
    scan_context: Optional[Dict[str, Any]],
    *,
    include_live: bool = True,
) -> Tuple[List[Dict[str, str]], List[str]]:
    """Normalize scan_context sections into Sigma-compatible flat records."""
    records: List[Dict[str, str]] = []
    sources_evaluated: List[str] = []
    has_process_records = False

    if isinstance(scan_context, dict):
        # 1. Processes & Process Tree
        for key in ("processes", "processTree", "process_tree"):
            ctx = scan_context.get(key)
            if not isinstance(ctx, (dict, list)):
                continue
            added = 0
            if isinstance(ctx, dict) and isinstance(ctx.get("roots"), list):
                stack: List[Tuple[Dict[str, Any], str]] = [
                    (node, "") for node in ctx["roots"] if isinstance(node, dict)
                ]
                visited = 0
                while stack and visited < 5000:
                    node, parent_img = stack.pop()
                    visited += 1
                    rec = _normalize_process_item(node, "processes", parent_fallback=parent_img)
                    records.append(rec)
                    added += 1
                    children = node.get("children")
                    if isinstance(children, list):
                        this_img = rec["Image"]
                        for ch in children:
                            if isinstance(ch, dict):
                                stack.append((ch, this_img))
            else:
                for item in _collect_items(ctx, ("processes", "items", "nodes", "results")):
                    records.append(_normalize_process_item(item, "processes"))
                    added += 1
            if added > 0:
                has_process_records = True
                if "processes" not in sources_evaluated:
                    sources_evaluated.append("processes")

        # 2. Anomalies (findings + optional persistence_entries)
        for key in ("anomalies", "anomaly_scan"):
            ctx = scan_context.get(key)
            if not isinstance(ctx, (dict, list)):
                continue
            added_anom = 0
            if isinstance(ctx, dict) and isinstance(ctx.get("persistence_entries"), list):
                for item in ctx["persistence_entries"]:
                    if not isinstance(item, dict):
                        continue
                    records.append(
                        _make_record(
                            source_module="persistence",
                            category="persistence",
                            image=_str_val(item.get("path") or item.get("exe") or item.get("target")),
                            command_line=_str_val(item.get("command") or item.get("cmdline") or item.get("value")),
                            registry_key=_str_val(item.get("registry_key") or item.get("key") or item.get("location")),
                            service_name=_str_val(item.get("service_name") or item.get("name")),
                            details=_str_val(item.get("detail") or item.get("details") or item.get("evidence")),
                            timestamp=_str_val(item.get("timestamp")),
                        )
                    )
                    added_anom += 1
                if added_anom > 0 and "persistence" not in sources_evaluated:
                    sources_evaluated.append("persistence")

            anom_items = (
                [x for x in ctx if isinstance(x, dict)]
                if isinstance(ctx, list)
                else _collect_items(ctx, ("findings", "anomalies", "items", "entries"))
            )
            anom_proc_added = 0
            for item in anom_items:
                records.append(_normalize_process_item(item, "anomalies"))
                anom_proc_added += 1
            if anom_proc_added > 0:
                has_process_records = True
                if "anomalies" not in sources_evaluated:
                    sources_evaluated.append("anomalies")

        # 3. Event Logs
        for key in ("events", "eventLogs", "event_logs"):
            ctx = scan_context.get(key)
            if not isinstance(ctx, (dict, list)):
                continue
            items = _collect_items(ctx, ("events", "logs", "items", "records"))
            if items:
                if "events" not in sources_evaluated:
                    sources_evaluated.append("events")
            for item in items:
                eid = _str_val(
                    item.get("EventID")
                    if item.get("EventID") is not None
                    else (
                        item.get("event_id")
                        if item.get("event_id") is not None
                        else item.get("id")
                    )
                )
                details = _str_val(
                    item.get("Details")
                    or item.get("details")
                    or item.get("message")
                    or item.get("description")
                    or item.get("summary")
                )
                cmdline = _str_val(
                    item.get("CommandLine")
                    or item.get("cmdline")
                    or item.get("command_line")
                    or item.get("command")
                    or item.get("service_file_name")
                    or item.get("image_path")
                )
                records.append(
                    _make_record(
                        source_module="events",
                        category="event_log",
                        image=_str_val(item.get("Image") or item.get("image") or item.get("process_name") or item.get("exe")),
                        parent_image=_str_val(item.get("ParentImage") or item.get("parent_image") or item.get("parent_process")),
                        command_line=cmdline,
                        event_id=eid,
                        channel=_str_val(item.get("Channel") or item.get("channel") or item.get("log_name") or item.get("source")),
                        target_filename=_str_val(item.get("TargetFilename") or item.get("target_filename") or item.get("target_image") or item.get("path")),
                        service_name=_str_val(item.get("ServiceName") or item.get("service_name") or item.get("service")),
                        user=_str_val(item.get("User") or item.get("user") or item.get("account")),
                        details=details,
                        timestamp=_str_val(item.get("Timestamp") or item.get("timestamp") or item.get("time_created") or item.get("time")),
                    )
                )

        # 4. Persistence
        pers_ctx = scan_context.get("persistence")
        if isinstance(pers_ctx, (dict, list)):
            items = _collect_items(pers_ctx, ("persistence_entries", "entries", "items", "findings"))
            if items:
                if "persistence" not in sources_evaluated:
                    sources_evaluated.append("persistence")
            for item in items:
                records.append(
                    _make_record(
                        source_module="persistence",
                        category="persistence",
                        image=_str_val(item.get("Image") or item.get("path") or item.get("exe") or item.get("target")),
                        command_line=_str_val(item.get("CommandLine") or item.get("command") or item.get("cmdline") or item.get("value")),
                        registry_key=_str_val(item.get("RegistryKey") or item.get("registry_key") or item.get("key") or item.get("location")),
                        service_name=_str_val(item.get("ServiceName") or item.get("service_name") or item.get("name")),
                        user=_str_val(item.get("User") or item.get("user")),
                        details=_str_val(item.get("Details") or item.get("details") or item.get("detail") or item.get("evidence")),
                        timestamp=_str_val(item.get("Timestamp") or item.get("timestamp")),
                    )
                )

        # 5. Execution Artifacts (RunMRU, PSReadLine, Prefetch, ShimCache, etc.)
        for key in ("artifacts", "executionArtifacts", "execution_artifacts"):
            ctx = scan_context.get(key)
            if not isinstance(ctx, (dict, list)):
                continue
            items = _collect_items(
                ctx,
                ("artifacts", "items", "entries", "run_mru", "psreadline", "prefetch", "shimcache", "amcache", "bam", "userassist"),
            )
            if items:
                if "artifacts" not in sources_evaluated:
                    sources_evaluated.append("artifacts")
            for item in items:
                records.append(
                    _make_record(
                        source_module="artifacts",
                        category="execution_artifact",
                        image=_str_val(item.get("Image") or item.get("image") or item.get("exe") or item.get("name")),
                        command_line=_str_val(item.get("CommandLine") or item.get("command") or item.get("cmdline") or item.get("value") or item.get("entry") or item.get("text")),
                        target_filename=_str_val(item.get("TargetFilename") or item.get("path") or item.get("file_path") or item.get("target")),
                        user=_str_val(item.get("User") or item.get("user")),
                        details=_str_val(item.get("Details") or item.get("details") or item.get("description") or item.get("source") or item.get("type")),
                        timestamp=_str_val(item.get("Timestamp") or item.get("timestamp") or item.get("last_run")),
                    )
                )

        # 6. Network Connections
        for key in ("network", "network_monitor"):
            ctx = scan_context.get(key)
            if not isinstance(ctx, (dict, list)):
                continue
            items = _collect_items(ctx, ("records", "connections", "live_connections", "items"))
            if items:
                if "network" not in sources_evaluated:
                    sources_evaluated.append("network")
            for item in items:
                records.append(
                    _make_record(
                        source_module="network",
                        category="network_connection",
                        image=_str_val(item.get("Image") or item.get("process_name") or item.get("exe") or item.get("name")),
                        destination_ip=_str_val(item.get("DestinationIp") or item.get("remote_ip") or item.get("dst_ip") or item.get("ip")),
                        destination_hostname=_str_val(item.get("DestinationHostname") or item.get("domain") or item.get("hostname") or item.get("remote_host")),
                        destination_port=_str_val(item.get("DestinationPort") or item.get("remote_port") or item.get("dst_port") or item.get("port")),
                        status=_str_val(item.get("Status") or item.get("status") or item.get("state")),
                        details=_str_val(item.get("Details") or item.get("details") or item.get("protocol")),
                        timestamp=_str_val(item.get("Timestamp") or item.get("last_seen") or item.get("timestamp")),
                    )
                )

        # 7. Web & DNS History
        for key in ("webHistory", "web_history", "web_dns_history"):
            ctx = scan_context.get(key)
            if not isinstance(ctx, (dict, list)):
                continue
            items = _collect_items(
                ctx,
                ("dns_cache", "dns_entries", "dns", "browser_history", "history", "entries", "visits", "downloads"),
            )
            if items:
                if "webHistory" not in sources_evaluated:
                    sources_evaluated.append("webHistory")
            for item in items:
                records.append(
                    _make_record(
                        source_module="webHistory",
                        category="web_dns",
                        destination_hostname=_str_val(item.get("DestinationHostname") or item.get("entry") or item.get("domain") or item.get("hostname") or item.get("host")),
                        destination_ip=_str_val(item.get("DestinationIp") or item.get("data") or item.get("ip") or item.get("address")),
                        target_filename=_str_val(item.get("TargetFilename") or item.get("target_path") or item.get("filename") or item.get("file_path")),
                        details=_str_val(item.get("url") or item.get("title") or item.get("details")),
                        timestamp=_str_val(item.get("Timestamp") or item.get("timestamp") or item.get("visit_time")),
                    )
                )

        # 8. RMM & Tunneling Remnants
        for key in ("rmmRemnants", "rmm_remnants"):
            ctx = scan_context.get(key)
            if not isinstance(ctx, (dict, list)):
                continue
            items = _collect_items(ctx, ("findings", "items", "remnants"))
            if items:
                if "rmmRemnants" not in sources_evaluated:
                    sources_evaluated.append("rmmRemnants")
            for item in items:
                rmm_cat = _str_val(item.get("category"))
                ev_sum = _str_val(item.get("evidence_summary") or item.get("details") or item.get("detail"))
                combined_details = f"[{rmm_cat}] {ev_sum}".strip() if rmm_cat else ev_sum
                art_paths: List[str] = []
                if isinstance(item.get("artifacts"), list):
                    for art in item["artifacts"][:5]:
                        if isinstance(art, dict):
                            loc = _str_val(art.get("location") or art.get("path") or art.get("detail"))
                            if loc:
                                art_paths.append(loc)
                records.append(
                    _make_record(
                        source_module="rmmRemnants",
                        category="rmm_remnant",
                        tool_name=_str_val(item.get("ToolName") or item.get("tool_name") or item.get("name")),
                        status=_str_val(item.get("Status") or item.get("status")),
                        target_filename=art_paths[0] if art_paths else _str_val(item.get("path")),
                        details=combined_details,
                        extra_raw=" ; ".join(art_paths),
                        timestamp=_str_val(item.get("Timestamp") or item.get("timestamp")),
                    )
                )

        # 9. Signatures
        for key in ("signatures", "signature_check"):
            ctx = scan_context.get(key)
            if not isinstance(ctx, (dict, list)):
                continue
            items = _collect_items(ctx, ("files", "processes", "items", "results"))
            if items:
                if "signatures" not in sources_evaluated:
                    sources_evaluated.append("signatures")
            for item in items:
                records.append(
                    _make_record(
                        source_module="signatures",
                        category="signature",
                        image=_str_val(item.get("Image") or item.get("path") or item.get("file_path") or item.get("exe") or item.get("name")),
                        status=_str_val(item.get("Status") or item.get("status") or item.get("signature_status")),
                        details=_str_val(item.get("publisher") or item.get("signer") or item.get("details")),
                        timestamp=_str_val(item.get("Timestamp") or item.get("timestamp")),
                    )
                )

    # Lightweight read-only live process fallback when include_live=True and no process context exists
    if include_live and not has_process_records:
        live_recs = _collect_live_processes()
        if live_recs:
            records.extend(live_recs)
            sources_evaluated.append("live:processes")

    return records, sources_evaluated


# ---------------------------------------------------------------------------
# Rule Evaluation Engine
# ---------------------------------------------------------------------------


def _rule_applies_to_record(rule: Dict[str, Any], record: Dict[str, str]) -> bool:
    """Check if a rule's logsource.category matches the normalized record."""
    rule_cat = rule.get("category") or ""
    if not rule_cat:
        return True
    rec_cat = record.get("Category", "")
    if rule_cat == rec_cat:
        return True
    # Process creation rules also evaluate Windows Process Creation / ScriptBlock event logs
    if rule_cat == "process_creation" and rec_cat == "event_log":
        if record.get("EventID") in ("1", "4688", "4104"):
            return True
    return False


def _build_evidence_text(record: Dict[str, str], matched_fields: Dict[str, str]) -> str:
    """Build a concise, human-readable evidence string from a matched record."""
    cat = record.get("Category", "")
    if cat == "process_creation":
        parts = []
        if record.get("ParentImage"):
            parts.append(f"Parent={record['ParentImage']}")
        if record.get("Image"):
            parts.append(f"Image={record['Image']}")
        if record.get("CommandLine"):
            parts.append(f"Cmd={record['CommandLine']}")
        if parts:
            return " | ".join(parts)[:500]
    elif cat == "event_log":
        parts = []
        if record.get("EventID"):
            parts.append(f"EventID={record['EventID']}")
        if record.get("Channel"):
            parts.append(f"Channel={record['Channel']}")
        if record.get("ServiceName"):
            parts.append(f"Service={record['ServiceName']}")
        if record.get("CommandLine"):
            parts.append(f"Cmd={record['CommandLine']}")
        if record.get("Details"):
            parts.append(record["Details"])
        if parts:
            return " | ".join(parts)[:500]
    elif cat == "network_connection":
        img = record.get("Image") or "unknown"
        dst = record.get("DestinationIp") or record.get("DestinationHostname") or "unknown"
        port = record.get("DestinationPort")
        return f"{img} -> {dst}{(':' + port) if port else ''}"[:500]
    elif cat == "rmm_remnant":
        parts = [
            f"Tool={record['ToolName']}" if record.get("ToolName") else "",
            f"Status={record['Status']}" if record.get("Status") else "",
            record.get("Details", ""),
        ]
        txt = " | ".join(p for p in parts if p)
        if txt:
            return txt[:500]

    if matched_fields:
        return " | ".join(f"{k}={v}" for k, v in matched_fields.items())[:500]
    return record.get("RawText", "")[:500]


# ---------------------------------------------------------------------------
# Phase 4A.1 Enhancements: Base64 Decoding, Attack Chain & Coverage Analysis
# ---------------------------------------------------------------------------

_MAX_DECODED_PAYLOAD_LEN = 500

_PS_ENC_B64_RE = re.compile(
    r"""(?i)(?:^|[\s;|&])[-/](?:encodedcommand|enc|ec|e)\s+["']?([A-Za-z0-9+/=]{8,})["']?"""
)
_FROM_B64_RE = re.compile(
    r"""(?i)FromBase64String\(\s*["']([A-Za-z0-9+/=\s]{8,})["']\s*\)"""
)
_STANDALONE_B64_RE = re.compile(
    r"(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/]{20,}={0,2})(?![A-Za-z0-9+/=_-])"
)
_PURE_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def _has_bad_control_chars(text: str) -> bool:
    """Return True if text contains null bytes or non-whitespace C0/C1 control chars."""
    for ch in text:
        code = ord(ch)
        if code == 0:
            return True
        if code < 32 and ch not in ("\t", "\n", "\r"):
            return True
        if 0x7F <= code <= 0x9F:
            return True
    return False


def _printable_ratio(text: str) -> float:
    """Return fraction of printable/whitespace characters in text."""
    if not text:
        return 0.0
    printable = sum(
        1
        for ch in text
        if ch in ("\t", "\n", "\r") or (ch.isprintable() and ord(ch) < 0xD800)
    )
    return printable / len(text)


def _try_decode_base64_candidate(token: str, *, strict_standalone: bool = False) -> Optional[str]:
    """Safely decode a Base64 candidate (UTF-16LE first, then UTF-8) with noise filtering."""
    cleaned = re.sub(r"\s+", "", token or "")
    if not cleaned:
        return None
    if strict_standalone and _PURE_HEX_RE.fullmatch(cleaned):
        return None

    rem = len(cleaned) % 4
    if rem == 1:
        return None
    if rem in (2, 3):
        cleaned = cleaned + ("=" * (4 - rem))

    try:
        raw_bytes = base64.b64decode(cleaned, validate=False)
    except Exception:
        return None

    if not raw_bytes:
        return None

    decoded_text: Optional[str] = None

    # 1. Try UTF-16LE first (PowerShell -EncodedCommand standard).
    # Require even byte length and a significant presence of 0x00 high bytes so
    # plain UTF-8 ASCII payloads of even length are not misdecoded as CJK text.
    if len(raw_bytes) >= 4 and len(raw_bytes) % 2 == 0:
        odd_null_ratio = sum(1 for b in raw_bytes[1::2] if b == 0) / (len(raw_bytes) // 2)
        if odd_null_ratio >= 0.30:
            try:
                cand_utf16 = raw_bytes.decode("utf-16-le")
                if (
                    len(cand_utf16.strip()) >= 4
                    and not _has_bad_control_chars(cand_utf16)
                    and _printable_ratio(cand_utf16) >= 0.85
                ):
                    decoded_text = cand_utf16
            except Exception:
                pass

    # 2. Fall back to UTF-8 with strict printable ratio & length guardrails.
    if decoded_text is None:
        try:
            cand_utf8 = raw_bytes.decode("utf-8")
            if (
                len(cand_utf8.strip()) >= 4
                and not _has_bad_control_chars(cand_utf8)
                and _printable_ratio(cand_utf8) >= 0.85
            ):
                decoded_text = cand_utf8
        except Exception:
            pass

    if decoded_text is None:
        return None

    masked = str(mask_user_path(decoded_text.strip()))
    if len(masked) > _MAX_DECODED_PAYLOAD_LEN:
        return masked[: _MAX_DECODED_PAYLOAD_LEN - 3] + "..."
    return masked


def _extract_decoded_payload(evidence: str, matched_fields: Dict[str, str]) -> Optional[str]:
    """Scan matched_fields (CommandLine, Details, RawText, ...) and evidence for Base64 payloads."""
    texts: List[str] = []
    seen_texts: Set[str] = set()

    for priority_key in ("CommandLine", "Details", "RawText"):
        val = matched_fields.get(priority_key)
        if isinstance(val, str) and val and val not in seen_texts:
            seen_texts.add(val)
            texts.append(val)

    if evidence and evidence not in seen_texts:
        seen_texts.add(evidence)
        texts.append(evidence)

    for k, val in matched_fields.items():
        if k in ("CommandLine", "Details", "RawText"):
            continue
        if isinstance(val, str) and val and val not in seen_texts:
            seen_texts.add(val)
            texts.append(val)

    seen_candidates: Set[str] = set()

    # Priority 1: PowerShell encoded flags (-enc, -encodedcommand, -ec, -e)
    for text in texts:
        for match in _PS_ENC_B64_RE.finditer(text):
            cand = match.group(1)
            if cand in seen_candidates:
                continue
            seen_candidates.add(cand)
            decoded = _try_decode_base64_candidate(cand, strict_standalone=False)
            if decoded is not None:
                return decoded

    # Priority 2: FromBase64String('...')
    for text in texts:
        for match in _FROM_B64_RE.finditer(text):
            cand = match.group(1)
            if cand in seen_candidates:
                continue
            seen_candidates.add(cand)
            decoded = _try_decode_base64_candidate(cand, strict_standalone=False)
            if decoded is not None:
                return decoded

    # Priority 3: Standalone Base64 blocks (>= 20 chars)
    for text in texts:
        for match in _STANDALONE_B64_RE.finditer(text):
            cand = match.group(1)
            if cand in seen_candidates:
                continue
            seen_candidates.add(cand)
            decoded = _try_decode_base64_candidate(cand, strict_standalone=True)
            if decoded is not None:
                return decoded

    return None


_KILL_CHAIN_TACTIC_ORDER: Tuple[str, ...] = (
    "Initial Access",
    "Execution",
    "Persistence",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Command and Control",
    "Impact",
)

_MITRE_TECHNIQUE_TO_TACTIC: Dict[str, str] = {
    # 1. Initial Access
    "T1566": "Initial Access",
    "T1190": "Initial Access",
    "T1091": "Initial Access",
    # 2. Execution
    "T1059": "Execution",
    "T1204": "Execution",
    "T1047": "Execution",
    "T1053": "Execution",
    "T1218": "Execution",
    # 3. Persistence
    "T1547": "Persistence",
    "T1543": "Persistence",
    "T1136": "Persistence",
    "T1098": "Persistence",
    # 4. Defense Evasion
    "T1562": "Defense Evasion",
    "T1070": "Defense Evasion",
    "T1140": "Defense Evasion",
    # 5. Credential Access
    "T1003": "Credential Access",
    # 6. Discovery
    "T1082": "Discovery",
    "T1087": "Discovery",
    # 7. Command and Control
    "T1071": "Command and Control",
    "T1105": "Command and Control",
    "T1197": "Command and Control",
    "T1219": "Command and Control",
    "T1572": "Command and Control",
    "T1090": "Command and Control",
    # 8. Impact
    "T1490": "Impact",
}


def _build_attack_chain(detections: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Correlate detected MITRE ATT&CK techniques into canonical kill-chain tactic stages."""
    stage_buckets: Dict[str, Dict[str, Any]] = {}

    for det_idx, det in enumerate(detections):
        techniques = det.get("mitre_techniques") or []
        level = str(det.get("level") or "medium").lower()
        title = str(det.get("title") or "")

        for raw_tech in techniques:
            tech = str(raw_tech or "").strip().upper()
            if not tech:
                continue
            parent_tech = tech.split(".", 1)[0]
            tactic = _MITRE_TECHNIQUE_TO_TACTIC.get(parent_tech)
            if not tactic:
                continue

            bucket = stage_buckets.get(tactic)
            if bucket is None:
                bucket = {
                    "tactic": tactic,
                    "techniques": [],
                    "_tech_set": set(),
                    "rule_titles": [],
                    "_title_set": set(),
                    "max_level": level,
                    "_det_indices": set(),
                }
                stage_buckets[tactic] = bucket

            if tech not in bucket["_tech_set"]:
                bucket["_tech_set"].add(tech)
                bucket["techniques"].append(tech)
            if title and title not in bucket["_title_set"]:
                bucket["_title_set"].add(title)
                bucket["rule_titles"].append(title)
            if _SEVERITY_RANK.get(level, 9) < _SEVERITY_RANK.get(bucket["max_level"], 9):
                bucket["max_level"] = level
            bucket["_det_indices"].add(det_idx)

    stages: List[Dict[str, Any]] = []
    for tactic in _KILL_CHAIN_TACTIC_ORDER:
        bucket = stage_buckets.get(tactic)
        if bucket is None:
            continue
        stages.append(
            {
                "tactic": tactic,
                "techniques": bucket["techniques"],
                "rule_titles": bucket["rule_titles"],
                "max_level": bucket["max_level"],
                "count": len(bucket["_det_indices"]),
            }
        )

    return {
        "detected": len(stages) >= 2,
        "stage_count": len(stages),
        "stages": stages,
        "chain_summary": " -> ".join(s["tactic"] for s in stages) if stages else "",
    }


_KNOWN_TELEMETRY_CATEGORIES: Tuple[str, ...] = (
    "process_creation",
    "event_log",
    "persistence",
    "execution_artifact",
    "network_connection",
    "web_dns",
    "rmm_remnant",
    "signature",
)

_CATEGORY_MODULE_HINTS: Dict[str, str] = {
    "process_creation": "Process Tree & Live Processes",
    "event_log": "Event Logs & Timeline",
    "persistence": "Anomaly & Persistence Scan",
    "execution_artifact": "Execution Artifacts (RunMRU / PSReadLine / Prefetch)",
    "network_connection": "Network Monitor",
    "web_dns": "Web & DNS History",
    "rmm_remnant": "RMM & Tunneling Remnants",
    "signature": "Signature Check",
}


def _build_coverage_analysis(
    rules: List[Dict[str, Any]], records: List[Dict[str, str]]
) -> Dict[str, Any]:
    """Analyze telemetry category coverage and rule blind spots."""
    category_counts: Dict[str, int] = {cat: 0 for cat in _KNOWN_TELEMETRY_CATEGORIES}
    for rec in records:
        cat = str(rec.get("Category") or "").strip().lower()
        if cat:
            category_counts[cat] = category_counts.get(cat, 0) + 1

    rules_with_telemetry = 0
    rules_blind_count = 0
    blind_by_cat: Dict[str, int] = {}

    for rule in rules:
        rcat = str(rule.get("category") or "").strip().lower()
        if not rcat or category_counts.get(rcat, 0) > 0:
            rules_with_telemetry += 1
        else:
            rules_blind_count += 1
            blind_by_cat[rcat] = blind_by_cat.get(rcat, 0) + 1

    covered_categories = [
        cat for cat in _KNOWN_TELEMETRY_CATEGORIES if category_counts.get(cat, 0) > 0
    ]
    for cat, cnt in category_counts.items():
        if cnt > 0 and cat not in covered_categories:
            covered_categories.append(cat)

    missing_categories = [
        cat for cat in _KNOWN_TELEMETRY_CATEGORIES if category_counts.get(cat, 0) == 0
    ]
    for cat in blind_by_cat:
        if cat not in missing_categories:
            missing_categories.append(cat)

    gaps = [
        {
            "category": cat,
            "module_hint": _CATEGORY_MODULE_HINTS.get(cat, cat),
            "unaudited_rules": cnt,
        }
        for cat, cnt in blind_by_cat.items()
    ]
    gaps.sort(key=lambda item: (-item["unaudited_rules"], item["category"]))

    return {
        "covered_categories": covered_categories,
        "missing_categories": missing_categories,
        "rules_with_telemetry": rules_with_telemetry,
        "rules_blind_count": rules_blind_count,
        "gaps": gaps,
    }


def evaluate_sigma_rules(
    scan_context: Optional[Dict[str, Any]] = None,
    custom_rules_text: Optional[str] = None,
    include_builtin: bool = True,
    include_live: bool = True,
) -> Dict[str, Any]:
    """Evaluate built-in and/or custom Sigma-Lite rules against scan_context (and optional live processes)."""
    started = time.perf_counter()

    rules: List[Dict[str, Any]] = []
    builtin_count = 0
    if include_builtin:
        rules.extend(_COMPILED_BUILTIN_RULES)
        builtin_count = len(_COMPILED_BUILTIN_RULES)

    custom_rules, rule_errors = parse_custom_rules(custom_rules_text or "")
    rules.extend(custom_rules)
    custom_count = len(custom_rules)

    records, sources_evaluated = normalize_scan_context(
        scan_context,
        include_live=include_live,
    )

    detections: List[Dict[str, Any]] = []
    seen_dedup: Set[Tuple[str, str]] = set()

    for rule in rules:
        compiled_sels = rule["_compiled_selections"]
        cond_ast = rule["_condition_ast"]

        for rec in records:
            if not _rule_applies_to_record(rule, rec):
                continue

            sel_results: Dict[str, bool] = {}
            matched_fields: Dict[str, str] = {}
            for sel_name, compiled_sel in compiled_sels.items():
                ok, mf = _eval_compiled_selection(compiled_sel, rec)
                sel_results[sel_name] = ok
                if ok and not sel_name.lower().startswith("filter"):
                    for k, v in mf.items():
                        if k not in matched_fields:
                            matched_fields[k] = v

            if not _eval_condition_ast(cond_ast, sel_results):
                continue

            evidence_raw = _build_evidence_text(rec, matched_fields)
            masked_evidence = str(mask_user_path(evidence_raw))
            masked_fields = mask_user_path(matched_fields)

            dedup_key = (rule["id"], masked_evidence.lower().strip())
            if dedup_key in seen_dedup:
                continue
            seen_dedup.add(dedup_key)

            decoded_payload = _extract_decoded_payload(evidence_raw, matched_fields)

            detections.append(
                {
                    "rule_id": rule["id"],
                    "title": rule["title"],
                    "level": rule["level"],
                    "builtin": rule["builtin"],
                    "mitre_techniques": list(rule["mitre_techniques"]),
                    "source_module": rec.get("SourceModule", ""),
                    "category": rec.get("Category", ""),
                    "timestamp": rec.get("Timestamp", ""),
                    "evidence": masked_evidence,
                    "matched_fields": masked_fields,
                    "decoded_payload": decoded_payload,
                    "falsepositives": list(rule["falsepositives"]),
                }
            )

    detections.sort(
        key=lambda d: (
            _SEVERITY_RANK.get(d["level"], 9),
            0 if d["builtin"] else 1,
            d["rule_id"],
            d["evidence"],
        )
    )

    critical_count = sum(1 for d in detections if d["level"] == "critical")
    high_count = sum(1 for d in detections if d["level"] == "high")
    medium_count = sum(1 for d in detections if d["level"] == "medium")
    low_count = sum(1 for d in detections if d["level"] == "low")

    attack_chain = _build_attack_chain(detections)
    coverage = _build_coverage_analysis(rules, records)

    elapsed = round(time.perf_counter() - started, 4)

    return {
        "status": "ok",
        "scan_duration_sec": elapsed,
        "summary": {
            "rules_loaded": len(rules),
            "builtin_rules_count": builtin_count,
            "custom_rules_count": custom_count,
            "records_evaluated": len(records),
            "total_detections": len(detections),
            "critical": critical_count,
            "high": high_count,
            "medium": medium_count,
            "low": low_count,
            "sources_evaluated": sources_evaluated,
        },
        "attack_chain": attack_chain,
        "coverage": coverage,
        "detections": detections,
        "rule_errors": rule_errors,
    }
