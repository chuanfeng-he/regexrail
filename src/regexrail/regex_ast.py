"""Pure-Python deterministic recursive-descent Regex AST Parser & Plain-English Explainer.

Uses zero private CPython internals (`sre_parse` / `re._parser`), ensuring 100%
forward-compatibility across Python 3.10 through 3.15+ while supporting Python,
PCRE, and JavaScript regular expression constructs (including Python 3.11+ atomic
groups `(?>...)` and possessive quantifiers `*+`, `++`, `?+`, `{m,n}+`).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal, TypeAlias

QuantifierMode = Literal["greedy", "lazy", "possessive"]
GroupKind = Literal["capture", "named", "non_capture", "atomic", "flags_scoped"]
LookDirection = Literal["ahead", "behind"]


class RegexSyntaxError(ValueError):
    """Raised when a regular expression pattern contains a syntax error."""

    def __init__(self, message: str, pattern: str = "", position: int = 0) -> None:
        self.detail = message
        self.pattern = pattern
        self.position = position
        super().__init__(f"{message} (at offset {position})")


@dataclass(frozen=True)
class LiteralNode:
    """Single literal character match."""

    char: str
    raw: str
    span: tuple[int, int]


@dataclass(frozen=True)
class DotNode:
    """Wildcard `.` match (any character except newline unless DOTALL `s` is active)."""

    span: tuple[int, int]


@dataclass(frozen=True)
class AnchorNode:
    """Zero-width boundary or string/line anchor (`^`, `$`, `\\b`, `\\B`, `\\A`, `\\Z`, `\\z`)."""

    kind: str
    raw: str
    span: tuple[int, int]


@dataclass(frozen=True)
class ShorthandNode:
    """Built-in character class shorthand (`\\d`, `\\D`, `\\w`, `\\W`, `\\s`, `\\S`)."""

    code: str
    span: tuple[int, int]


@dataclass(frozen=True)
class CharSingle:
    """Single character inside a `[...]` bracket expression."""

    char: str
    raw: str


@dataclass(frozen=True)
class CharRange:
    """Inclusive character range `start-end` inside a `[...]` bracket expression."""

    start: str
    end: str
    raw: str


@dataclass(frozen=True)
class CharShorthand:
    """Shorthand escape (`\\d`, `\\w`, `\\s`, etc.) inside a `[...]` bracket expression."""

    code: str


CharClassItem: TypeAlias = CharSingle | CharRange | CharShorthand


@dataclass(frozen=True)
class CharClassNode:
    """Bracket character class `[a-z0-9_]` or negated class `[^...]`."""

    negated: bool
    items: tuple[CharClassItem, ...]
    raw: str
    span: tuple[int, int]


@dataclass(frozen=True)
class BackrefNode:
    """Numbered (`\\1`) or named (`(?P=name)` / `\\k<name>`) backreference."""

    target: int | str
    raw: str
    span: tuple[int, int]


@dataclass(frozen=True)
class FlagsNode:
    """Inline flag modifier such as `(?i)` or `(?imsx)`."""

    flags: str
    span: tuple[int, int]


@dataclass(frozen=True)
class QuantifierNode:
    """Repetition wrapper (`*`, `+`, `?`, `{m}`, `{m,}`, `{m,n}`) with greedy/lazy/possessive mode."""

    child: RegexNode
    min_count: int
    max_count: int | None
    mode: QuantifierMode
    raw_quant: str
    span: tuple[int, int]


@dataclass(frozen=True)
class GroupNode:
    """Capturing, named, non-capturing, atomic `(?>...)`, or scoped-flag group."""

    kind: GroupKind
    child: RegexNode
    index: int | None
    name: str | None
    flags: str | None
    span: tuple[int, int]


@dataclass(frozen=True)
class LookaroundNode:
    """Zero-width positive/negative lookahead or lookbehind assertion."""

    direction: LookDirection
    positive: bool
    child: RegexNode
    span: tuple[int, int]


@dataclass(frozen=True)
class SequenceNode:
    """Ordered concatenation of regex AST nodes."""

    items: tuple[RegexNode, ...]
    span: tuple[int, int]


@dataclass(frozen=True)
class AlternationNode:
    """Disjunction `branch_1 | branch_2 | ...`."""

    branches: tuple[RegexNode, ...]
    span: tuple[int, int]


RegexNode: TypeAlias = (
    LiteralNode
    | DotNode
    | AnchorNode
    | ShorthandNode
    | CharClassNode
    | BackrefNode
    | FlagsNode
    | QuantifierNode
    | GroupNode
    | LookaroundNode
    | SequenceNode
    | AlternationNode
)


@dataclass(frozen=True)
class ParsedRegex:
    """Top-level parsed regular expression bundle."""

    pattern: str
    root: RegexNode
    group_count: int
    named_groups: dict[str, int]
    inline_flags: frozenset[str]


@dataclass(frozen=True)
class ExplanationStep:
    """Single human-readable explanation row for a regex AST node."""

    depth: int
    node_type: str
    token: str
    summary: str
    span: tuple[int, int]

    def to_dict(self) -> dict[str, Any]:
        return {
            "depth": self.depth,
            "node_type": self.node_type,
            "token": self.token,
            "summary": self.summary,
            "span": [self.span[0], self.span[1]],
        }


_CONTROL_ESCAPES: dict[str, str] = {
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "f": "\f",
    "v": "\v",
    "a": "\a",
    "e": "\x1b",
}

_ANCHOR_DESCRIPTIONS: dict[str, str] = {
    "^": "Assert start of string (or start of line in multiline mode)",
    "$": "Assert end of string (or end of line in multiline mode)",
    r"\b": "Assert word boundary between word and non-word characters",
    r"\B": "Assert non-word boundary",
    r"\A": "Assert absolute start of string",
    r"\Z": "Assert absolute end of string (or before trailing newline)",
    r"\z": "Assert absolute end of string",
}

_SHORTHAND_DESCRIPTIONS: dict[str, str] = {
    r"\d": "Match any digit [0-9]",
    r"\D": "Match any non-digit [^0-9]",
    r"\w": "Match any word character [A-Za-z0-9_]",
    r"\W": "Match any non-word character [^A-Za-z0-9_]",
    r"\s": "Match any whitespace character [ \\t\\n\\r\\f\\v]",
    r"\S": "Match any non-whitespace character",
}

_POSIX_CLASS_RANGES: dict[str, tuple[CharClassItem, ...]] = {
    "digit": (CharRange("0", "9", "0-9"),),
    "lower": (CharRange("a", "z", "a-z"),),
    "upper": (CharRange("A", "Z", "A-Z"),),
    "alpha": (CharRange("A", "Z", "A-Z"), CharRange("a", "z", "a-z")),
    "alnum": (
        CharRange("A", "Z", "A-Z"),
        CharRange("a", "z", "a-z"),
        CharRange("0", "9", "0-9"),
    ),
    "xdigit": (
        CharRange("0", "9", "0-9"),
        CharRange("A", "F", "A-F"),
        CharRange("a", "f", "a-f"),
    ),
    "space": (CharShorthand(r"\s"),),
    "word": (CharShorthand(r"\w"),),
    "blank": (CharSingle(" ", " "), CharSingle("\t", r"\t")),
}

_VALID_INLINE_FLAGS = frozenset("imsxauL-")


def _is_hex(text: str) -> bool:
    return bool(text) and all(ch in "0123456789abcdefABCDEF" for ch in text)


def _is_octal(text: str) -> bool:
    return bool(text) and all(ch in "01234567" for ch in text)


def _is_valid_group_name(name: str) -> bool:
    if not name:
        return False
    first = name[0]
    if not (first.isalpha() or first == "_"):
        return False
    return all(ch.isalnum() or ch == "_" for ch in name)


def format_char_display(ch: str) -> str:
    """Format control or invisible characters clearly for human labels."""
    mapping = {
        "\n": r"\n",
        "\r": r"\r",
        "\t": r"\t",
        "\f": r"\f",
        "\v": r"\v",
        "\a": r"\a",
        "\x1b": r"\e",
        "\x00": r"\0",
        " ": "␣",
    }
    if ch in mapping:
        return mapping[ch]
    code = ord(ch)
    if code < 32 or code == 127:
        return f"\\x{code:02x}"
    return ch


class _RegexParser:
    """Deterministic recursive-descent regular expression parser."""

    def __init__(self, pattern: str, *, initial_verbose: bool = False) -> None:
        self.pattern = pattern
        self.length = len(pattern)
        self.pos = 0
        self.group_count = 0
        self.named_groups: dict[str, int] = {}
        self.inline_flags: set[str] = set()
        self.verbose = initial_verbose

    def parse(self) -> ParsedRegex:
        root = self._parse_alternation(stop_on_paren=False)
        if self.pos < self.length:
            raise RegexSyntaxError(
                "Unbalanced closing parenthesis ')'",
                self.pattern,
                self.pos,
            )
        return ParsedRegex(
            pattern=self.pattern,
            root=root,
            group_count=self.group_count,
            named_groups=dict(self.named_groups),
            inline_flags=frozenset(self.inline_flags),
        )

    def _skip_verbose_trivia(self) -> None:
        if not self.verbose:
            return
        while self.pos < self.length:
            ch = self.pattern[self.pos]
            if ch in " \t\n\r\f\v":
                self.pos += 1
            elif ch == "#":
                while self.pos < self.length and self.pattern[self.pos] != "\n":
                    self.pos += 1
            else:
                break

    def _parse_alternation(self, *, stop_on_paren: bool) -> RegexNode:
        start_pos = self.pos
        branches: list[RegexNode] = [self._parse_sequence(stop_on_paren=stop_on_paren)]
        while self.pos < self.length and self.pattern[self.pos] == "|":
            self.pos += 1  # consume '|'
            branches.append(self._parse_sequence(stop_on_paren=stop_on_paren))
        if len(branches) == 1:
            return branches[0]
        return AlternationNode(
            branches=tuple(branches),
            span=(start_pos, self.pos),
        )

    def _parse_sequence(self, *, stop_on_paren: bool) -> RegexNode:
        start_pos = self.pos
        items: list[RegexNode] = []

        while self.pos < self.length:
            self._skip_verbose_trivia()
            if self.pos >= self.length:
                break
            ch = self.pattern[self.pos]
            if ch == "|":
                break
            if ch == ")":
                if stop_on_paren:
                    break
                raise RegexSyntaxError(
                    "Unbalanced closing parenthesis ')'",
                    self.pattern,
                    self.pos,
                )

            if ch in "*+?":
                raise RegexSyntaxError(
                    f"Nothing to repeat before quantifier '{ch}'",
                    self.pattern,
                    self.pos,
                )

            # Handle inline comment (?#...) transparently
            if self.pattern.startswith("(?#", self.pos):
                self._consume_comment_group()
                continue

            atom = self._parse_atom()
            quantified = self._maybe_parse_quantifier(atom)
            items.append(quantified)

        if len(items) == 1:
            return items[0]
        return SequenceNode(items=tuple(items), span=(start_pos, self.pos))

    def _consume_comment_group(self) -> None:
        comment_start = self.pos
        self.pos += 3  # skip '(?#'
        while self.pos < self.length:
            ch = self.pattern[self.pos]
            if ch == "\\" and self.pos + 1 < self.length:
                self.pos += 2
                continue
            if ch == ")":
                self.pos += 1
                return
            self.pos += 1
        raise RegexSyntaxError("Unterminated comment group '(?#...'", self.pattern, comment_start)

    def _parse_atom(self) -> RegexNode:
        start = self.pos
        ch = self.pattern[start]

        if ch == ".":
            self.pos += 1
            return DotNode(span=(start, self.pos))

        if ch in ("^", "$"):
            self.pos += 1
            return AnchorNode(kind=ch, raw=ch, span=(start, self.pos))

        if ch == "[":
            return self._parse_char_class()

        if ch == "(":
            return self._parse_group_or_extension()

        if ch == "\\":
            return self._parse_escape()

        if ch == "{":
            # If someone starts a sequence with `{2,3}` without a preceding atom, flag syntax error
            brace_attempt = self._try_peek_brace_quantifier(start)
            if brace_attempt is not None:
                raise RegexSyntaxError(
                    f"Nothing to repeat before quantifier '{brace_attempt[2]}'",
                    self.pattern,
                    start,
                )

        self.pos += 1
        return LiteralNode(char=ch, raw=ch, span=(start, self.pos))

    def _maybe_parse_quantifier(self, atom: RegexNode) -> RegexNode:
        self._skip_verbose_trivia()
        if self.pos >= self.length:
            return atom

        q_start = self.pos
        ch = self.pattern[q_start]
        min_count: int
        max_count: int | None
        raw_base: str

        if ch == "*":
            min_count, max_count, raw_base = 0, None, "*"
            self.pos += 1
        elif ch == "+":
            min_count, max_count, raw_base = 1, None, "+"
            self.pos += 1
        elif ch == "?":
            min_count, max_count, raw_base = 0, 1, "?"
            self.pos += 1
        elif ch == "{":
            parsed_brace = self._try_peek_brace_quantifier(q_start)
            if parsed_brace is None:
                return atom
            min_count, max_count, raw_base, next_pos = parsed_brace
            if max_count is not None and min_count > max_count:
                raise RegexSyntaxError(
                    f"Quantifier minimum ({min_count}) exceeds maximum ({max_count}) in '{raw_base}'",
                    self.pattern,
                    q_start,
                )
            self.pos = next_pos
        else:
            return atom

        if isinstance(atom, (AnchorNode, FlagsNode, QuantifierNode)):
            raise RegexSyntaxError(
                f"Cannot apply quantifier '{raw_base}' to non-repeatable token",
                self.pattern,
                q_start,
            )

        mode: QuantifierMode = "greedy"
        raw_quant = raw_base
        if self.pos < self.length:
            mod = self.pattern[self.pos]
            if mod == "?":
                mode = "lazy"
                raw_quant += "?"
                self.pos += 1
            elif mod == "+":
                mode = "possessive"
                raw_quant += "+"
                self.pos += 1

        # Reject stacked quantifiers like `a**` or `a+?+`
        if self.pos < self.length and self.pattern[self.pos] in "*+?":
            raise RegexSyntaxError(
                f"Multiple repeat quantifier '{self.pattern[self.pos]}'",
                self.pattern,
                self.pos,
            )

        return QuantifierNode(
            child=atom,
            min_count=min_count,
            max_count=max_count,
            mode=mode,
            raw_quant=raw_quant,
            span=(atom.span[0], self.pos),
        )

    def _try_peek_brace_quantifier(
        self, start: int
    ) -> tuple[int, int | None, str, int] | None:
        """Attempt to parse `{m}`, `{m,}`, `{m,n}`, or `{,n}` starting at `start`."""
        idx = start + 1
        m_start = idx
        while idx < self.length and self.pattern[idx].isdigit():
            idx += 1
        m_str = self.pattern[m_start:idx]

        if idx >= self.length:
            return None

        if self.pattern[idx] == "}":
            if not m_str:
                return None
            val = int(m_str)
            raw = self.pattern[start : idx + 1]
            return val, val, raw, idx + 1

        if self.pattern[idx] != ",":
            return None

        idx += 1  # consume ','
        n_start = idx
        while idx < self.length and self.pattern[idx].isdigit():
            idx += 1
        n_str = self.pattern[n_start:idx]

        if idx >= self.length or self.pattern[idx] != "}":
            return None
        if not m_str and not n_str:
            return None

        min_val = int(m_str) if m_str else 0
        max_val = int(n_str) if n_str else None
        raw = self.pattern[start : idx + 1]
        return min_val, max_val, raw, idx + 1

    def _parse_group_or_extension(self) -> RegexNode:
        start = self.pos
        self.pos += 1  # consume '('
        if self.pos >= self.length:
            raise RegexSyntaxError("Unterminated group '('", self.pattern, start)

        if self.pattern[self.pos] != "?":
            self.group_count += 1
            group_idx = self.group_count
            child = self._parse_alternation(stop_on_paren=True)
            self._expect_closing_paren(start)
            return GroupNode(
                kind="capture",
                child=child,
                index=group_idx,
                name=None,
                flags=None,
                span=(start, self.pos),
            )

        self.pos += 1  # consume '?'
        if self.pos >= self.length:
            raise RegexSyntaxError("Incomplete group extension '(?'", self.pattern, start)

        ext = self.pattern[self.pos]

        # Non-capturing (?:...)
        if ext == ":":
            self.pos += 1
            child = self._parse_alternation(stop_on_paren=True)
            self._expect_closing_paren(start)
            return GroupNode(
                kind="non_capture",
                child=child,
                index=None,
                name=None,
                flags=None,
                span=(start, self.pos),
            )

        # Atomic group (?>...) — Python 3.11+ / PCRE
        if ext == ">":
            self.pos += 1
            child = self._parse_alternation(stop_on_paren=True)
            self._expect_closing_paren(start)
            return GroupNode(
                kind="atomic",
                child=child,
                index=None,
                name=None,
                flags=None,
                span=(start, self.pos),
            )

        # Positive / Negative Lookahead (?=...) / (?!...)
        if ext in ("=", "!"):
            self.pos += 1
            child = self._parse_alternation(stop_on_paren=True)
            self._expect_closing_paren(start)
            return LookaroundNode(
                direction="ahead",
                positive=(ext == "="),
                child=child,
                span=(start, self.pos),
            )

        # Lookbehind (?<=...) / (?<!...) OR PCRE/JS Named Group (?<name>...)
        if ext == "<":
            if self.pos + 1 >= self.length:
                raise RegexSyntaxError("Incomplete '(?<' construct", self.pattern, start)
            nxt = self.pattern[self.pos + 1]
            if nxt in ("=", "!"):
                self.pos += 2
                child = self._parse_alternation(stop_on_paren=True)
                self._expect_closing_paren(start)
                return LookaroundNode(
                    direction="behind",
                    positive=(nxt == "="),
                    child=child,
                    span=(start, self.pos),
                )
            self.pos += 1  # consume '<'
            return self._parse_named_group_after_open_angle(start)

        # Python Named Group (?P<name>...) or Named Backreference (?P=name)
        if ext == "P":
            self.pos += 1
            if self.pos >= self.length:
                raise RegexSyntaxError("Incomplete '(?P' extension", self.pattern, start)
            sub = self.pattern[self.pos]
            if sub == "<":
                self.pos += 1
                return self._parse_named_group_after_open_angle(start)
            if sub == "=":
                self.pos += 1
                close_paren = self.pattern.find(")", self.pos)
                if close_paren == -1:
                    raise RegexSyntaxError(
                        "Unterminated named backreference '(?P=...'",
                        self.pattern,
                        start,
                    )
                ref_name = self.pattern[self.pos : close_paren]
                if not _is_valid_group_name(ref_name):
                    raise RegexSyntaxError(
                        f"Invalid backreference group name '{ref_name}'",
                        self.pattern,
                        self.pos,
                    )
                self.pos = close_paren + 1
                return BackrefNode(
                    target=ref_name,
                    raw=self.pattern[start : self.pos],
                    span=(start, self.pos),
                )
            raise RegexSyntaxError(f"Unknown '(?P{sub}' extension", self.pattern, start)

        # Conditional expression (?(id/name)yes|no)
        if ext == "(":
            self.pos += 1
            cond_close = self.pattern.find(")", self.pos)
            if cond_close == -1:
                raise RegexSyntaxError("Unterminated conditional '(?(...'", self.pattern, start)
            self.pos = cond_close + 1
            child = self._parse_alternation(stop_on_paren=True)
            self._expect_closing_paren(start)
            return GroupNode(
                kind="non_capture",
                child=child,
                index=None,
                name=None,
                flags="cond",
                span=(start, self.pos),
            )

        # Inline flags (?imsx) or scoped flags (?imsx-imsx:...)
        if ext in _VALID_INLINE_FLAGS:
            flag_start = self.pos
            while self.pos < self.length and self.pattern[self.pos] in _VALID_INLINE_FLAGS:
                self.pos += 1
            flags_str = self.pattern[flag_start : self.pos]
            if self.pos >= self.length:
                raise RegexSyntaxError("Unterminated inline flags '(?...'", self.pattern, start)
            term = self.pattern[self.pos]
            if term == ")":
                self.pos += 1
                self._apply_global_flags(flags_str)
                return FlagsNode(flags=flags_str, span=(start, self.pos))
            if term == ":":
                self.pos += 1
                prev_verbose = self.verbose
                self._apply_scoped_verbose(flags_str)
                try:
                    child = self._parse_alternation(stop_on_paren=True)
                    self._expect_closing_paren(start)
                finally:
                    self.verbose = prev_verbose
                return GroupNode(
                    kind="flags_scoped",
                    child=child,
                    index=None,
                    name=None,
                    flags=flags_str,
                    span=(start, self.pos),
                )

        raise RegexSyntaxError(
            f"Unsupported group extension '(?{ext}'",
            self.pattern,
            start,
        )

    def _apply_global_flags(self, flags_str: str) -> None:
        negating = False
        for ch in flags_str:
            if ch == "-":
                negating = True
                continue
            if negating:
                self.inline_flags.discard(ch)
                if ch == "x":
                    self.verbose = False
            else:
                self.inline_flags.add(ch)
                if ch == "x":
                    self.verbose = True

    def _apply_scoped_verbose(self, flags_str: str) -> None:
        negating = False
        for ch in flags_str:
            if ch == "-":
                negating = True
                continue
            if ch == "x":
                self.verbose = not negating

    def _parse_named_group_after_open_angle(self, start: int) -> GroupNode:
        close_angle = self.pattern.find(">", self.pos)
        if close_angle == -1:
            raise RegexSyntaxError("Unterminated group name '<...>'", self.pattern, start)
        group_name = self.pattern[self.pos : close_angle]
        if not _is_valid_group_name(group_name):
            raise RegexSyntaxError(
                f"Invalid group name '{group_name}'",
                self.pattern,
                self.pos,
            )
        if group_name in self.named_groups:
            raise RegexSyntaxError(
                f"Duplicate group name '{group_name}'",
                self.pattern,
                self.pos,
            )
        self.pos = close_angle + 1
        self.group_count += 1
        group_idx = self.group_count
        self.named_groups[group_name] = group_idx
        child = self._parse_alternation(stop_on_paren=True)
        self._expect_closing_paren(start)
        return GroupNode(
            kind="named",
            child=child,
            index=group_idx,
            name=group_name,
            flags=None,
            span=(start, self.pos),
        )

    def _expect_closing_paren(self, group_start: int) -> None:
        if self.pos >= self.length or self.pattern[self.pos] != ")":
            raise RegexSyntaxError(
                "Unterminated group '(' — missing ')'",
                self.pattern,
                group_start,
            )
        self.pos += 1

    def _parse_escape(self) -> RegexNode:
        start = self.pos
        self.pos += 1  # consume '\'
        if self.pos >= self.length:
            raise RegexSyntaxError(
                "Trailing backslash at end of pattern",
                self.pattern,
                start,
            )
        esc = self.pattern[self.pos]
        self.pos += 1

        # Zero-width anchors
        if esc in ("b", "B", "A", "Z", "z"):
            raw = f"\\{esc}"
            return AnchorNode(kind=raw, raw=raw, span=(start, self.pos))

        # Character class shorthands
        if esc in ("d", "D", "w", "W", "s", "S"):
            return ShorthandNode(code=f"\\{esc}", span=(start, self.pos))

        # JS / PCRE named backreference \k<name>
        if esc == "k" and self.pos < self.length and self.pattern[self.pos] == "<":
            close_angle = self.pattern.find(">", self.pos + 1)
            if close_angle == -1:
                raise RegexSyntaxError(
                    "Unterminated named backreference '\\k<...>'",
                    self.pattern,
                    start,
                )
            ref_name = self.pattern[self.pos + 1 : close_angle]
            if not _is_valid_group_name(ref_name):
                raise RegexSyntaxError(
                    f"Invalid backreference name '{ref_name}'",
                    self.pattern,
                    self.pos + 1,
                )
            self.pos = close_angle + 1
            return BackrefNode(
                target=ref_name,
                raw=self.pattern[start : self.pos],
                span=(start, self.pos),
            )

        # Unicode property escape \p{...} / \P{...}
        if esc in ("p", "P") and self.pos < self.length and self.pattern[self.pos] == "{":
            close_brace = self.pattern.find("}", self.pos + 1)
            if close_brace == -1:
                raise RegexSyntaxError(
                    f"Unterminated Unicode property escape '\\{esc}{{...}}'",
                    self.pattern,
                    start,
                )
            prop = self.pattern[self.pos + 1 : close_brace].strip()
            self.pos = close_brace + 1
            raw = self.pattern[start : self.pos]
            negated = esc == "P"
            items = _unicode_property_to_items(prop)
            return CharClassNode(negated=negated, items=items, raw=raw, span=(start, self.pos))

        # Hex & Unicode escapes: \xHH, \x{HHHH}, \uHHHH, \u{HHHH}, \UHHHHHHHH
        if esc in ("x", "u", "U"):
            ch_val = self._read_hex_escape(esc, start)
            return LiteralNode(
                char=ch_val,
                raw=self.pattern[start : self.pos],
                span=(start, self.pos),
            )

        # Octal or numbered backreference
        if esc.isdigit():
            # 3-digit octal escape \000 .. \377
            rem_two = self.pattern[self.pos : self.pos + 2]
            if esc in "0123" and len(rem_two) == 2 and _is_octal(rem_two):
                oct_str = esc + rem_two
                self.pos += 2
                return LiteralNode(
                    char=chr(int(oct_str, 8)),
                    raw=self.pattern[start : self.pos],
                    span=(start, self.pos),
                )
            if esc == "0":
                oct_digits = esc
                while (
                    len(oct_digits) < 3
                    and self.pos < self.length
                    and self.pattern[self.pos] in "01234567"
                ):
                    oct_digits += self.pattern[self.pos]
                    self.pos += 1
                return LiteralNode(
                    char=chr(int(oct_digits, 8)),
                    raw=self.pattern[start : self.pos],
                    span=(start, self.pos),
                )
            # Numbered backreference \1 .. \99
            digits = esc
            if self.pos < self.length and self.pattern[self.pos].isdigit():
                digits += self.pattern[self.pos]
                self.pos += 1
            return BackrefNode(
                target=int(digits),
                raw=self.pattern[start : self.pos],
                span=(start, self.pos),
            )

        if esc in _CONTROL_ESCAPES:
            return LiteralNode(
                char=_CONTROL_ESCAPES[esc],
                raw=f"\\{esc}",
                span=(start, self.pos),
            )

        return LiteralNode(char=esc, raw=f"\\{esc}", span=(start, self.pos))

    def _read_hex_escape(self, kind: str, start: int) -> str:
        if kind in ("x", "u") and self.pos < self.length and self.pattern[self.pos] == "{":
            close_brace = self.pattern.find("}", self.pos + 1)
            if close_brace == -1:
                raise RegexSyntaxError(
                    f"Unterminated braced hex escape '\\{kind}{{...}}'",
                    self.pattern,
                    start,
                )
            hex_digits = self.pattern[self.pos + 1 : close_brace]
            if not _is_hex(hex_digits):
                raise RegexSyntaxError(
                    f"Invalid hex digits '{hex_digits}' in escape",
                    self.pattern,
                    start,
                )
            codepoint = int(hex_digits, 16)
            if codepoint > 0x10FFFF:
                raise RegexSyntaxError(
                    f"Unicode codepoint out of range in '\\{kind}{{{hex_digits}}}'",
                    self.pattern,
                    start,
                )
            self.pos = close_brace + 1
            return chr(codepoint)

        width = 2 if kind == "x" else (4 if kind == "u" else 8)
        hex_digits = self.pattern[self.pos : self.pos + width]
        if len(hex_digits) < width or not _is_hex(hex_digits):
            raise RegexSyntaxError(
                f"Incomplete or invalid '\\{kind}' escape (expected {width} hex digits)",
                self.pattern,
                start,
            )
        codepoint = int(hex_digits, 16)
        if codepoint > 0x10FFFF:
            raise RegexSyntaxError(
                f"Unicode codepoint out of range in '\\{kind}{hex_digits}'",
                self.pattern,
                start,
            )
        self.pos += width
        return chr(codepoint)

    def _parse_char_class(self) -> CharClassNode:
        start = self.pos
        self.pos += 1  # consume '['
        negated = False
        if self.pos < self.length and self.pattern[self.pos] == "^":
            negated = True
            self.pos += 1

        items: list[CharClassItem] = []
        first_in_class = True

        while self.pos < self.length:
            ch = self.pattern[self.pos]

            if ch == "]" and not first_in_class:
                self.pos += 1
                raw = self.pattern[start : self.pos]
                return CharClassNode(
                    negated=negated,
                    items=tuple(items),
                    raw=raw,
                    span=(start, self.pos),
                )

            first_in_class = False

            # Check POSIX character class [:alpha:] etc.
            if ch == "[" and self.pos + 1 < self.length and self.pattern[self.pos + 1] == ":":
                close_posix = self.pattern.find(":]", self.pos + 2)
                if close_posix != -1:
                    posix_name = self.pattern[self.pos + 2 : close_posix].lstrip("^")
                    self.pos = close_posix + 2
                    items.extend(
                        _POSIX_CLASS_RANGES.get(
                            posix_name,
                            (CharRange("A", "z", f"[:{posix_name}:]"),),
                        )
                    )
                    continue

            first_item = self._parse_char_class_atom(start)

            # Check if followed by `-` and a non-`]` single atom to form a range
            if (
                isinstance(first_item, CharSingle)
                and self.pos + 1 < self.length
                and self.pattern[self.pos] == "-"
                and self.pattern[self.pos + 1] != "]"
            ):
                dash_pos = self.pos
                self.pos += 1  # consume '-'
                second_item = self._parse_char_class_atom(start)
                if not isinstance(second_item, CharSingle):
                    raise RegexSyntaxError(
                        "Character range endpoint cannot be a shorthand class",
                        self.pattern,
                        dash_pos,
                    )
                if ord(first_item.char) > ord(second_item.char):
                    raise RegexSyntaxError(
                        f"Invalid character range '{first_item.raw}-{second_item.raw}' (start > end)",
                        self.pattern,
                        dash_pos,
                    )
                items.append(
                    CharRange(
                        start=first_item.char,
                        end=second_item.char,
                        raw=f"{first_item.raw}-{second_item.raw}",
                    )
                )
            else:
                items.append(first_item)

        raise RegexSyntaxError("Unterminated character class '['", self.pattern, start)

    def _parse_char_class_atom(self, class_start: int) -> CharClassItem:
        ch = self.pattern[self.pos]
        if ch != "\\":
            self.pos += 1
            return CharSingle(char=ch, raw=ch)

        esc_start = self.pos
        self.pos += 1  # consume '\'
        if self.pos >= self.length:
            raise RegexSyntaxError(
                "Unterminated escape inside character class",
                self.pattern,
                class_start,
            )
        esc = self.pattern[self.pos]
        self.pos += 1

        if esc in ("d", "D", "w", "W", "s", "S"):
            return CharShorthand(code=f"\\{esc}")
        if esc == "b":
            return CharSingle(char="\x08", raw=r"\b")
        if esc in ("x", "u", "U"):
            decoded = self._read_hex_escape(esc, esc_start)
            return CharSingle(char=decoded, raw=self.pattern[esc_start : self.pos])
        if esc in "01234567":
            oct_digits = esc
            while (
                len(oct_digits) < 3
                and self.pos < self.length
                and self.pattern[self.pos] in "01234567"
            ):
                oct_digits += self.pattern[self.pos]
                self.pos += 1
            return CharSingle(
                char=chr(int(oct_digits, 8)),
                raw=self.pattern[esc_start : self.pos],
            )
        if esc in _CONTROL_ESCAPES:
            return CharSingle(char=_CONTROL_ESCAPES[esc], raw=f"\\{esc}")
        return CharSingle(char=esc, raw=f"\\{esc}")


def _unicode_property_to_items(prop: str) -> tuple[CharClassItem, ...]:
    norm = prop.lower().replace("_", "").replace("-", "")
    if norm in ("l", "letter", "alphabetic"):
        return (CharRange("A", "Z", "A-Z"), CharRange("a", "z", "a-z"))
    if norm in ("n", "nd", "number", "digit", "decimalnumber"):
        return (CharRange("0", "9", "0-9"),)
    if norm in ("z", "space", "whitespace"):
        return (CharShorthand(r"\s"),)
    return (CharRange("A", "Z", "A-Z"), CharRange("a", "z", "a-z"), CharRange("0", "9", "0-9"))


def parse_regex(pattern: str, *, verbose: bool = False) -> ParsedRegex:
    """Parse a regular expression string into a deterministic `ParsedRegex` AST."""
    parser = _RegexParser(pattern, initial_verbose=verbose)
    return parser.parse()


def describe_quantifier_bounds(min_count: int, max_count: int | None, mode: QuantifierMode) -> str:
    """Return a concise human phrase for repetition bounds and greediness."""
    if min_count == 0 and max_count is None:
        base = "0 or more times"
    elif min_count == 1 and max_count is None:
        base = "1 or more times"
    elif min_count == 0 and max_count == 1:
        base = "optionally (0 or 1 time)"
    elif max_count is None:
        base = f"at least {min_count} times"
    elif min_count == max_count:
        plural = "time" if min_count == 1 else "times"
        base = f"exactly {min_count} {plural}"
    else:
        base = f"between {min_count} and {max_count} times"

    if mode == "lazy":
        return f"{base} (lazy — as few as possible)"
    if mode == "possessive":
        return f"{base} (possessive — atomic, no backtracking)"
    return f"{base} (greedy)"


def explain_regex(pattern_or_parsed: str | ParsedRegex) -> list[ExplanationStep]:
    """Generate a hierarchical plain-English step-by-step explanation of a regex AST."""
    parsed = (
        parse_regex(pattern_or_parsed)
        if isinstance(pattern_or_parsed, str)
        else pattern_or_parsed
    )
    steps: list[ExplanationStep] = []
    _collect_explanation(parsed.root, parsed.pattern, depth=0, out=steps)
    return steps


def _coalesce_literal_run(items: tuple[RegexNode, ...], start_idx: int) -> tuple[str, tuple[int, int], int]:
    chars: list[str] = []
    idx = start_idx
    first_span = items[start_idx].span
    last_end = first_span[1]
    while idx < len(items) and isinstance(items[idx], LiteralNode):
        lit = items[idx]
        assert isinstance(lit, LiteralNode)
        chars.append(format_char_display(lit.char))
        last_end = lit.span[1]
        idx += 1
    return "".join(chars), (first_span[0], last_end), idx


def _collect_explanation(
    node: RegexNode,
    pattern: str,
    *,
    depth: int,
    out: list[ExplanationStep],
) -> None:
    token = pattern[node.span[0] : node.span[1]]

    if isinstance(node, SequenceNode):
        if not node.items:
            out.append(
                ExplanationStep(
                    depth=depth,
                    node_type="empty",
                    token="",
                    summary="Match empty string (epsilon)",
                    span=node.span,
                )
            )
            return
        idx = 0
        while idx < len(node.items):
            child = node.items[idx]
            if isinstance(child, LiteralNode):
                text, span, next_idx = _coalesce_literal_run(node.items, idx)
                raw_slice = pattern[span[0] : span[1]]
                out.append(
                    ExplanationStep(
                        depth=depth,
                        node_type="literal",
                        token=raw_slice,
                        summary=f"Match literal text '{text}'",
                        span=span,
                    )
                )
                idx = next_idx
            else:
                _collect_explanation(child, pattern, depth=depth, out=out)
                idx += 1
        return

    if isinstance(node, LiteralNode):
        disp = format_char_display(node.char)
        out.append(
            ExplanationStep(
                depth=depth,
                node_type="literal",
                token=token,
                summary=f"Match literal character '{disp}'",
                span=node.span,
            )
        )
        return

    if isinstance(node, DotNode):
        out.append(
            ExplanationStep(
                depth=depth,
                node_type="wildcard",
                token=token,
                summary="Match any character (except newline unless DOTALL 's' flag is set)",
                span=node.span,
            )
        )
        return

    if isinstance(node, AnchorNode):
        desc = _ANCHOR_DESCRIPTIONS.get(node.kind, f"Assert boundary anchor {node.raw}")
        out.append(
            ExplanationStep(
                depth=depth,
                node_type="anchor",
                token=token,
                summary=desc,
                span=node.span,
            )
        )
        return

    if isinstance(node, ShorthandNode):
        desc = _SHORTHAND_DESCRIPTIONS.get(node.code, f"Match shorthand class {node.code}")
        out.append(
            ExplanationStep(
                depth=depth,
                node_type="shorthand",
                token=token,
                summary=desc,
                span=node.span,
            )
        )
        return

    if isinstance(node, CharClassNode):
        parts: list[str] = []
        for item in node.items:
            if isinstance(item, CharRange):
                parts.append(
                    f"{format_char_display(item.start)}–{format_char_display(item.end)}"
                )
            elif isinstance(item, CharShorthand):
                parts.append(item.code)
            else:
                parts.append(f"'{format_char_display(item.char)}'")
        joined = ", ".join(parts) if parts else "empty set"
        prefix = "Match any character NOT in" if node.negated else "Match a single character from"
        out.append(
            ExplanationStep(
                depth=depth,
                node_type="char_class",
                token=token,
                summary=f"{prefix} [{joined}]",
                span=node.span,
            )
        )
        return

    if isinstance(node, BackrefNode):
        label = f"group #{node.target}" if isinstance(node.target, int) else f"named group <{node.target}>"
        out.append(
            ExplanationStep(
                depth=depth,
                node_type="backref",
                token=token,
                summary=f"Match exact text previously captured by {label}",
                span=node.span,
            )
        )
        return

    if isinstance(node, FlagsNode):
        out.append(
            ExplanationStep(
                depth=depth,
                node_type="flags",
                token=token,
                summary=f"Enable inline regex modifier flags ({node.flags})",
                span=node.span,
            )
        )
        return

    if isinstance(node, QuantifierNode):
        bounds_desc = describe_quantifier_bounds(node.min_count, node.max_count, node.mode)
        out.append(
            ExplanationStep(
                depth=depth,
                node_type="quantifier",
                token=token,
                summary=f"Repeat {bounds_desc}:",
                span=node.span,
            )
        )
        _collect_explanation(node.child, pattern, depth=depth + 1, out=out)
        return

    if isinstance(node, GroupNode):
        if node.kind == "named":
            header = f"Capturing Group #{node.index} <{node.name}>:"
        elif node.kind == "capture":
            header = f"Capturing Group #{node.index}:"
        elif node.kind == "atomic":
            header = "Atomic Group (?>...) [locks match, disables inner backtracking]:"
        elif node.kind == "flags_scoped":
            header = f"Scoped Flags Group (?{node.flags}:...):"
        else:
            header = "Non-Capturing Group (?:...):"
        out.append(
            ExplanationStep(
                depth=depth,
                node_type=f"group_{node.kind}",
                token=token,
                summary=header,
                span=node.span,
            )
        )
        _collect_explanation(node.child, pattern, depth=depth + 1, out=out)
        return

    if isinstance(node, LookaroundNode):
        polarity = "Positive" if node.positive else "Negative"
        where = "Lookahead" if node.direction == "ahead" else "Lookbehind"
        verb = "matches" if node.positive else "does NOT match"
        dir_phrase = "following" if node.direction == "ahead" else "preceding"
        out.append(
            ExplanationStep(
                depth=depth,
                node_type="lookaround",
                token=token,
                summary=f"{polarity} {where}: Assert that {dir_phrase} text {verb}:",
                span=node.span,
            )
        )
        _collect_explanation(node.child, pattern, depth=depth + 1, out=out)
        return

    if isinstance(node, AlternationNode):
        out.append(
            ExplanationStep(
                depth=depth,
                node_type="alternation",
                token=token,
                summary=f"Match one of {len(node.branches)} alternatives:",
                span=node.span,
            )
        )
        for idx, branch in enumerate(node.branches, start=1):
            b_tok = pattern[branch.span[0] : branch.span[1]]
            out.append(
                ExplanationStep(
                    depth=depth + 1,
                    node_type="branch",
                    token=b_tok,
                    summary=f"Alternative #{idx}:",
                    span=branch.span,
                )
            )
            _collect_explanation(branch, pattern, depth=depth + 2, out=out)


def format_explanation_text(steps: list[ExplanationStep]) -> str:
    """Format explanation steps as a clean indented text tree."""
    lines: list[str] = []
    for step in steps:
        indent = "  " * step.depth
        tok_part = f"`{step.token}`" if step.token else "`ε`"
        lines.append(f"{indent}- {tok_part} — {step.summary}")
    return "\n".join(lines)


def ast_to_dict(node: RegexNode) -> dict[str, Any]:
    """Serialize a `RegexNode` AST hierarchy into a JSON-compatible dictionary."""
    base: dict[str, Any] = {"span": [node.span[0], node.span[1]]}
    if isinstance(node, LiteralNode):
        return {"type": "literal", "char": node.char, "raw": node.raw, **base}
    if isinstance(node, DotNode):
        return {"type": "dot", **base}
    if isinstance(node, AnchorNode):
        return {"type": "anchor", "kind": node.kind, "raw": node.raw, **base}
    if isinstance(node, ShorthandNode):
        return {"type": "shorthand", "code": node.code, **base}
    if isinstance(node, CharClassNode):
        serialized_items: list[dict[str, Any]] = []
        for item in node.items:
            if isinstance(item, CharRange):
                serialized_items.append({"kind": "range", "start": item.start, "end": item.end})
            elif isinstance(item, CharShorthand):
                serialized_items.append({"kind": "shorthand", "code": item.code})
            else:
                serialized_items.append({"kind": "single", "char": item.char})
        return {
            "type": "char_class",
            "negated": node.negated,
            "raw": node.raw,
            "items": serialized_items,
            **base,
        }
    if isinstance(node, BackrefNode):
        return {"type": "backref", "target": node.target, "raw": node.raw, **base}
    if isinstance(node, FlagsNode):
        return {"type": "flags", "flags": node.flags, **base}
    if isinstance(node, QuantifierNode):
        return {
            "type": "quantifier",
            "min": node.min_count,
            "max": node.max_count,
            "mode": node.mode,
            "raw_quant": node.raw_quant,
            "child": ast_to_dict(node.child),
            **base,
        }
    if isinstance(node, GroupNode):
        return {
            "type": "group",
            "kind": node.kind,
            "index": node.index,
            "name": node.name,
            "flags": node.flags,
            "child": ast_to_dict(node.child),
            **base,
        }
    if isinstance(node, LookaroundNode):
        return {
            "type": "lookaround",
            "direction": node.direction,
            "positive": node.positive,
            "child": ast_to_dict(node.child),
            **base,
        }
    if isinstance(node, SequenceNode):
        return {
            "type": "sequence",
            "items": [ast_to_dict(child) for child in node.items],
            **base,
        }
    # AlternationNode
    return {
        "type": "alternation",
        "branches": [ast_to_dict(branch) for branch in node.branches],
        **base,
    }
