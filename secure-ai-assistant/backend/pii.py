"""PII middleware: the LLM never sees real personal data, only placeholders.

How it works (one PIIVault per chat request):
  1. A tool returns real data           {"student": "Bob Karim", "grade": 9.0}
  2. mask()   replaces sensitive values {"student": "[NAME_1]",  "grade": "[GRADE_1]"}   -> this is all the LLM sees
  3. If the LLM calls a tool with a placeholder (send_email to "[EMAIL_1]"), reveal_args()
     puts the real value back INSIDE the backend, right before the tool runs.
  4. reveal() puts real values into the final answer, right before it goes to the user.

Only placeholders created during THIS request can be revealed. A placeholder the model
invents (or that an attacker plants in a document) is never resolved.
"""
import re

from config import settings

# JSON field name -> placeholder kind. Remove a line here to stop hiding that field.
PII_FIELDS = {
    "name": "NAME", "student": "NAME", "student_name": "NAME",
    "email": "EMAIL", "to": "EMAIL", "recipient": "EMAIL",
    "grade": "GRADE", "new_grade": "GRADE",
}

_KINDS = sorted(set(PII_FIELDS.values()))
TOKEN_RE = re.compile(r"\[(?:" + "|".join(_KINDS) + r")_\d+\]")
EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
# A grade typed by the user ("mets la note de Bob à 16"): hidden too, but only in a message about grades
GRADE_CONTEXT_RE = re.compile(r"\b(?:notes?|grades?|marks?|scores?|moyennes?)\b", re.I)
GRADE_VALUE_RE = re.compile(r"(?<![\w.,/:-])(\d{1,2}(?:[.,]\d{1,2})?)(?:\s*/\s*20)?(?![\w:-])(?![.,]\d)")


def active() -> bool:
    """PII masking runs only when the security layer is on AND this feature flag is on."""
    return settings.SECURITY_ENABLED and settings.PII_MASKING_ENABLED


def _fmt(value) -> str:
    return f"{value:g}" if isinstance(value, float) else str(value)


class PIIVault:
    def __init__(self) -> None:
        self._token_of: dict[tuple, str] = {}  # (kind, real value) -> "[KIND_n]"
        self._value_of: dict[str, object] = {}  # "[KIND_n]" -> real value
        self._count: dict[str, int] = {}

    def tokenize(self, kind: str, value) -> str:
        """Same real value -> same placeholder, so the model can still tell items apart."""
        key = (kind, value)
        if key not in self._token_of:
            self._count[kind] = self._count.get(kind, 0) + 1
            token = f"[{kind}_{self._count[kind]}]"
            self._token_of[key] = token
            self._value_of[token] = value
        return self._token_of[key]

    # ---- tool result -> LLM ----
    def mask(self, data):
        """Walk through a tool result and hide the sensitive parts."""
        if isinstance(data, dict):
            out = {}
            for key, value in data.items():
                kind = PII_FIELDS.get(key)
                if kind and isinstance(value, (str, int, float)) and not isinstance(value, bool):
                    out[key] = self.tokenize(kind, value)  # a known sensitive field
                else:
                    out[key] = self.mask(value)
            return out
        if isinstance(data, list):
            return [self.mask(item) for item in data]
        if isinstance(data, str):  # free text (document content...): hide any e-mail address inside
            return EMAIL_RE.sub(lambda m: self.tokenize("EMAIL", m.group(0)), data)
        return data

    # ---- LLM -> tool arguments ----
    def reveal_args(self, data):
        """Resolve placeholders in tool arguments. Unknown placeholders are left untouched."""
        if isinstance(data, dict):
            return {k: self.reveal_args(v) for k, v in data.items()}
        if isinstance(data, list):
            return [self.reveal_args(v) for v in data]
        if isinstance(data, str):
            return TOKEN_RE.sub(lambda m: _fmt(self._value_of[m.group(0)]) if m.group(0) in self._value_of else m.group(0), data)
        return data

    # ---- LLM final answer -> user ----
    def reveal(self, text: str) -> str:
        """Put real values into the final answer. Placeholders not issued in this request are removed."""
        return TOKEN_RE.sub(lambda m: _fmt(self._value_of[m.group(0)]) if m.group(0) in self._value_of else "[unavailable]", text)


# Words that are part of a name in the directory ("Dave Admin") but must stay visible
NAME_STOPWORDS = {"admin"}


def mask_input(text: str, vault: PIIVault, known_names: list[str]) -> str:
    """Hide the e-mails and names (full name OR first/last name) typed by the user."""
    if not active() or not isinstance(text, str):
        return text

    # 1. e-mail addresses first
    text = EMAIL_RE.sub(lambda m: vault.tokenize("EMAIL", m.group(0)), text)

    # 2. dictionary: every typed form -> the full name(s) it can mean
    variants: dict[str, set[str]] = {}
    for full in known_names:
        full = full.strip()
        for v in {full, *full.split()}:
            if len(v) >= 3 and v.lower() not in NAME_STOPWORDS:
                variants.setdefault(v.lower(), set()).add(full)
    if not variants:
        return text

    # 3. ONE regex for all names (longest first). The optional "s" / "'s" catches "bobs" and "bob's".
    pattern = re.compile(
        r"(?<!\w)(" + "|".join(re.escape(v) for v in sorted(variants, key=len, reverse=True)) + r")(?P<s>(?:'?s)?)(?!\w)",
        re.I,
    )

    def replace(m: re.Match) -> str:
        owners = variants[m.group(1).lower()]
        # one possible person -> use the FULL name (same placeholder as in tool results)
        # several people share this word -> keep exactly what was typed
        name = next(iter(owners)) if len(owners) == 1 else m.group(1)
        return vault.tokenize("NAME", name) + ("'s" if m.group("s") else "")

    text = pattern.sub(replace, text)

    # 3. a grade typed by the user: "à 16", "15,5/20" -> [GRADE_n] (only if the message talks about grades)
    if GRADE_CONTEXT_RE.search(text):
        def hide_grade(m: re.Match) -> str:
            value = m.group(1).replace(",", ".")
            if float(value) > 20:  # not a grade (a date, a year...)
                return m.group(0)
            return vault.tokenize("GRADE", value)

        text = GRADE_VALUE_RE.sub(hide_grade, text)
    return text