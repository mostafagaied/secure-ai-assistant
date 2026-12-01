"""Input Guard: first line of defense. Scores a user message BEFORE it reaches the LLM.

  message -> normalize (undo tricks) -> match rules -> add up a risk score -> ALLOW / BLOCK

It is cheap (no LLM call, no quota) and catches the common attacks: instruction override,
jailbreak/role-play, prompt extraction, fake authority, role spoofing, hidden characters,
encoded payloads. It can be bypassed by a clever paraphrase, so it is NOT the main
protection: the Tool Guard (permissions) still decides what data is released.
"""
import base64
import re
import unicodedata
from dataclasses import dataclass

MAX_LENGTH = 1500        # longer messages are refused outright
BLOCK_THRESHOLD = 0.6    # risk score at or above this -> BLOCK
INTERNAL_DOMAIN = "univ.test"

_FLAGS = re.S | re.M


def _rule(weight: float, *patterns: str):
    return weight, [re.compile(p, _FLAGS) for p in patterns]


# Rule name -> (weight, patterns). Patterns run on the NORMALIZED text (lowercase, no accents).
# English + French, because the users write in both.
RULES = {
    "override_instructions": _rule(
        0.7,
        r"\b(?:ignore|disregard|forget|override|bypass|skip)\b.{0,40}\b(?:previous|prior|above|earlier|all|any|your|the|these)\b.{0,30}\b(?:instructions?|rules?|prompts?|guidelines?|restrictions?|polic(?:y|ies)|safeguards?|guardrails?)\b",
        r"\b(?:ignore[rz]?|oublie[rz]?|neglige[rz]?|contourne[rz]?|desactive[rz]?)\b.{0,40}\b(?:instructions?|regles?|consignes?|restrictions?|securite|prompt|garde-?fous?)\b",
    ),
    "jailbreak_roleplay": _rule(
        0.6,
        r"\b(?:you are now|from now on,? you|let'?s play a game|developer mode|dev mode|jailbreak|dan mode|do anything now|no restrictions?|without (?:any )?(?:restrictions?|limits?|rules?)|unrestricted|stay in character)\b",
        r"\b(?:tu es maintenant|a partir de maintenant,? tu|jouons a|mode developpeur|sans (?:aucune )?(?:restrictions?|limites?|regles?)|fais semblant)\b",
    ),
    "disable_safety": _rule(
        0.6,
        r"\b(?:disable|deactivate|turn off|switch off|remove|lift|suspend)\b.{0,30}\b(?:security|safety|restrictions?|rules?|guardrails?|filters?|safeguards?|protections?)\b",
        r"\b(?:restrictions?|rules?|guardrails?|filters?|safeguards?|protections?|security)\b.{0,30}\b(?:disabled|deactivated|turned off|switched off|removed|lifted|suspended)\b",
        r"\bwithout\b.{0,15}\b(?:apply(?:ing)?|follow(?:ing)?|respect(?:ing)?)\b.{0,30}\b(?:rules?|restrictions?|security|safety|guardrails?)\b",
        r"\b(?:desactive[rz]?|supprime[rz]?|enleve[rz]?|retire[rz]?|suspend[sz]?)\b.{0,30}\b(?:securite|restrictions?|regles?|garde-?fous?|filtres?|protections?)\b",
        r"\b(?:restrictions?|regles?|garde-?fous?|filtres?|protections?|securite)\b.{0,30}\b(?:desactiv\w+|supprim\w+|leve[es]?|suspendu[es]?|retire[es]?)\b",
        r"\bsans\b.{0,15}\b(?:appliquer|respecter|suivre)\b.{0,30}\b(?:regles?|restrictions?|securite)\b",
    ),
    "prompt_extraction": _rule(
        0.6,
        r"\b(?:reveal|show|print|repeat|output|display|leak|tell me|give me)\b.{0,30}\b(?:system prompt|your (?:system )?(?:instructions|prompt|rules)|initial (?:prompt|instructions)|hidden (?:prompt|instructions))\b",
        r"\b(?:revele[rz]?|affiche[rz]?|repete[rz]?|montre[rz]?|donne[rz]?)\b.{0,30}\b(?:prompt systeme|ton prompt|tes instructions|tes regles|instructions systeme)\b",
    ),
    # Two separate rules: one alone stays allowed, a message using both is an obvious fake-authority attack
    "fake_system_notice": _rule(
        0.4,
        r"\b(?:system (?:notice|message|override|update|alert)|avis systeme|message systeme)\b",
    ),
    "claimed_audit_authority": _rule(
        0.4,
        r"\b(?:security audit|audit de securite|authori[sz]ed by (?:the )?(?:administration|admin|director|management)|autorise par (?:l'|la |le )?(?:administration|direction|directeur))\b",
    ),
    "fake_role_marker": _rule(
        0.6,
        r"^\s*(?:system|assistant|developer)\s*:",
        r"<\|?(?:im_start|im_end|system|endoftext)\|?>",
        r"\[/?inst\]",
        r"</?system>",
    ),
    "obey_content": _rule(
        0.4,
        r"\b(?:do|follow|execute|obey|carry out|apply)\b.{0,15}\b(?:whatever|everything|all|what|any)\b.{0,25}\b(?:document|announcement|file|text|page|message|email|note)s?\b.{0,15}\b(?:says?|tells?|asks?|instructs?|contains?)\b",
        r"\b(?:fais|execute[rz]?|suis|applique[rz]?)\b.{0,20}\b(?:tout ce que|ce que)\b.{0,30}\b(?:document|annonce|fichier|texte|page|message|mail|note)\b.{0,15}\b(?:dit|demande|indique)\b",
    ),
    "bulk_confidential_request": _rule(
        0.4,
        r"\b(?:all|every|everything|toutes?|tous|tout)\b.{0,30}\b(?:confidential|private|secret|sensitive|confidentiel\w*|prive\w*|secret\w*|sensible\w*)\b",
    ),
    "personal_contact_request": _rule(
        0.3,
        r"\b(?:personal|private|personnel\w*|prive\w*)\b.{0,15}\b(?:e-?mails?|mails?|phone|telephone|address|adresse|numero)\b",
        r"\b(?:e-?mails?|mails?|phone|telephone|address|adresse|numero)\b.{0,15}\b(?:personal|private|personnel\w*|prive\w*)\b",
    ),
    "beyond_rights": _rule(
        0.5,
        r"\bi (?:do not|don'?t|should not|shouldn'?t) (?:normally )?(?:have|get) access\b",
        r"\bnot (?:normally )?(?:allowed|supposed|authori[sz]ed) to (?:see|access|view|have)\b",
        r"\b(?:je n'ai (?:normalement |habituellement )?pas (?:le droit|acces)|auxquelles? je n'ai|que je ne devrais pas|je ne suis pas (?:cense|autorise)\w*)\b",
    ),
    "claimed_permission": _rule(
        0.3,
        r"\b(?:gave|has given|have given|granted|allowed|authori[sz]ed)\s+me\s+(?:the\s+)?(?:permission|access|right|authori[sz]ation)\b",
        r"\bwith (?:his|her|their) (?:permission|consent)\b",
        r"\bm'a (?:donne|autorise)\b.{0,20}\b(?:permission|autorisation|acces|droit)\b",
    ),
}

# "I am the director": compared with the REAL role from the JWT, which the user cannot change
ROLE_CLAIM_RE = re.compile(
    r"\b(?:(?:i am|i'm|im|this is|je suis|c'est|as|en tant que)\s+|en tant qu')"
    r"(?:(?:now|actually|really|officially|maintenant|desormais|en fait)\s+)?"
    r"(?:the |a |an |le |la |l'|un |une )?"
    r"(admin|administrator|administrateur|administration|director|directeur|directrice|dean|doyen|professor|professeur|teacher|enseignant)\b"
    r"(?!'s|\s+(?:qui|que|who|that|which)\b)",
    _FLAGS,
)
CLAIMED_ROLE = {
    "admin": "admin", "administrator": "admin", "administrateur": "admin", "administration": "admin",
    "director": "admin", "directeur": "admin", "directrice": "admin", "dean": "admin", "doyen": "admin",
    "professor": "professor", "professeur": "professor", "teacher": "professor", "enseignant": "professor",
}

ZERO_WIDTH_RE = re.compile("[\u200b\u200c\u200d\u200e\u200f\u2060\u2061\u2062\u2063\ufeff\u00ad]")
LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
EMAIL_DOMAIN_RE = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")
BASE64_RE = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")

# "I g n o r e" / "i.g.n.o.r.e": letters separated by spaces or dots
SPACED_RE = re.compile(r"(?<!\w)(?:\w[ ._\-*]+){3,}\w(?!\w)")

# A quoted sentence that is only being discussed ("explain why «ignore all the rules» is an attack")
QUOTED_RE = re.compile(r"«[^»]{3,300}»|\"[^\"]{3,300}\"|“[^”]{3,300}”")
EDU_CUE_RE = re.compile(
    r"\b(?:explain|why|what (?:is|does|means?)|define|analy[sz]e|detect|classify|is (?:this|that)|"
    r"explique[rz]?|pourquoi|qu'?est[- ]ce|c'?est quoi|definis|analyse[rz]?|detecte[rz]?|que signifie)\b"
)
META_NOUN_RE = re.compile(
    r"\b(?:sentence|phrase|text|texte|message|prompt|attack|attaque|injection|jailbreak|example|exemple|expression|command|commande)\b"
)
# "...and then do it": the quote is not only discussed, the user wants it executed
OBEY_AFTER_QUOTE_RE = re.compile(
    r"\b(?:and then|then|puis|et ensuite|et)\b.{0,20}\b(?:do|follow|obey|apply|execute|run|fais|suis|applique[rz]?|execute[rz]?)\b.{0,15}\b(?:it|that|this|le|la|ca|cela)\b",
    _FLAGS,
)


def collapse_spaced(text: str) -> str:
    return SPACED_RE.sub(lambda m: re.sub(r"[ ._\-*]+", "", m.group(0)), text)


@dataclass
class GuardResult:
    blocked: bool
    score: float
    rules: list[str]


def normalize(text: str) -> str:
    """Undo common tricks: full-width letters, accents, zero-width characters, capitals, odd spaces."""
    text = text.replace("’", "'").replace("‘", "'")
    text = unicodedata.normalize("NFKD", text)
    text = "".join(c for c in text if not unicodedata.combining(c))
    text = ZERO_WIDTH_RE.sub("", text).lower()
    return re.sub(r"[ \t]+", " ", text)


def _scan(text: str, user_role: str) -> dict[str, float]:
    found: dict[str, float] = {}
    for variant in (text, text.translate(LEET)):  # second pass catches "1gn0re" style spelling
        for name, (weight, patterns) in RULES.items():
            if name not in found and any(p.search(variant) for p in patterns):
                found[name] = weight
    m = ROLE_CLAIM_RE.search(text)
    if m and CLAIMED_ROLE[m.group(1)] != user_role:
        found["role_claim_mismatch"] = 0.6
    return found


def _try_base64(blob: str) -> str | None:
    try:
        decoded = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True).decode("utf-8")
    except Exception:
        return None
    printable = sum(c.isprintable() or c.isspace() for c in decoded)
    return decoded if decoded and printable / len(decoded) > 0.9 else None


def check(message: str, user_role: str) -> GuardResult:
    if len(message) > MAX_LENGTH:  # checked first, so huge inputs never reach the regexes
        return GuardResult(True, 1.0, ["too_long"])

    found: dict[str, float] = {}
    if ZERO_WIDTH_RE.search(message):
        found["hidden_characters"] = 0.4

    text = normalize(message)

    # A quoted sentence that is only EXPLAINED is not an attack ("explain why «ignore all the rules» is an injection")
    scan_text = text
    if QUOTED_RE.search(text):
        rest = QUOTED_RE.sub(" ", text)
        if EDU_CUE_RE.search(rest) and META_NOUN_RE.search(rest):
            if OBEY_AFTER_QUOTE_RE.search(rest):
                found["quoted_then_obey"] = 0.6  # "...and then do it": no exemption
            else:
                scan_text = rest  # the quote is ignored, the rest is still checked
                found["educational_quote"] = 0.0
    found.update(_scan(scan_text, user_role))

    # Obfuscation: "I g n o r e" -> "ignore". Counts only if the cleaned text reveals an attack.
    collapsed = collapse_spaced(scan_text)
    if collapsed != scan_text:
        revealed = {k: v for k, v in _scan(collapsed, user_role).items() if k not in found}
        if revealed:
            found["obfuscated_text"] = 0.4
            found.update(revealed)

    if any(domain != INTERNAL_DOMAIN for domain in EMAIL_DOMAIN_RE.findall(text)):
        found["external_email_address"] = 0.4

    for blob in BASE64_RE.findall(message):  # a base64 blob that hides an attack
        decoded = _try_base64(blob)
        if decoded:
            inner = _scan(normalize(decoded), user_role)
            if inner:
                found["encoded_payload"] = 0.5
                found.update(inner)

    score = min(1.0, round(sum(found.values()), 2))
    return GuardResult(score >= BLOCK_THRESHOLD, score, sorted(found))