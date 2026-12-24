"""Bounded canonicalization and structural detectors. These are not a CRS engine."""
import html
import re
import unicodedata
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import unquote_plus

from .parsing import InvalidInspectionInput
from .cloud_rules import REQUEST_DETECTORS as CLOUD_DETECTORS


@dataclass(frozen=True)
class DetectionRule:
    rule_id: str
    category: str
    score: int
    description: str


RULES = [
    DetectionRule('SQLI-001', 'sql_injection', 6, 'SQL sequences, comparisons, stacked queries and delay functions.'),
    DetectionRule('XSS-001', 'xss', 6, 'Executable HTML elements, event attributes and unsafe URL schemes.'),
    DetectionRule('TRAV-001', 'path_traversal', 6, 'Canonical traversal segments and sensitive file paths.'),
    DetectionRule('CMD-001', 'command_injection', 6, 'Shell command substitution and chained command execution.'),
    DetectionRule('BSQLI-001', 'blind_sql_injection', 6, 'Time-based, boolean-inference, conditional-error and out-of-band SQL injection.'),
    DetectionRule('SSRF-001', 'ssrf', 6, 'Cloud metadata endpoints, internal/obfuscated addresses and dangerous URL schemes.'),
    DetectionRule('CLOUD-001', 'cloud_credentials', 6, 'Cloud credential files, orchestration secrets and credential environment variables.'),
    DetectionRule('XXE-001', 'xxe', 6, 'XML external entities, DOCTYPE SYSTEM/PUBLIC identifiers and XInclude.'),
    DetectionRule('SSTI-001', 'ssti', 6, 'Server-side template expressions (Jinja2, Twig, Freemarker, Velocity, SpEL, ERB).'),
    DetectionRule('JNDI-001', 'jndi_injection', 6, 'Log4Shell JNDI lookups, including nested-lookup obfuscation.'),
    DetectionRule('NOSQL-001', 'nosql_injection', 6, 'NoSQL operator injection ($ne, $where, $regex) and server-side JavaScript.'),
]
CLOUD_CATEGORIES = tuple(CLOUD_DETECTORS)
REQUEST_CATEGORIES = ('sql_injection', 'xss', 'path_traversal', 'command_injection') + CLOUD_CATEGORIES


def normalize_for_detection(value: str) -> str:
    _validate_text(value)
    normalized = unicodedata.normalize('NFKC', value)
    for _ in range(4):
        decoded = html.unescape(unquote_plus(normalized))
        if decoded == normalized:
            break
        normalized = decoded
    return normalized.replace('\x00', '').casefold()


def _sql(value):
    keywords = {'union', 'select', 'from', 'and', 'or', 'sleep', 'benchmark', 'waitfor'}
    # Linear comment scanning: repeated unclosed /* must not cause regex backtracking.
    output, cursor = [], 0
    while True:
        start = value.find('/*', cursor)
        if start < 0:
            output.append(value[cursor:])
            break
        end = value.find('*/', start + 2)
        if end < 0:
            output.append(value[cursor:])
            break
        output.append(value[cursor:start])
        left = re.search(r'[a-z]{1,12}$', value[max(cursor, start-12):start])
        right = re.match(r'[a-z]{1,12}', value[end+2:end+14])
        output.append('' if left and right and left[0]+right[0] in keywords else ' ')
        cursor = end + 2
    variants = [''.join(output)]
    for text in variants:
        text = re.sub(r'--[^\r\n]*[\r\n]+', ' ', text)
        words = ' '.join(re.findall(r'[a-z_]+|\d+|[^\w\s]', text))
        if re.search(r'\bunion\s+(?:all\s+|distinct\s+)?select\b|\bselect\s+(?:\*|\w+(?:\s*,\s*\w+)*)\s+from\s+\w+', words):
            return True
        if re.search(r'\b(?:or|and)\s+[\s\x27\x22]*(?:\d+|[a-z_]+)[\s\x27\x22]*(?:=|<>|!=)\s*[\s\x27\x22]*(?:\d+|[a-z_]+)', text):
            return True
        # LIKE is also an English word ('or something like that'): need an SQL operand.
        if re.search(r'\b(?:or|and)\s+[\s\x27\x22(]*(?:\d+|[a-z_]+)[\s\x27\x22)]*\blike\b\s*(?:[\x27\x22%(]|\d|[a-z_]+\s*\()', text):
            return True
        # MySQL treats || as OR and && as AND, so '||'1'='1 needs no keyword.
        # Require a quote before the operator and a comparison after it.
        if re.search(r'[\x27\x22]\s*(?:\|\||&&)\s*[\x27\x22]?\s*(?:\d+|[a-z_]+)\s*[\x27\x22]?\s*(?:=|<>|!=|\blike\b)', text):
            return True
        if re.search(r'\b(?:pg_sleep|sleep|benchmark)\s*\(\s*\d|\bwaitfor\s+delay\b|\b(?:extractvalue|updatexml)\s*\(', text):
            return True
        if re.search(r'\b(?:or|and)\s+(?:true\b|exists\s*\(\s*select\b)|\b(?:randomblob|zeroblob)\s*\(\s*\d{6,}', text):
            return True
        if re.search(r';\s*(?:drop|alter|insert|delete|update|exec(?:ute)?|select)\b', text):
            return True
        if re.search(r'\b(?:load_file|into\s+(?:out|dump)file|information_schema)\b', text):
            return True
    return False


class _HTMLInspection(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.dangerous = False

    def handle_starttag(self, tag, attrs):
        if tag in {'script', 'iframe', 'object', 'embed', 'base', 'animate', 'set', 'foreignobject'}:
            self.dangerous = True
        for name, value in attrs:
            if name.startswith('on') and len(name) > 2 or name == 'srcdoc':
                self.dangerous = True
            if value and name in {'href', 'src', 'action', 'formaction', 'xlink:href', 'data'} and _unsafe_scheme(value):
                self.dangerous = True

    handle_startendtag = handle_starttag


def _unsafe_scheme(value):
    compact = re.sub(r'[\s\x00-\x20\x7f]+', '', value)
    return compact.startswith(('javascript:', 'vbscript:', 'data:text/html', 'data:image/svg+xml'))


def _xss(value):
    # Newer Python patch releases parse malformed marked declarations silently;
    # older ones raised. Decide here so the verdict does not depend on the build.
    if re.search(r'<!\[(?!cdata\[)', value):
        return True
    parser = _HTMLInspection()
    try:
        parser.feed(value)
        parser.close()
    except AssertionError:
        # HTMLParser's marked-section scanner asserts on input such as
        # <![audit]>. Treat that malformed markup as an optional XSS match;
        # Block/Monitor/OFF still belong to the central request policy.
        return True
    return (parser.dangerous or _unsafe_scheme(value.strip()) or
            bool(re.search(r'<\s*(?:script|iframe|object|embed)\b|\bon[a-z]+\s*=\s*[\x22\x27]?(?:alert|confirm|prompt|fetch|eval)\s*\(', value)))


def _escapes_root(path):
    # Net depth, like os.path.normpath: 'menu/soups/../salads' stays inside the
    # base directory and is legitimate; '../x' or 'a/../../x' climbs out of it.
    depth = 0
    for segment in path.split('/'):
        if segment == '..':
            depth -= 1
            if depth < 0:
                return True
        elif segment not in ('', '.'):
            depth += 1
    return False


def _traversal(value):
    path = value.replace('\\', '/')
    # A lone '..' inside a sentence is punctuation; it is a path only by itself.
    if path.strip() == '..' or any(_escapes_root(token) for token in re.split(r'[\s=?&;,:\x22\x27()<>|]+', path)
                                   if '..' in token and '/' in token):
        return True
    # Server file locations never appear in restaurant input. '/' must start a
    # value or follow a separator, so ordinary web addresses are not affected.
    if re.search(r'(?:^|[\s=\x22\x27(,;|]|file:/{0,2})/+(?:private/)?(?:etc|proc|root|var/(?:log|www|spool|run|lib|adm|mail|apache2?)'
                 r'|usr/(?:local|lib|s?bin|share)|opt/(?:lampp|xampp|apache2?))/+[\w.@-]', path):
        return True
    if re.search(r'(?:0x2e){2}(?:0x2f|0x5c|/)', path):
        return True
    return bool(re.search(r'(?:^|[/\s=])(?:etc/(?:passwd|shadow)|proc/self|windows/(?:win.ini|system32))\b|\b[a-z]:/', path)
                or re.search(r'(?:^|/)(?:\.env(?:\.[\w-]+)?|\.git|id_rsa|wp-config\.php)(?:$|[/\s?])', path))


def _command(value):
    # Require shell structure AND an executable token, not ordinary punctuation.
    separator = r'(?:\$\(|`|(?:;|&&|\|\||\|)\s*)\s*'
    # Tokens that are rarely ordinary words: the name alone is enough.
    distinct = r'(?:echo|curl|wget|bash|cmd(?:\.exe)?|powershell|whoami|netcat|python\d*|perl|uname|printenv)\b'
    # Tokens that also occur in normal text: require a command-like continuation
    # (end of input, another operator, or an option/path/address/variable).
    ambiguous = r'(?:cat|sh|id|nc|rm|ping|ls|sleep)\b'
    continuation = r'(?=\s*(?:$|[;&|<>)`])|\s+(?:[-/.$~\x22\x27\d]|[\w-]+[./]\w))'
    return bool(re.search(separator + r'(?:' + distinct + r'|' + ambiguous + continuation + r')', value))


DETECTORS = {'sql_injection': _sql, 'xss': _xss, 'path_traversal': _traversal, 'command_injection': _command, **CLOUD_DETECTORS}


def inspect_values(values: list[str], enabled_categories: set[str] | None = None) -> tuple[list[str], int]:
    if not isinstance(values, (list, tuple)):
        raise InvalidInspectionInput('Inspection requires a sequence of text values.')
    matched = set()
    for value in values:
        _validate_text(value)
        if enabled_categories == set():
            continue
        for offset in range(0, max(1, len(value)), 32512):
            normalized = normalize_for_detection(value[offset:offset + 32768])
            for rule in RULES:
                if rule.rule_id not in matched and (enabled_categories is None or rule.category in enabled_categories):
                    if DETECTORS[rule.category](normalized):
                        matched.add(rule.rule_id)
    rules = [rule for rule in RULES if rule.rule_id in matched]
    return [rule.rule_id for rule in rules], sum(rule.score for rule in rules)


def _validate_text(value):
    # Do not coerce arbitrary objects (or bytes) through attacker-controlled
    # __str__. Lone JSON surrogates are invalid application text in every mode.
    if not isinstance(value, str):
        raise InvalidInspectionInput('Inspection values must be text.')
    try:
        value.encode('utf-8', 'strict')
    except UnicodeError:
        raise InvalidInspectionInput('Invalid Unicode text.') from None


def inspect_headers(headers) -> bool:
    names = [name.lower() for name, _ in headers.items()]
    return (any(name in names for name in ('x-http-method-override', 'x-method-override', 'x-http-method')) or
            any(any(ord(char) < 32 and char != '\t' or ord(char) == 127 for char in value)
                for _, value in headers.items()))
