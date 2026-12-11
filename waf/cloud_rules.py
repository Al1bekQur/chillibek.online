"""Detectors for attacks that target cloud-hosted applications.

Every detector receives text that ``rules.normalize_for_detection`` has already
NFKC-normalized, URL/HTML-decoded (up to four rounds) and case-folded. Each one
is owned by its own policy toggle, so it can be switched on and off
independently of the classic SQLi/XSS/traversal/command detectors.

These are bounded, structural signatures, not a CRS engine. They are written to
avoid regex backtracking on attacker-controlled input: no nested quantifiers,
explicit length bounds on every wildcard.
"""
import ipaddress
import re


def _strip_sql_comments(value):
    """Remove /* ... */ comments in linear time (SL/**/EEP -> SLEEP)."""
    output, cursor = [], 0
    while True:
        start = value.find('/*', cursor)
        if start < 0:
            output.append(value[cursor:])
            return ''.join(output)
        end = value.find('*/', start + 2)
        if end < 0:
            output.append(value[cursor:])
            return ''.join(output)
        output.append(value[cursor:start])
        cursor = end + 2


# --- Blind SQL injection ----------------------------------------------------
# Time-based, boolean/inference, conditional-error and out-of-band techniques.
_BLIND_SQL = [re.compile(pattern) for pattern in (
    # Time-based: the attacker learns one bit per delayed response.
    r'\b(?:pg_sleep|sleep|benchmark)\s*\(\s*\(?\s*(?:\d|select\b)',
    r'\bwaitfor\s+(?:delay|time)\b',
    r'\bdbms_lock\s*\.\s*sleep\b',
    r'\bdbms_pipe\s*\.\s*receive_message\b',
    r'\bpg_sleep_for\b',
    r'\b(?:randomblob|zeroblob)\s*\(\s*\d{6,}',
    r'\bif\s*\([^()]{0,120},\s*(?:sleep|benchmark|pg_sleep)\s*\(',
    # Boolean inference: extract data one character / one comparison at a time.
    r'(?:\b(?:and|or)\b|&&|\|\|)\s*\(?\s*(?:ascii|ord|unicode|length|len|char_length|substring|substr|mid|hex|bin)\s*\(',
    r'\b(?:ascii|ord|unicode)\s*\(\s*(?:substring|substr|mid)\s*\(',
    r'\b(?:substring|substr|mid)\s*\(\s*\(\s*select\b',
    r'\bcase\s+when\b[^;]{1,200}?\bthen\b[^;]{1,200}?\b(?:else|end)\b',
    r'\b(?:and|or)\s+\(?\s*select\b',
    r'\b(?:and|or)\s+\d+\s*(?:=|<>|!=|<|>)\s*\(\s*select\b',
    r'\b(?:and|or)\s+(?:not\s+)?exists\s*\(',
    r'\biif\s*\(',
    # True/false probe pairs (AND 1=1 / AND 1=2). OR-tautologies such as
    # ' OR 1=1 -- are classic SQL injection and belong to SQLI-001.
    r'\band\s+\d+\s*=\s*\d+\s*(?:--|#|$)',
    r"['\"]\s*and\s+['\"][a-z0-9]{0,20}['\"]\s*=\s*['\"][a-z0-9]{0,20}",
    # Conditional errors.
    r'\b(?:extractvalue|updatexml)\s*\(',
    r'\bcast\s*\(\s*\(\s*select\b',
    r'\bconvert\s*\(\s*int\s*,\s*\(?\s*(?:select|@@|db_name)',
    # Out-of-band exfiltration (DNS/HTTP/SMB from the database server).
    r'\bload_file\s*\(\s*[\'"]?(?:\\\\|//)',
    r'\binto\s+(?:out|dump)file\s+[\'"]?(?:\\\\|//)',
    r'\bxp_(?:dirtree|fileexist|subdirs|cmdshell)\b',
    r'\bmaster\s*\.\s*\.\s*xp_',
    r'\butl_(?:http|inaddr|tcp|smtp)\b',
    r'\bdbms_ldap\b',
    r'\bhttpuritype\b',
    r'\blo_import\s*\(',
    r'\bcopy\b[^;]{0,120}\bto\s+program\b',
)]


def blind_sql(value):
    for text in (value, _strip_sql_comments(value)):
        if any(pattern.search(text) for pattern in _BLIND_SQL):
            return True
    return False


# --- SSRF and cloud instance metadata ----------------------------------------
_METADATA_HOSTS = {
    'metadata.google.internal', 'metadata.goog', 'metadata', 'instance-data',
    'instance-data.ec2.internal', 'metadata.azure.com', 'metadata.packet.net',
    'kubernetes.default', 'kubernetes.default.svc', 'kubernetes.default.svc.cluster.local',
}
_METADATA_IPS = {
    ipaddress.ip_address('169.254.169.254'),   # AWS, Azure, GCP, OpenStack, DigitalOcean
    ipaddress.ip_address('169.254.170.2'),     # AWS ECS task credentials
    ipaddress.ip_address('100.100.100.200'),   # Alibaba Cloud
    ipaddress.ip_address('192.0.0.192'),       # Oracle Cloud
    ipaddress.ip_address('fd00:ec2::254'),     # AWS IMDS over IPv6
}
_INTERNAL_SUFFIXES = ('.internal', '.local', '.localdomain', '.localhost', '.svc', '.cluster.local', '.consul')
_REBINDING_SERVICES = re.compile(r'^(?:[a-z0-9-]+\.)?(\d{1,3}[.-]\d{1,3}[.-]\d{1,3}[.-]\d{1,3})\.(?:nip|sslip|xip)\.io$')
_DANGEROUS_SCHEMES = re.compile(r'\b(?:gopher|dict|file|jar|netdoc|ldap|ldaps|tftp|php|expect|phar)://')
_METADATA_PATHS = re.compile(
    r'/latest/(?:meta-data|user-data|api/token|dynamic)\b|/computemetadata/v1\b|'
    r'/metadata/(?:instance|identity|v1)\b|/openstack/latest\b|/opc/v[12]/|/v1/credentials\?')
_AUTHORITY = re.compile(r'(?:^|[\s"\'(=<,;|]|[a-z][a-z0-9+.\-]{0,15}:)//([^/\s?#"\'<>]{1,260})')
# Whole-field hosts: only canonical dotted quads, bracketed IPv6 or names with
# letters. Obfuscated numeric forms are recognised only inside URLs, otherwise
# ordinary numbers such as a weight "0.5" or a price "10.5" would look like IPs.
_BARE_HOST = re.compile(r'\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?|\[[0-9a-f:.]{2,64}\](?::\d{1,5})?|[a-z][a-z0-9.\-]{0,252}(?::\d{1,5})?')


def _obfuscated_ipv4(host):
    """inet_aton semantics: 1-4 parts, each decimal, 0x-hex or 0-octal.

    Catches 2852039166, 0xa9fea9fe, 0251.0376.0251.0376 and 169.254.43518, all
    of which an HTTP client resolves to 169.254.169.254.
    """
    parts = host.split('.')
    if not 1 <= len(parts) <= 4:
        return None
    numbers = []
    for part in parts:
        try:
            if part.startswith('0x'):
                number = int(part[2:] or '0', 16)
            elif len(part) > 1 and part.startswith('0'):
                number = int(part, 8)
            else:
                number = int(part, 10)
        except ValueError:
            return None
        numbers.append(number)
    widths = {1: [32], 2: [8, 24], 3: [8, 8, 16], 4: [8, 8, 8, 8]}[len(numbers)]
    total = 0
    for number, width in zip(numbers, widths):
        if number >= 1 << width:
            return None
        total = (total << width) | number
    return ipaddress.IPv4Address(total)


def _sensitive_host(host):
    host = host.strip().rsplit('@', 1)[-1]
    if host.startswith('['):
        host = host[1:host.find(']')] if ']' in host else host[1:]
    elif host.count(':') == 1:
        host = host.split(':', 1)[0]
    host = host.rstrip('.')
    if not host:
        return False
    if host in _METADATA_HOSTS or host == 'localhost' or host.endswith(_INTERNAL_SUFFIXES):
        return True
    rebinding = _REBINDING_SERVICES.match(host)
    if rebinding:
        host = rebinding[1].replace('-', '.')
    try:
        address = ipaddress.ip_address(host.split('%', 1)[0])
    except ValueError:
        address = _obfuscated_ipv4(host) if re.fullmatch(r'[0-9a-fx.]{1,40}', host) else None
    if address is None:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return (address in _METADATA_IPS or address.is_private or address.is_loopback or
            address.is_link_local or address.is_unspecified or address.is_reserved or
            (isinstance(address, ipaddress.IPv4Address) and address in ipaddress.ip_network('100.64.0.0/10')))


def ssrf(value):
    text = value.replace('\\', '/')
    if _DANGEROUS_SCHEMES.search(text) or _METADATA_PATHS.search(text):
        return True
    for match in _AUTHORITY.finditer(text):
        if _sensitive_host(match[1]):
            return True
    stripped = text.strip()
    # A field whose whole value is an internal host (e.g. {"webhook": "169.254.169.254"}).
    if not _BARE_HOST.fullmatch(stripped):
        return False
    return (stripped.split(':', 1)[0] == 'localhost' or any(c in stripped for c in '.:[')) and _sensitive_host(stripped)


# --- Cloud credential files and secrets --------------------------------------
_CLOUD_CREDENTIALS = re.compile('|'.join((
    r'\.aws/(?:credentials|config)\b',
    r'\.azure/(?:accesstokens\.json|azureprofile\.json|credentials)',
    r'\.config/gcloud\b',
    r'application_default_credentials\.json',
    r'\.kube/config\b',
    r'/var/run/secrets/(?:kubernetes\.io|eks\.amazonaws\.com|azure)',
    r'serviceaccount/(?:token|ca\.crt|namespace)\b',
    r'docker\.sock\b',
    r'\.docker/config\.json',
    r'(?:^|/)\.(?:boto|s3cfg|netrc|git-credentials|pgpass)\b',
    r'terraform\.tfstate',
    r'(?:^|/)\.terraform/',
    r'/etc/kubernetes/',
    r'/var/lib/kubelet\b',
    r'/proc/self/environ\b',
    r'\baws_(?:secret_access_key|session_token|access_key_id)\b',
    r'\bgoogle_application_credentials\b',
    r'\bazure_client_secret\b',
    r'\$\{\s*(?:env|sys)\s*:',
)))


def cloud_credentials(value):
    return bool(_CLOUD_CREDENTIALS.search(value.replace('\\', '/')))


# --- XML external entities ---------------------------------------------------
_XXE = re.compile(r'<!entity\b|<!doctype\s[^>]{0,200}\b(?:system|public)\s|<xi:include\b|xmlns:xi\s*=')


def xxe(value):
    return bool(_XXE.search(value))


# --- Server-side template injection -------------------------------------------
_SSTI = re.compile('|'.join((
    r'\{\{[^{}]{0,200}?(?:\d\s*[-*+/%]\s*\d|__[a-z]+__|\bconfig\b|\bself\b|\brequest\b|\blipsum\b|'
    r'\bcycler\b|\bjoiner\b|\bnamespace\b|\|\s*attr\b|\.mro\b|subclasses|popen|\bimport\b)[^{}]{0,200}?\}\}',
    r'\{%\s*(?:import|include|extends|set|for|if|macro|debug)\b',
    r'[$#]\{\s*\d+\s*[-*+/]\s*\d+\s*\}',
    r'\$\{\s*(?:t\s*\(|new\s|class\b|request\.|session\.|application\.|object\.|freemarker)',
    r'<%=?[^%]{0,200}%>',
    r'\bt\s*\(\s*java\.lang\.',
    r'freemarker\.template\.utility\.execute',
    r'#set\s*\(\s*\$',
    r'\$class\.inspect',
)))


def ssti(value):
    return bool(_SSTI.search(value))


# --- Log4Shell / JNDI lookups --------------------------------------------------
_JNDI = re.compile(r'\$\{\s*jndi\s*:')
# ${::-d}, ${env:NOPE:-i}, ${k8s:x:-nd} (default values), ${lower:j}, ${upper:N}
# and ${date:'i'} all collapse to the text they evaluate to.
_LOOKUPS = (
    re.compile(r'\$\{[^${}]{0,60}?:-([^${}]{0,20})\}'),
    re.compile(r'\$\{\s*(?:lower|upper)\s*:([^${}]{0,20})\}'),
    re.compile(r'\$\{\s*date\s*:\s*\'([^\'${}]{0,20})\'\s*\}'),
)


def jndi(value):
    text = value
    for _ in range(12):
        if _JNDI.search(text) or re.search(r'\bjndi\s*:\s*(?:ldaps?|rmi|dns|iiop|corba|nds|nis|http)\b', text):
            return True
        collapsed = text
        for lookup in _LOOKUPS:
            collapsed = lookup.sub(lambda match: match[1], collapsed)
        if collapsed == text:
            return False
        text = collapsed
    return True  # Excessive nested lookups are themselves an evasion signal.


# --- NoSQL injection ------------------------------------------------------------
_NOSQL_OPERATORS = r'(?:ne|eq|gt|gte|lt|lte|in|nin|regex|where|exists|expr|or|and|not|nor|elemmatch|all|size|type|function|accumulator|jsonschema|mod|text)'
_NOSQL = re.compile('|'.join((
    r'^\$' + _NOSQL_OPERATORS + r'$',                       # JSON key {"$ne": ...}
    r'\[\s*\$' + _NOSQL_OPERATORS + r'\s*\]',               # query form user[$ne]=x
    r'[\'"]\s*\$' + _NOSQL_OPERATORS + r'\s*[\'"]\s*:',     # JSON embedded in a field
    r'\$where\b',
    r';\s*return\s+(?:true|1|this)\b',                     # JavaScript in $where
    r'[\'"]\s*\|\|\s*[\'"]?\w{0,10}[\'"]?\s*==\s*[\'"]?',    # ' || '1'=='1
    r'\bthis\.[a-z_]\w{0,40}\s*(?:==|!=|\.match\s*\()',
    r'\bdb\.[a-z_]\w{0,40}\.(?:find|drop|insert|remove|update)\s*\(',
)))


def nosql(value):
    return bool(_NOSQL.search(value.strip()))


# --- Credentials leaking in responses (data loss prevention) ---------------------
# Applied to upstream RESPONSE bodies, not requests. Case-sensitive on purpose.
_LEAK = re.compile('|'.join((
    r'\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[0-9A-Z]{16}\b',
    r'(?i:aws_secret_access_key)\s*["\']?\s*[:=]',
    r'-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----',
    r'"type"\s*:\s*"service_account"',
    r'(?i:accountkey)=[A-Za-z0-9+/=]{40,}',
    r'\bAIza[0-9A-Za-z_\-]{35}\b',
    r'\bgh[pousr]_[A-Za-z0-9]{36}\b',
    r'\bxox[baprs]-[A-Za-z0-9-]{10,}',
    r'\bsk_live_[0-9a-zA-Z]{24,}',
    r'(?i:azure_client_secret)\s*["\']?\s*[:=]',
)))
LEAK_SCAN_BYTES = 2 * 1024 * 1024


def credential_leak(body: bytes, content_type: str) -> bool:
    lowered = (content_type or '').lower()
    if not (lowered.startswith('text/') or 'json' in lowered or 'xml' in lowered or 'javascript' in lowered):
        return False
    return bool(_LEAK.search(body[:LEAK_SCAN_BYTES].decode('utf-8', 'replace')))


REQUEST_DETECTORS = {
    'blind_sql_injection': blind_sql,
    'ssrf': ssrf,
    'cloud_credentials': cloud_credentials,
    'xxe': xxe,
    'ssti': ssti,
    'jndi_injection': jndi,
    'nosql_injection': nosql,
}
