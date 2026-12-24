"""Train and evaluate ML-001 (waf/ml_anomaly.py).

Needs scikit-learn (requirements-ml.txt) and public data; neither is required on
the server or stored here. Clone each repository into DATA (--depth 1):

    github.com/Morzeux/HttpParamsDataset, github.com/danielmiessler/SecLists,
    github.com/swisskyrepo/PayloadsAllTheThings (as DATA/PATT), github.com/fuzzdb-project/fuzzdb,
    github.com/UniversalDependencies/<X> for every name in TRAIN_TEXT and EXAM_TEXT.

    python -m waf.scripts.train_ml --data DATA --dev    # design decisions: training sources only
    python -m waf.scripts.train_ml --data DATA          # final model, then the exam

Split discipline: fuzzdb and EXAM_TEXT are the exam. They are never trained on,
calibrated on or used to choose settings. Payloads that also occur in fuzzdb are
removed from training; near-duplicates may remain, because public lists borrow
from one another. The leave-one-family-out rows are therefore the fairest
estimate for unknown attacks.
"""
import argparse
import csv
import json
import math
import random
from array import array
from base64 import b64encode
from collections import Counter
from pathlib import Path

import numpy as np
from scipy.sparse import csr_matrix
from sklearn.linear_model import LogisticRegression

from waf.ml_anomaly import BUCKETS, MODEL_PATH, PLAIN, WINDOW, Model, anomaly_score, features, novelty, shape, windows
from waf.rules import inspect_values, normalize_for_detection

REPORT = Path('security/reports/ml-results.json')
TRAIN_TEXT = ('UD_Russian-Taiga', 'UD_Russian-GSD', 'UD_Kazakh-KTB', 'UD_English-EWT', 'UD_Russian-SynTagRus')
EXAM_TEXT = ('UD_Russian-PUD', 'UD_English-PUD', 'UD_Kyrgyz-KTMU', 'UD_Tatar-NMCTT', 'UD_English-LinES', 'UD_Russian-Poetry')
CAP = 3000  # Payloads per family and source.
S, P = 'SecLists/Fuzzing/', 'PATT/'
TRAIN_LISTS = {
    'sqli': [S + 'Databases/SQLi/*.txt', S + 'Databases/SQLi/sqlmap-risk-classified/*/*.txt', S + 'login_bypass.txt', P + 'SQL Injection/Intruder/*'],
    'xss': [S + 'XSS/robot-friendly/*.txt', S + 'XSS/Polyglots/*.txt', P + 'XSS Injection/Intruders/*'],
    'path-traversal': [S + 'LFI/*.txt', S + 'LFI/Windows/Windows-LFI*.txt', P + 'Directory Traversal/Intruder/*', P + 'File Inclusion/Intruders/*'],
    'cmdi': [P + 'Command Injection/Intruder/*'],
    'ldap': [S + 'LDAP.Fuzzing.txt', P + 'LDAP Injection/Intruder/LDAP_FUZZ*.txt'],
    'nosql': [S + 'Databases/SQLi/NoSQL.txt', P + 'NoSQL Injection/Intruder/*'],
    'ssi': [S + 'SSI-Injection-Jhaddix.txt', P + 'Server Side Include Injection/Files/*.txt'],
    'xxe': [S + 'XXE-Fuzzing.txt', S + 'XML-FUZZ.txt', P + 'XXE Injection/Intruders/*'],
    'ssti': [S + 'template-engines-*.txt', P + 'Server Side Template Injection/Intruder/*'],
    'crlf': [P + 'CRLF Injection/Files/*.txt'],
    'format-string': [S + 'FormatString-Jhaddix.txt'],
}
F = 'fuzzdb/attack/'
EXAM_LISTS = {
    'sqli': [F + 'sql-injection/**/*.txt'],
    'xss': [F + 'xss/xss-*.txt', F + 'xss/XSSPolyglot.txt', F + 'html_js_fuzz/HTML5sec_Injections.txt'],
    'path-traversal': [F + 'path-traversal/*.txt', F + 'lfi/JHADDIX_LFI.txt'],
    'cmdi': [F + 'os-cmd-execution/command-*.txt', F + 'os-cmd-execution/OSCommandInject*.txt'],
    'ldap': [F + 'ldap/ldap-injection.txt'], 'nosql': [F + 'no-sql-injection/*.txt'],
    'ssi': [F + 'server-side-include/*.txt'], 'xxe': [F + 'xml/xml-attacks.txt'],
    'crlf': [F + 'http-protocol/crlf-injection.txt'], 'format-string': [F + 'format-strings/format-strings.txt'],
    'xpath': [F + 'xpath/xpath-injection.txt'],  # Has no training list and no signature rule.
}


def lists(root, patterns):
    result = {}
    for pattern in patterns:
        for path in sorted(root.glob(pattern)):
            if path.is_file() and 'README' not in path.name:
                for line in path.read_text(encoding='utf-8', errors='replace').splitlines():
                    line = line.strip()
                    if line and not line.startswith('# ') and len(line) < 2000:
                        result.setdefault(normalized(line), line)
    return result


def normalized(value):
    try:
        return normalize_for_detection(value)
    except ValueError:
        return value.casefold()


def http_params(root, name):
    with (root / 'HttpParamsDataset' / f'payload_{name}.csv').open(encoding='utf-8', newline='') as handle:
        return [(row['payload'], row['attack_type']) for row in csv.DictReader(handle)]


def sentences(root, banks, test=None):
    texts = []
    for bank in banks:
        for path in sorted((root / bank).glob('*.conllu')):
            if test is None or ('-test' in path.name) == test:
                with path.open(encoding='utf-8') as handle:
                    texts += [line[9:].strip() for line in handle if line.startswith('# text = ')]
    return list(dict.fromkeys(texts))


def site_values(rng, words, count):
    """Shapes the restaurant API really receives, filled with random real words."""
    word = lambda: rng.choice(words)
    number = lambda top: str(rng.randrange(1, top))
    make = [
        lambda: f'{word().capitalize()} {word()}', lambda: f'{word()}, {word()}, {word()} и {word()}',
        lambda: number(9000), lambda: number(900) + rng.choice([' г', 'г', ' мл', ' гр.', ' шт', ' g']),
        lambda: f'{number(9)},{number(9)} л', lambda: f'{number(400)}/{number(90)}/{number(50)} г',
        lambda: f'{word().capitalize()} «{word()}» ({number(400)} г)', lambda: f'{word()} & {word()}',
        lambda: f'{word().capitalize()} - {word()}; {word()}!', lambda: f'"{word()}" {word()} - {number(100)}%',
        lambda: f'https://images.unsplash.com/photo-{rng.randrange(10**12, 10**13)}-{rng.randrange(16**12):012x}?w={number(2000)}&q={number(99)}&auto=format&fit=crop',
        lambda: f'https://{rng.choice(["i.ibb.co", "cdn.example.kz", "chillibek.online", "static.tildacdn.com"])}/{rng.randrange(16**7):07x}/{rng.choice(["img", "photo_1", "dish-2"])}.{rng.choice(["jpg", "png", "webp"])}',
        lambda: f'https://encrypted-tbn0.gstatic.com/images?q=tbn:{"".join(rng.choices("ABCDEFabcdef0123456789_-", k=40))}&s',
        lambda: rng.choice(['name', 'description', 'weight', 'price', 'image_url', 'category', 'items', 'id', 'qty', 'table_number', 'status', 'username']),
        lambda: rng.choice(['/api/menu', '/api/orders', '/api/staff/login', '/api/menu/add', f'/api/menu/edit/{number(500)}', f'/api/orders/{number(5000)}', '/']),
        lambda: rng.choice(['breakfasts', 'salads', 'pending', 'cooking', 'ready', 'admin', 'chef']),
        lambda: f'{number(99)}.{number(99)}', lambda: f'{number(9)}.{number(9)} л', lambda: f'{number(9000)} ₸ / {number(9000)}₸',
        lambda: f'{word()} {word()}{rng.choice(["...", "!!!", "))", " :)", "?!", "…", " ❤️", " 🌶🌶"])}',
        lambda: f'{word().capitalize()} №{number(99)} ({word()}/{word()}), {word()} + {word()}', lambda: f"{word()} '{word()}' {number(30)} см",
        lambda: f'#{word()} #{word()}', lambda: f'{word()} ({number(99)}%), {number(99)}°C', lambda: f'* {word()}: {word()}; {word()} = {number(99)}',
        lambda: f'+7 (7{number(99):0>2}) {number(999):0>3}-{number(99):0>2}-{number(99):0>2}',
        lambda: f'2026-{number(12):0>2}-{number(28):0>2}T{number(23):0>2}:{number(59):0>2}:00+05:00',
    ]
    return [rng.choice(make)() for _ in range(count)]

def matrix(texts):
    rows, columns, data, owner = [], [], [], []
    for index, text in enumerate(texts):
        for window in windows(text):
            grams = features(window)
            rows += [len(owner)] * len(grams)
            columns += grams
            data += [1 / math.sqrt(len(grams))] * len(grams)
            owner.append(index)
    return csr_matrix((np.array(data, dtype=np.float32), (rows, columns)), shape=(len(owner), BUCKETS)), np.array(owner)


class Trainer:
    """Feature matrices are built once and reused by every leave-one-out fit."""

    def __init__(self, attacks, ordinary, calibration, rate):
        self.kinds = np.array([kind for _, kind in attacks])
        self.ordinary, self.calibration, self.rate = ordinary, calibration, rate
        self.attack_x, self.attack_owner = matrix([text for text, _ in attacks])
        self.ordinary_x, _ = matrix(ordinary)
        self.calibration_x, self.calibration_owner = matrix(calibration)
        self.plain = np.array([bool(PLAIN.fullmatch(text)) for text in calibration])
        self.counts, self.totals = Counter(), Counter()
        for text in ordinary:
            source = '\x02\x02' + shape(text) + '\x03'
            for index in range(2, len(source)):
                char, one, two = source[index], source[index - 1], source[index - 2:index]
                self.counts.update((char, one + char, two + char))
                self.totals.update(('', one, two))
        self.alphabet = len({key for key in self.counts if len(key) == 1}) + 100
        novel = np.array([0 if plain else novelty(text, self.counts, self.totals, self.alphabet)
                          for text, plain in zip(calibration, self.plain)])
        # Both voters share the false-positive budget.
        self.novelty_threshold = float(np.quantile(novel, 1 - rate / 2, method='higher'))

    def fit(self, without=None, c=100, power=0.5):
        from scipy.sparse import vstack
        use = np.flatnonzero(self.kinds[self.attack_owner] != without)
        owner, best = self.attack_owner[use], None
        for _ in range(2):
            kinds = self.kinds[owner]
            size = Counter(kinds)
            total = self.ordinary_x.shape[0]
            # power=1: every family counts equally; 0.5: in proportion to the root of its size.
            share = {kind: count ** (1 - power) for kind, count in size.items()}
            weight = np.concatenate([np.array([total * share[kind] / sum(share.values()) / size[kind] for kind in kinds]), np.ones(total)])
            label = np.concatenate([np.ones(len(use)), np.zeros(total)])
            learner = LogisticRegression(C=c, max_iter=400, solver='liblinear')
            learner.fit(vstack([self.attack_x[use], self.ordinary_x]), label, sample_weight=weight)
            # A long attack also contains harmless windows. Keep its strongest
            # window and the clearly malicious ones, then fit once more.
            margin = learner.decision_function(self.attack_x[use])
            best = np.full(len(self.kinds), -np.inf)
            np.maximum.at(best, owner, margin)
            keep = (margin >= 0) | (margin == best[owner])
            if keep.all():
                break
            use, owner = use[keep], owner[keep]
        margin = np.full(len(self.calibration), -np.inf)
        np.maximum.at(margin, self.calibration_owner, learner.decision_function(self.calibration_x))
        margin[self.plain] = -np.inf
        raw = learner.coef_[0]
        scale = float(np.abs(raw).max() / 32767)
        return {'weights': b64encode(array('h', np.round(raw / scale).astype(int).tolist()).tobytes()).decode(),
                'scale': scale, 'bias': float(learner.intercept_[0]), 'alphabet': self.alphabet,
                'counts': dict(sorted((k, v) for k, v in self.counts.items() if len(k) < 3 or v > 1)),
                'totals': dict(sorted(self.totals.items())),
                'classifier_threshold': float(np.quantile(margin, 1 - self.rate / 2, method='higher')),
                'novelty_threshold': self.novelty_threshold}


def summary(flags):
    return {'flagged': int(sum(flags)), 'total': len(flags), 'pct': round(100 * sum(flags) / len(flags), 2)}


def ml(model, texts):
    return [model.score(text) >= 1 for text in texts]


def rules(value):
    try:
        return bool(inspect_values([value])[0])
    except ValueError:
        return True  # The WAF rejects invalid text before detection.


def compare(models, payloads):
    result = {'rules': [rules(raw) for raw in payloads.values()]}
    for name, model in models.items():
        result[name] = ml(model, payloads)
    result['rules_or_ml'] = [a or b for a, b in zip(result['rules'], result['ml'])]
    return {name: summary(flags) for name, flags in result.items()}


def hide(rng, attack, ordinary):
    """Place an attack inside ordinary text, as in a comment or description field."""
    return rng.choice(ordinary)[:rng.randrange(5, 40)] + ' ' + attack + ' ' + rng.choice(ordinary)[:rng.randrange(0, 30)]


EVASIONS = {
    'inside_ordinary_text': lambda v, pad: pad[:300] + ' ' + v + ' ' + pad[:300],
    'after_60000_ordinary_characters': lambda v, pad: (pad + ' ') * (60000 // len(pad) + 1) + v,
    'comment_instead_of_space': lambda v, pad: v.replace(' ', '/**/'),
    'tab_instead_of_space': lambda v, pad: v.replace(' ', '\t'),
    'alternating_case': lambda v, pad: ''.join(c.upper() if i % 2 else c.lower() for i, c in enumerate(v)),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data', type=Path, required=True)
    parser.add_argument('--fpr', type=float, default=0.0005)
    parser.add_argument('--dev', action='store_true', help='Hold out part of the training sources; never score the exam.')
    parser.add_argument('--quick', action='store_true', help='With --dev: compare settings only.')
    parser.add_argument('--previous', type=Path, help='Older ml_model.json to score on the same exam.')
    args = parser.parse_args()
    rng = random.Random(20261224)
    exam = {family: lists(args.data, patterns) for family, patterns in EXAM_LISTS.items()}
    banned = {text for payloads in exam.values() for text in payloads}
    http = http_params(args.data, 'train')
    attacks = {}
    for family, patterns in TRAIN_LISTS.items():
        found = list(lists(args.data, patterns))
        if family == 'path-traversal':  # Bare file names are ordinary paths, not attack syntax.
            found = [t for t in found if '..' in t or '://' in t or '\\' in t or t.startswith(('/etc/', '/proc/', '/var/'))]
        rng.shuffle(found)
        known = list({normalized(value): 0 for value, kind in http if kind == family})
        rng.shuffle(known)
        attacks[family] = [t for t in dict.fromkeys(known[:CAP] + found[:CAP]) if t not in banned and not PLAIN.fullmatch(t)]
    held = {}
    if args.dev:
        for family, texts in attacks.items():
            rng.shuffle(texts)
            cut = max(len(texts) // 5, 1)
            held[family], attacks[family] = texts[:cut], texts[cut:]
    prose = sentences(args.data, TRAIN_TEXT, test=False)
    rng.shuffle(prose)
    words = sorted({w for s in prose[:20000] for w in s.split() if w.isalpha()})
    ordinary = [value for value, kind in http if kind == 'norm'] + prose[:90000] + site_values(rng, words, 30000)
    ordinary = list(dict.fromkeys(normalized(value) for value in ordinary))
    rng.shuffle(ordinary)
    calibration, ordinary = ordinary[:40000], ordinary[40000:]
    flat = [(text, family) for family, texts in attacks.items() for text in texts]
    # Short copies inside ordinary text teach the classifier to ignore padding.
    hidden = [(hide(rng, text, ordinary), family) for text, family in flat if len(text) <= WINDOW]
    trainer = Trainer(flat + hidden, ordinary, calibration, args.fpr)
    print('training', {k: len(v) for k, v in attacks.items()}, 'ordinary', len(ordinary), flush=True)
    model_data = trainer.fit()
    model = Model(model_data)
    if args.dev:
        for c, power in ((30, 1.0), (30, 0.5), (10, 0.5), (100, 0.5), (100, 1.0)):
            option = Model(trainer.fit(c=c, power=power))
            print('option', c, power, {family: (summary(ml(option, texts))['pct'],
                  summary(ml(option, [hide(rng, t, ordinary) for t in texts]))['pct']) for family, texts in held.items() if len(texts) > 9}, flush=True)
        if args.quick:
            return
        for family, texts in held.items():
            without = Model(trainer.fit(without=family))
            left = ml(without, texts)
            print(f'{family:15} seen {summary(ml(model, texts))["pct"]:6} | hidden {summary(ml(model, [hide(rng, t, ordinary) for t in texts]))["pct"]:6}'
                  f' | left out {summary(left)["pct"]:6} of {len(texts)}', [t[:45] for t, ok in zip(texts, left) if not ok][:4], flush=True)
        return

    models = {'ml': model}
    if args.previous:
        models['previous_ml'] = Model(json.loads(args.previous.read_text(encoding='utf-8')))
    report = {
        'scope': 'Offline evaluation on public data that was not used for training or calibration; not production traffic.',
        'training': {'attacks': {k: len(v) for k, v in attacks.items()}, 'ordinary': len(ordinary),
                     'calibration': len(calibration), 'target_false_positive_rate': args.fpr},
        'exam_attacks': {}, 'family_left_out_of_training': {}, 'exam_ordinary': {}, 'evasion': {},
        'http_params_test': {}, 'ordinary_http_params_test': {},
    }
    for family, payloads in exam.items():
        report['exam_attacks'][family] = compare(models, payloads)
        without = Model(trainer.fit(without=family)) if family in attacks else model
        report['family_left_out_of_training'][family] = summary(ml(without, payloads))
    for bank in EXAM_TEXT:
        report['exam_ordinary'][bank] = compare(models, {normalized(t): t for t in sentences(args.data, [bank])})
    test = http_params(args.data, 'test')
    for family in ('sqli', 'xss', 'cmdi', 'path-traversal'):
        report['http_params_test'][family] = compare(models, {normalized(v): v for v, k in test if k == family})
    report['ordinary_http_params_test'] = compare(models, {normalized(v): v for v, k in test if k == 'norm'})
    MODEL_PATH.write_text(json.dumps({**model_data, 'trained_on': report['training']}, ensure_ascii=False, separators=(',', ':')) + '\n', encoding='utf-8')
    from waf.ml_anomaly import load_model
    load_model.cache_clear()
    pad = 'Плов с говядиной и рисом, свежий салат, хлеб и чай. ' * 6
    sample = [raw for payloads in exam.values() for text, raw in payloads.items() if len(raw) <= 200 and model.score(text) >= 1]
    sample = rng.sample(sample, 300)
    for name, change in EVASIONS.items():
        report['evasion'][name] = summary([anomaly_score([change(v, pad)], normalized) >= 1 for v in sample])
    REPORT.write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    print(json.dumps(report, ensure_ascii=False))


if __name__ == '__main__':
    main()
