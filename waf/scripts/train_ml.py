"""Train and honestly evaluate ML-001 (waf/ml_anomaly.py).

Needs scikit-learn (requirements-ml.txt) and public data, neither of which is
required on the server or stored in this repository:

    git clone --depth 1 https://github.com/Morzeux/HttpParamsDataset   DATA/HttpParamsDataset
    git clone --depth 1 https://github.com/swisskyrepo/PayloadsAllTheThings DATA/PATT
    git clone --depth 1 https://github.com/UniversalDependencies/<X>   DATA/<X>
      for <X> in UD_Russian-Taiga UD_Russian-GSD UD_Kazakh-KTB UD_English-EWT
                 UD_Russian-SynTagRus UD_English-GUM

    python -m waf.scripts.train_ml --data DATA

Split discipline: thresholds are calibrated on held-out ordinary text from the
TRAINING files. Test files are only read for the final report.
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

from waf.ml_anomaly import BUCKETS, MODEL_PATH, PLAIN, Model, features, shape, windows
from waf.rules import inspect_values, normalize_for_detection

REPORT = Path('security/reports/ml-results.json')
FRESH = ('UD_Russian-SynTagRus', 'UD_English-GUM')  # Only ever read for the false-positive report.
TREEBANKS = ('UD_Russian-Taiga', 'UD_Russian-GSD', 'UD_Kazakh-KTB', 'UD_English-EWT')
# Attack families absent from the training data. The last column says whether the
# signature WAF has a dedicated rule for the family.
UNSEEN = {
    'ssti': ('Server Side Template Injection/Intruder/ssti.fuzz', True),
    'xxe': ('XXE Injection/Intruders/XXE_Fuzzing.txt', True),
    'nosql': ('NoSQL Injection/Intruder/NoSQL.txt', True),
    'ssi_esi': ('Server Side Include Injection/Files/ssi_esi.txt', False),
    'ldap': ('LDAP Injection/Intruder/LDAP_FUZZ.txt', False),
    'crlf': ('CRLF Injection/Files/crlfinjection.txt', False),
}


def params(root, name):
    with (root / 'HttpParamsDataset' / f'payload_{name}.csv').open(encoding='utf-8', newline='') as handle:
        return [(row['payload'], row['attack_type']) for row in csv.DictReader(handle)]


def sentences(root, test, banks=TREEBANKS):
    texts = []
    for bank in banks:
        for path in sorted((root / bank).glob('*.conllu')):
            if ('-test' in path.name) == test:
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
    return csr_matrix((data, (rows, columns)), shape=(len(owner), BUCKETS)), np.array(owner)


def fit(attacks, ordinary, calibration, false_positive_rate):
    counts, totals = Counter(), Counter()
    for text in ordinary:
        source = '\x02\x02' + shape(text) + '\x03'
        for index in range(2, len(source)):
            char, one, two = source[index], source[index - 1], source[index - 2:index]
            counts.update((char, one + char, two + char))
            totals.update(('', one, two))
    x, owner = matrix([text for text, _ in attacks] + ordinary)
    size = Counter(kind for _, kind in attacks)
    # Families contribute equally despite sqlmap dominating the raw data.
    weight = np.array([len(ordinary) / len(size) / size[kind] for _, kind in attacks] + [1.0] * len(ordinary))
    label = np.array([1] * len(attacks) + [0] * len(ordinary))
    learner = LogisticRegression(C=30, max_iter=400, solver='liblinear').fit(x, label[owner], sample_weight=weight[owner])
    raw = learner.coef_[0]
    scale = float(np.abs(raw).max() / 32767)
    data = {'weights': b64encode(array('h', np.round(raw / scale).astype(int).tolist()).tobytes()).decode(),
            'scale': scale, 'bias': float(learner.intercept_[0]), 'alphabet': len({k for k in counts if len(k) == 1}) + 100,
            'counts': dict(sorted((k, v) for k, v in counts.items() if len(k) < 3 or v > 1)), 'totals': dict(sorted(totals.items())),
            'classifier_threshold': 0.0, 'novelty_threshold': 1.0}
    model = Model(data)
    from waf.ml_anomaly import novelty
    quantile = 1 - false_positive_rate / 2  # Both models share the budget.
    # Plain text is skipped at run time, so it counts as never flagged.
    scores = [(-math.inf, 0) if PLAIN.fullmatch(t) else
              (model.classifier_score(t), novelty(t, model.counts, model.totals, model.alphabet)) for t in calibration]
    data['classifier_threshold'] = float(np.quantile([s[0] for s in scores], quantile, method='higher'))
    data['novelty_threshold'] = float(np.quantile([s[1] for s in scores], quantile, method='higher'))
    return data


def votes(model, texts):
    from waf.ml_anomaly import novelty
    return {
        'ml': [model.score(t) >= 1 for t in texts],
        'novelty_only': [novelty(t, model.counts, model.totals, model.alphabet) >= model.novelty_threshold
                         and not PLAIN.fullmatch(t) for t in texts],
    }


def summary(flags):
    return {'flagged': int(sum(flags)), 'total': len(flags), 'pct': round(100 * sum(flags) / len(flags), 2)}


def evaluate(model, raw):
    texts = [normalize_for_detection(value) for value in raw]
    result = votes(model, texts)
    result['rules'] = [bool(inspect_values([value])[0]) for value in raw]
    result['rules_or_ml'] = [a or b for a, b in zip(result['rules'], result['ml'])]
    return {name: summary(flags) for name, flags in result.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data', type=Path, required=True)
    parser.add_argument('--fpr', type=float, default=0.0005)
    parser.add_argument('--dev', action='store_true', help='Use training files only; do not read test files.')
    args = parser.parse_args()
    rng = random.Random(20261224)
    train = params(args.data, 'train')
    attacks = [(normalize_for_detection(value), kind) for value, kind in train if kind != 'norm']
    prose = sentences(args.data, test=False)
    rng.shuffle(prose)
    words = sorted({w for s in prose[:20000] for w in s.split() if w.isalpha()})
    rng.shuffle(words)
    unseen_words, words = words[:len(words) // 5], words[len(words) // 5:]
    ordinary = [value for value, kind in train if kind == 'norm'] + prose[:45000] + site_values(rng, words, 25000)
    ordinary = list(dict.fromkeys(normalize_for_detection(value) for value in ordinary))
    rng.shuffle(ordinary)
    calibration, ordinary = ordinary[:16000], ordinary[16000:]
    if args.dev:
        rng.shuffle(attacks)
        cut = len(attacks) // 5
        held, attacks = attacks[:cut], attacks[cut:]
    data = fit(attacks, ordinary, calibration, args.fpr)
    model = Model(data)
    families = sorted({kind for _, kind in attacks})
    if args.dev:
        for family in families:
            texts = [t for t, k in held if k == family]
            left_out = Model(fit([p for p in attacks if p[1] != family], ordinary, calibration, args.fpr))
            print(family, 'seen', {k: summary(v) for k, v in votes(model, texts).items()},
                  'left out', {k: summary(v) for k, v in votes(left_out, texts).items()})
            print('   missed when left out:', [t[:60] for t in texts if left_out.score(t) < 1][:8])
        return

    test = params(args.data, 'test')
    report = {
        'scope': 'Offline evaluation on public test data; not measured on production traffic.',
        'training': {'attacks': dict(Counter(k for _, k in attacks)), 'ordinary': len(ordinary),
                     'calibration': len(calibration), 'target_false_positive_rate': args.fpr},
        'known_families': {f: evaluate(model, [v for v, k in test if k == f]) for f in families},
        'ordinary': {
            'http_params_test': evaluate(model, [v for v, k in test if k == 'norm']),
            'real_sentences_test': evaluate(model, sentences(args.data, test=True)),
            'fresh_sentences_test': evaluate(model, sentences(args.data, test=True, banks=FRESH)),
            'site_like': evaluate(model, site_values(rng, unseen_words, 6000)),
        },
        'zero_day_family_left_out_of_training': {}, 'zero_day_never_in_training': {},
    }
    for family in families:
        left_out = Model(fit([p for p in attacks if p[1] != family], ordinary, calibration, args.fpr))
        texts = [normalize_for_detection(v) for v, k in test if k == family]
        report['zero_day_family_left_out_of_training'][family] = {k: summary(v) for k, v in votes(left_out, texts).items()}
    for family, (path, has_rule) in UNSEEN.items():
        lines = (args.data / 'PATT' / path).read_text(encoding='utf-8', errors='replace').splitlines()
        lines = list(dict.fromkeys(line.strip() for line in lines if line.strip()))
        report['zero_day_never_in_training'][family] = {'waf_has_rule': has_rule, **evaluate(model, lines)}
    data['trained_on'] = report['training']
    MODEL_PATH.write_text(json.dumps(data, ensure_ascii=False, separators=(',', ':')) + '\n', encoding='utf-8')
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    print(json.dumps(report, indent=1, ensure_ascii=False))


if __name__ == '__main__':
    main()
