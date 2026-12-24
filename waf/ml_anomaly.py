"""ML-001: learned detector that complements the signature rules.

Two small models vote on every request value:

* classifier: logistic regression over hashed character n-grams, trained on
  public labelled attacks and ordinary text. Generalizes known attack syntax.
* novelty: a character-class Markov model trained on ORDINARY text only. It has
  never seen an attack; it flags punctuation structure that is improbable in
  normal input, which is what makes unknown ("zero-day") syntax visible.

Inference is dependency-free Python because the free PythonAnywhere quota cannot
hold scikit-learn. Training: python -m waf.scripts.train_ml. The model file is
data (JSON numbers), never pickled code.
"""
import json
import math
import re
from array import array
from base64 import b64decode
from functools import lru_cache
from pathlib import Path
from zlib import crc32

MODEL_PATH = Path(__file__).with_name('ml_model.json')
BUCKETS = 1 << 15
WINDOW, STRIDE = 64, 32
# Work ceiling per request. Beyond it, the most symbol-dense windows are scored
# first, so an attack cannot hide behind ordinary padding.
MAX_CHARS = 8192
DENSE = 0.2  # A window this rich in symbols must not go unscored.
SYMBOL = re.compile(r'[^\w\s.,-]')
SPAN = 10  # tokens in the novelty window
# Words and numbers joined by single ordinary separators carry no injection
# syntax, so they are never anomalous here. Signature rules still inspect them.
PLAIN = re.compile(r'/?[^\W_]+(?:(?:[ .,:@_/-]|, |\. |: | - )[^\W_]+)*[.!?,:/]?|/|')


def fold(text):
    """Any non-Latin letter becomes one symbol, so Russian/Kazakh text is not novel."""
    out = []
    for char in text:
        if char.isascii():
            out.append('0' if char.isdigit() else char)
        else:
            out.append('я' if char.isalpha() or char.isdigit() else '¤')
    return re.sub('я+', 'я', ''.join(out))


def shape(text):
    """Character classes: words -> a, numbers -> 0, whitespace -> space, punctuation kept."""
    folded = re.sub(r'[a-zя]+', 'a', fold(text))
    return re.sub(r'\s+', ' ', re.sub('0+', '0', folded)).strip()


def windows(text):
    if len(text) <= WINDOW:
        return [text]
    return [text[start:start + WINDOW] for start in range(0, len(text) - STRIDE, STRIDE)]


def features(window):
    """Distinct hashed n-grams: folded text (1-4) and shape (2-4)."""
    grams = set()
    for tag, source, sizes in (('t', '\x02' + fold(window) + '\x03', (1, 2, 3, 4)),
                               ('s', '\x02' + shape(window) + '\x03', (2, 3, 4))):
        for size in sizes:
            for start in range(len(source) - size + 1):
                grams.add(tag + source[start:start + size])
    return {crc32(gram.encode('utf-8')) % BUCKETS for gram in grams}


def novelty(text, counts, totals, alphabet):
    """Largest summed surprise (nats) of SPAN consecutive shape symbols."""
    source = '\x02\x02' + shape(text) + '\x03'
    surprise = []
    for index in range(2, len(source)):
        char, one, two = source[index], source[index - 1], source[index - 2:index]
        # Interpolated 0/1/2-order estimates; unseen symbols keep a small mass.
        zero = (counts.get(char, 0) + 0.5) / (totals.get('', 0) + 0.5 * alphabet)
        first = (counts.get(one + char, 0) + 2 * zero) / (totals.get(one, 0) + 2)
        second = (counts.get(two + char, 0) + 2 * first) / (totals.get(two, 0) + 2)
        surprise.append(-math.log(second))
    current = best = sum(surprise[:SPAN])
    for index in range(SPAN, len(surprise)):
        current += surprise[index] - surprise[index - SPAN]
        best = max(best, current)
    return best


class Model:
    def __init__(self, data):
        weights = array('h')
        weights.frombytes(b64decode(data['weights']))
        if array('H', [1]).tobytes() != b'\x01\x00':
            weights.byteswap()
        if len(weights) != BUCKETS:
            raise ValueError('Unexpected ML model size.')
        self.weights, self.scale, self.bias = weights, data['scale'], data['bias']
        self.counts, self.totals, self.alphabet = data['counts'], data['totals'], data['alphabet']
        self.classifier_threshold = data['classifier_threshold']
        self.novelty_threshold = data['novelty_threshold']

    def classifier_score(self, text):
        best = -math.inf
        for window in windows(text):
            grams = features(window)
            total = sum(self.weights[gram] for gram in grams) * self.scale
            best = max(best, self.bias + total / math.sqrt(len(grams)))
        return best

    def explain(self, text):
        """(score, voter). At least 1.0 means anomalous."""
        if PLAIN.fullmatch(text):
            return 0.0, None
        novel = novelty(text, self.counts, self.totals, self.alphabet) / self.novelty_threshold
        if novel >= 1:
            return novel, 'novelty'
        # Logistic margin mapped so that the calibrated threshold is exactly 1.0.
        known = math.exp(min(self.classifier_score(text) - self.classifier_threshold, 5))
        return (known, 'classifier') if known > novel else (novel, 'novelty')

    def score(self, text):
        return self.explain(text)[0]


@lru_cache(maxsize=1)
def load_model():
    return Model(json.loads(MODEL_PATH.read_text(encoding='utf-8')))


def anomaly(values, normalize):
    """(score, voter) of the most anomalous value, within a fixed work budget."""
    model = load_model()
    texts = [text for text in (normalize(value) for value in dict.fromkeys(values)) if not PLAIN.fullmatch(text)]
    skipped = 0.0
    if sum(max(len(text), 16) for text in texts) > MAX_CHARS:
        ranked = sorted(((len(SYMBOL.findall(window)) / max(len(window), 1), window)
                         for text in texts for window in windows(text)), reverse=True)
        limit = MAX_CHARS // STRIDE
        texts = [window for _, window in ranked[:limit]]
        skipped = ranked[limit][0] if len(ranked) > limit else 0.0
    best = max((model.explain(text) for text in texts), default=(0.0, None), key=lambda result: result[0])
    if best[0] < 1 and skipped >= DENSE:
        return 1.0, 'overflow'  # More symbol-dense input than any real form sends.
    return best


def anomaly_score(values, normalize):
    return anomaly(values, normalize)[0]
