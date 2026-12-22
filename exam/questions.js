/* Ten questions nobody can read, with answers that make no sense either. */
const pick = a => a[Math.floor(Math.random() * a.length)], int = (a, b) => a + Math.floor(Math.random() * (b - a + 1));
export const shuffle = a => { a = [...a]; for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } return a; };
const ALPHABETS = [
  'feiOFJEIfjoejljfeQWxzkRTbn', 'ЖыЪщЦфыЁйЮхэзЬЩшЧ', 'ΨΩΞΔλφθπΣψξβζ', 'ツシンネモケホヌラヲワ', 'ჰჯფღყშჩცძწჭხ', 'ᚠᚢᚦᚨᚱᚲᚷᚹᚺᚾᛁᛃ', 'ÆøßðþŁœĦŋĸđŧ', '△○□◇▽☆⊕∞∂∮≈', 'ԱԲԳԴԵԶԷԸԹԺԻԼ', '01',
];
const WORDS = ['Огурец', 'Киви', 'Лайм', 'Кактус', 'Логотип Гугл', 'Ёлка', 'Тапок', 'Понедельник', 'Голубь', 'Табуретка', 'Синий', 'Вчера', 'Наверное', 'Пельмени', 'Вайфай', 'Сорок два', 'Дядя Серёжа', 'Звук Windows', 'Да', 'Нет', 'Батарея', 'Шашлык', 'Крокодил', 'Маршрутка', 'Подушка', 'Треугольник', 'Бабушка', 'Космос', 'Скотч', 'Утюг', 'Носок без пары', 'Лев Толстой', 'Кумыс', 'Кирпич', 'Пробел', 'Чайник', 'Капибара', 'Ничего', 'Всё сразу', 'Дверь', 'Арбуз', 'Кефир', 'Лампочка', 'Динозавр', 'Борщ', 'Ламинат', 'Пароль от вайфая', 'Кот', 'Второй кот', 'Гравитация', 'Зонт', 'Пятница'];
export function gibberish(words) {
  const abc = [...pick(ALPHABETS)], bin = abc.length === 2;
  return Array.from({ length: words }, () => Array.from({ length: bin ? int(4, 8) : int(3, 10) }, () => pick(abc)).join('')).join(' ');
}
export function exam() {
  const pool = shuffle(WORDS);
  return Array.from({ length: 10 }, (_, i) => ({ q: gibberish(int(2, 5)) + pick(['?', '?', '?!', ':', '…?']), a: pool.slice(i * 3, i * 3 + 3), ok: int(0, 2) }));
}
