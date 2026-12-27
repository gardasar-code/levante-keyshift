'use strict';

// Real Wire v1 envelopes made with throwaway keys: [field, bytes in hex].
const RECORD = [
  ['head', '4b53010008011001'],
  ['route', '1a077661756c742d61220b70726f66696c652d6b6579'],
  [
    'key',
    '2a597661756c743a76313a784a68367a3057366554493874667952312f6f3230726142486c5371786836645950794d646646555a672f694b6e5a4f78526f4d4f4d5a6378447942702f64593472754b577a745367704a5648697537',
  ],
  ['nonce', '320c4a48ebabe9b4b1e9980302bf'],
  ['data', '3a103f09929f5b4941394a9c9ae592965091'],
  ['tag', '4210564e2ac6b84fe71952e6bf47a39c8a5a'],
  ['commit', '4a202f0f4838f0456ab5322d0ff6bd74d7e46a3582ec0aca81a33ca0bd86ae1ae3c7'],
];
const BYTES = RECORD.flatMap(([f, hex]) => hex.match(/../g).map((h, i) => ({ f, h, i, ch: String.fromCharCode(parseInt(h, 16)) })));
const PLAIN = 'anna@example.com';
// Bytes a thief can read as letters: the KS signature, the route names and the vault:v1: prefix.
const legible = b =>
  (b.f === 'head' && b.i < 2) || (b.f === 'route' && ![0, 1, 9, 10].includes(b.i)) || (b.f === 'key' && b.i > 1 && b.i < 11);
// How each layer falls: opened with a key, broken by mathematics or not at all.
const LAYERS = { none: ['', ''], a: ['key', ''], ab: ['key', 'key'], aes: ['math', 'math'], aes2: ['math', ''] };

// Everything on the page that depends on the state. In HTML: data-text, data-class and data-name hold a key of this object.
function view(s) {
  const reader = s.owner ? 'owner' : 'thief',
    [outer, inner] = LAYERS[s.thief],
    seen = outer && inner,
    tls = TEXT.tls[s.hybrid ? 'hybrid' : 'old'];
  const swapped = s.full ? ['key', 'nonce', 'data', 'tag', 'commit'] : ['key'],
    broken = s.thief.startsWith('aes');
  const holds = (fell, side) => (fell === 'key' ? TEXT.holds.gave : broken ? TEXT.holds.kept : TEXT.holds[side]),
    box = bad => (bad ? 'b bad' : 'b');
  const [readTitle, readText] = s.field ? TEXT.fields[s.field] : TEXT.read[reader],
    [whoTitle, whoText] = TEXT.who[s.who ?? 'all'];
  const [stopTitle, stopText] = TEXT.stops[s.stop],
    [recodeTitle, recodeText] = TEXT.recode[s.full ? 'full' : 'wrap'],
    [layerTitle, layerText, loot] = TEXT.layers[s.thief];
  return {
    modeName: s.dark ? TEXT.theme.light : TEXT.theme.dark,
    holdName: s.held ? TEXT.hold.start : TEXT.hold.stop,
    walkName: s.walk && !s.held ? TEXT.walk.stop : TEXT.walk.start,
    copyName: TEXT.copy[s.copied],
    eyeName: TEXT.reader[reader].name,
    eyeSay: TEXT.reader[reader].does,
    kmsSay: TEXT.reader[reader].kms,
    readTitle,
    readText,
    dataField: s.owner ? 'f-data plain' : 'f-data',
    stopTitle,
    stopText,
    whoTitle,
    whoText,
    k1Say: s.who === 's2' ? TEXT.key.refused : TEXT.key.allowed,
    k1Box: box(s.who === 's2'),
    recodeTitle,
    recodeText,
    replaced: TEXT.bytes(BYTES.filter(b => swapped.includes(b.f)).length),
    kept: TEXT.bytes(BYTES.filter(b => !swapped.includes(b.f)).length),
    sumClass: s.full ? 'c-fresh' : 'c-new',
    layerTitle,
    layerText,
    loot,
    thiefBox: box(seen),
    outer,
    inner: 'in2 ' + inner,
    outerSay: TEXT.layer[outer || 'shut'],
    innerSay: TEXT.layer[inner || 'shut'],
    algB: s.thief === 'aes2' ? 'ChaCha20-Poly1305' : 'AES-256-GCM',
    heldA: holds(outer, 'outer'),
    heldB: holds(inner, 'inner'),
    boxA: box(outer === 'key'),
    boxB: box(inner === 'key'),
    dataClass: seen ? 'lost' : '',
    dataSay: seen ? TEXT.data.lost : TEXT.data.shut,
    core: seen ? PLAIN : '3f 09 92 …',
    coreClass: seen ? 'seen' : '',
    tlsTitle: tls.title,
    tlsText: tls.text,
    tlsSay: tls.verdict,
    tlsClass: s.hybrid ? '' : 'bad',
    computerSay: tls.computer,
    computerClass: s.hybrid ? '' : 'won',
    tapSay: tls.tap,
    tapBox: box(!s.hybrid),
    writeTo: s.bao ? '"openbao-b"' : '"vault-a"',
  };
}
const START = {
  dark: false,
  held: false,
  read: false,
  who: 's2',
  walk: true,
  owner: false,
  field: null,
  stop: 0,
  full: false,
  thief: 'a',
  hybrid: false,
  bao: false,
  tab: 0,
  copied: 'idle',
};

function start() {
  const page = document.documentElement,
    all = q => [...document.querySelectorAll(q)],
    store = (key, value) => {
      try {
        localStorage.setItem(key, value);
      } catch {
        /* Storage is off: the choice lives until the page is closed. */
      }
    };
  const cells = (map, count) => {
    const list = Array.from({ length: count }, () => document.createElement('i'));
    map.prepend(...list);
    return list;
  };
  const record = document.querySelector('.bytes .map'),
    bytes = cells(record, BYTES.length),
    strip = cells(document.querySelector('.small'), BYTES.length);
  cells(document.querySelector('.grid'), 40);
  bytes.forEach((cell, n) => {
    cell.dataset.h = BYTES[n].h;
  });
  record.querySelector('.cap').textContent = TEXT.caption(BYTES.length, PLAIN);

  // data-pick="name=value" puts a value into the state, and the button stays pressed while the value is there.
  const picks = all('[data-pick]').map(el => {
    const [name, raw] = el.dataset.pick.split('=');
    let value = raw;
    try {
      value = JSON.parse(raw);
    } catch {
      /* A word stays a word. */
    }
    return { el, name, value };
  });
  const bound = ['text', 'class', 'name'].map(kind => [kind, all(`[data-${kind}]`)]),
    panes = all('[data-pane]');
  const self = {
    state: { ...START, dark: page.classList.contains('ks-dark') },
    setState(change) {
      Object.assign(self.state, change);
      show();
      scene.update();
    },
  };

  const path = document.querySelector('#keys .say');

  function show() {
    const s = self.state,
      v = view(s);
    // Steps are read aloud when the reader moves through them, not when they go by themselves.
    path.setAttribute('aria-live', s.walk && !s.held ? 'off' : 'polite');
    page.classList.toggle('ks-dark', s.dark);
    document.querySelector('meta[name=theme-color]').content = s.dark ? '#000000' : '#ffffff';
    const put = {
      text: (el, value) => {
        if (el.textContent !== value) el.textContent = value;
      },
      class: (el, value) => {
        el.className = value;
      },
      name: (el, value) => {
        el.title = value;
        el.setAttribute('aria-label', value);
      },
    };
    for (const [kind, list] of bound) for (const el of list) put[kind](el, v[el.dataset[kind]]);
    for (const { el, name, value } of picks) el.setAttribute('aria-pressed', s[name] === value);
    for (const pane of panes) pane.hidden = Number(pane.dataset.pane) !== s.tab;
    BYTES.forEach((b, n) => {
      const plain = s.owner && b.f === 'data' && b.i > 1,
        text = plain ? PLAIN[b.i - 2] : legible(b) ? b.ch : b.h,
        kept = b.f === 'head' || b.f === 'route' ? 'keep' : 'held';
      if (bytes[n].textContent !== text) bytes[n].textContent = text;
      bytes[n].className = `f-${b.f}${plain ? ' plain' : ''}${s.field && s.field !== b.f ? ' away' : ''}`;
      strip[n].className = b.f === 'key' ? 'new' : s.full && kept === 'held' ? 'fresh' : kept;
    });
  }

  // What else changes together with a pressed value.
  const along = { owner: () => ({ field: null }), stop: () => ({ walk: false }), tab: () => ({ copied: 'idle' }) };
  for (const { el, name, value } of picks)
    el.addEventListener('click', () => {
      const again = self.state[name] === value && (name === 'who' || name === 'field');
      self.setState({ ...along[name]?.(), [name]: again ? null : value });
    });
  let copied = 0;
  async function copy(text) {
    let result = 'done';
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      result = 'fail'; // Without permission or HTTPS there is no clipboard.
    }
    self.setState({ copied: result });
    clearTimeout(copied);
    copied = setTimeout(() => self.setState({ copied: 'idle' }), 1800);
  }
  const acts = {
    theme: s => {
      store('theme', s.dark ? 'light' : 'dark');
      return { dark: !s.dark };
    },
    hold: s => ({ held: !s.held }),
    walk: s => (s.walk && !s.held ? { walk: false } : { walk: true, held: false, stop: s.stop === 5 ? 0 : s.stop }),
    next: s => ({ walk: false, stop: (s.stop + 1) % 6 }),
    copy: s => {
      copy(panes[s.tab].querySelector('code').textContent);
    },
  };
  all('[data-do]').forEach(el =>
    el.addEventListener('click', () => {
      const change = acts[el.dataset.do](self.state);
      if (change) self.setState(change);
    }),
  );

  // The menu closes when a section is chosen.
  const menu = document.querySelector('.menu');
  menu.addEventListener('click', event => {
    if (event.target.closest('a')) menu.open = false;
  });

  // The language chosen here is the one the site opens in next time.
  all('a[hreflang]').forEach(link => link.addEventListener('click', () => store('keyshift-lang', link.hreflang)));

  show();
  const scene = scenes(document, self);
}
start();
