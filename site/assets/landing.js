'use strict';

const TAU = Math.PI * 2;
// Motion stops when the system asks for it or when the reader presses the button.
const system = matchMedia('(prefers-reduced-motion: reduce)');
const calm = {
  held: false, acts: [], get matches() { return system.matches || calm.held; },
  addEventListener(_, act) { calm.acts.push(act); system.addEventListener('change', act); },
  hold(value) { calm.held = value; calm.acts.forEach(act => act()); },
};
const BLUE = [[36, 54, 232], [86, 150, 255], [70, 60, 200]];
const GREEN = [[0, 128, 108], [120, 200, 90], [0, 150, 160]];
const CORAL = [[36, 54, 232], [240, 90, 50], [255, 160, 110]];

// Three ways a ring reacts to an attack. The first two hold, the third one breaks.
const splash = { out: 0, z: 0, cut: false };
const noise = n => { const v = Math.sin(n * 127.1 + 11.7) * 43758.5453; return v - Math.floor(v); };
const around = a => Math.atan2(Math.sin(a), Math.cos(a));
const bell = (d, w) => Math.exp(-d * d / (2 * w * w));

// Hits throw a crown of threads outwards, and ripples run away from it.
function crown(th, p, k, time, r) {
  for (let j = 0; j < 3; j++) {
    const at = time * 0.4 + j / 3, n = Math.floor(at), age = at - n;
    const power = age < 0.12 ? age / 0.12 : Math.exp(-(age - 0.12) * 4.5);
    const d = around(th - noise(n * 3 + j) * TAU), face = Math.max(0, Math.cos(p));
    r.out += face * (power * bell(d, 0.17) * (0.3 + 0.35 * noise(k + n * 5)) + (1 - age) * 0.13 * bell(Math.abs(d) - age * 2, 0.09));
  }
}

// Two swells run around the ring towards each other and pass through.
function swell(th, p, k, time, r) {
  for (const way of [1, -1]) {
    const g = 0.27 * bell(around(th - way * time * 0.8 - 0.9), 0.34);
    r.out += g * Math.cos(p) + g * 0.35 * Math.sin(3 * p); r.z += g * Math.sin(p);
  }
}

// The ring tears: one wide gap, then three, then small cracks all over.
const CRACKS = 6;
const TEARS = [[0.6, 0, 0, 0, 0, 0], [0.2, 0, 0.34, 0, 0.26, 0], [0.13, 0.1, 0.15, 0.11, 0.14, 0.1]];
const crackAt = (j, time) => j / CRACKS * TAU - 0.5 + time * 0.05;
function crack(j, time) {
  const at = time * 0.17, n = Math.floor(at), s = Math.min(1, Math.max(0, (at - n - 0.6) / 0.4));
  const from = TEARS[n % 3][j], to = TEARS[(n + 1) % 3][j];
  return from + (to - from) * s * s * (3 - 2 * s);
}
function shatter(th, p, k, time, r) {
  for (let j = 0; j < CRACKS; j++) {
    const w = crack(j, time);
    if (w < 0.01) continue;
    const d = Math.abs(around(th - crackAt(j, time)));
    if (d < w * (0.7 + 0.6 * noise(k * 7 + j))) { r.cut = true; return; }
    const loose = Math.exp(-Math.max(0, d - w) * 8) * Math.min(1, w * 4);
    r.out += loose * 0.3 * Math.sin(k * 2.4 + time * 1.7); r.z += loose * 0.3 * Math.cos(k * 1.7 + time * 1.3);
  }
}

// A ring wound from threads on a torus. Every number in "to" is a target: "now" follows it smoothly.
function ring(canvas, options) {
  const c = canvas.getContext('2d');
  const base = { mix: 0, wind: 1, burst: null, size: 0.99, tube: 0.23, tiltX: 0, tiltY: 0, threads: 26, points: 240, turns: [5, 9], a: BLUE, b: GREEN, speed: 1, depth: 1 };
  const now = { ...base, ...options };
  const to = { ...now };
  const pointer = { x: 0, y: 0, on: 0, want: 0 };
  let time = 4, width = 0, visible = false, last = 0, run = 0;
  const layers = 5;

  function draw() {
    if (!width) return;
    const ratio = Math.min(devicePixelRatio || 1, 2);
    if (canvas.height !== Math.round(width * ratio)) canvas.width = canvas.height = Math.round(width * ratio);
    c.setTransform(ratio, 0, 0, ratio, 0, 0);
    c.clearRect(0, 0, width, width);
    const half = width / 2;
    const big = 1 - now.tube * 0.4;
    const ax = now.tiltX + pointer.on * pointer.y * 0.28 + Math.sin(time * 0.21) * 0.05;
    const ay = now.tiltY + pointer.on * pointer.x * 0.28 + Math.cos(time * 0.17) * 0.05;
    const cx = Math.cos(ax), sx = Math.sin(ax), cy = Math.cos(ay), sy = Math.sin(ay);
    // Keep the nearest edge of the tilted ring inside the canvas.
    const near = (Math.abs(sx) + Math.abs(sy)) * 0.75 + now.tube * 0.5;
    const scale = half * now.size / (1 + now.tube * 0.8) * (3.4 - near) / 3.4;
    const paths = Array.from({ length: layers }, () => new Path2D());
    const count = Math.round(now.points), mix = now.mix;
    const px = half + pointer.x * half, py = half + pointer.y * half, reach = width * 0.13;
    for (let k = 0; k < now.threads; k++) {
      const phase = k / now.threads * TAU;
      let oldX = 0, oldY = 0, down = false;
      for (let i = 0; i <= count; i++) {
        const part = i / count;
        const th = -0.6 + part * TAU;
        const tube = now.tube * now.wind * (1 + 0.16 * Math.sin(3 * th + time * 0.5));
        const p1 = now.turns[0] * th + phase + time * 0.22, p2 = now.turns[1] * th - phase * 2 - time * 0.3;
        let out = big + tube * (Math.cos(p1) * (1 - mix) + Math.cos(p2) * mix);
        let z0 = tube * (Math.sin(p1) * (1 - mix) + Math.sin(p2) * mix);
        if (now.burst) {
          splash.out = 0; splash.z = 0; splash.cut = false;
          now.burst(th, p1, k, time, splash);
          if (splash.cut) { down = false; continue; }
          out += splash.out; z0 += splash.z;
        }
        const x0 = out * Math.cos(th), y0 = out * Math.sin(th);
        const y1 = y0 * cx - z0 * sx, z1 = y0 * sx + z0 * cx;
        const x1 = x0 * cy + z1 * sy, z2 = z1 * cy - x0 * sy;
        const view = 3.4 / (3.4 - z2);
        let x = half + x1 * scale * view, y = half + y1 * scale * view;
        if (pointer.on > 0.01) {
          const dx = x - px, dy = y - py;
          const push = pointer.on * 0.55 * Math.exp(-(dx * dx + dy * dy) / (2 * reach * reach));
          x += dx * push; y += dy * push;
        }
        if (down) {
          const layer = Math.max(0, Math.min(layers - 1, Math.floor((z2 / (now.tube + Math.abs(sx) * 0.6 + Math.abs(sy) * 0.6 + 0.02) * 0.5 + 0.5) * layers)));
          paths[layer].moveTo(oldX, oldY); paths[layer].lineTo(x, y);
        }
        oldX = x; oldY = y; down = true;
      }
    }
    if (now.burst === shatter) {
      for (let s = 0; s < 44; s++) {
        const j = s % CRACKS, w = crack(j, time), life = (time * 0.32 + noise(s)) % 1;
        if (w < 0.06) continue;
        const th = crackAt(j, time) + (noise(s + 50) - 0.5) * 2 * w, far = big + (noise(s + 90) - 0.3) * (0.15 + life * 0.75);
        const x = half + Math.cos(th) * far * cy * scale, y = half + Math.sin(th) * far * cx * scale, long = width * 0.03 * (1 - life), turn = th + s + life * 2;
        const path = paths[Math.max(0, Math.round((layers - 1) * (1 - life)))];
        path.moveTo(x, y); path.lineTo(x + Math.cos(turn) * long, y + Math.sin(turn) * long);
      }
    }
    const tone = c.createConicGradient(time * 0.12 - 2.4, half, half);
    const stops = [0, 1, 2, 1, 0];
    stops.forEach((s, i) => tone.addColorStop(i / 4, 'rgb(' + now.a[s].map((v, n) => Math.round(v + (now.b[s][n] - v) * mix)).join() + ')'));
    c.strokeStyle = tone; c.lineCap = 'round';
    paths.forEach((path, i) => {
      c.globalAlpha = (0.16 + 0.66 * i / (layers - 1)) * now.depth;
      c.lineWidth = (0.55 + 0.6 * i / (layers - 1)) * Math.max(0.8, Math.min(1.3, width / 700));
      c.stroke(path);
    });
  }

  function frame(at) {
    if (!visible || calm.matches || !canvas.isConnected) return;
    const step = Math.min(0.05, (at - last) / 1000 || 0.016); last = at;
    time += step * now.speed;
    const ease = 1 - Math.exp(-step * 3.2);
    now.burst = to.burst;
    for (const tone of ['a', 'b']) now[tone] = now[tone].map((color, s) => color.map((v, n) => v + (to[tone][s][n] - v) * ease));
    for (const key of ['mix', 'wind', 'tiltX', 'tiltY', 'speed', 'depth']) now[key] += (to[key] - now[key]) * ease;
    pointer.on += (pointer.want - pointer.on) * ease;
    draw();
    run = requestAnimationFrame(frame);
  }
  function still() { Object.assign(now, to); pointer.on = 0; draw(); }
  // A pause and a resume may both come before the next frame: the old one is cancelled, or two loops would run.
  function wake() { cancelAnimationFrame(run); last = 0; if (calm.matches) still(); else run = requestAnimationFrame(frame); }

  new ResizeObserver(() => {
    width = canvas.clientWidth;
    draw();
  }).observe(canvas);
  new IntersectionObserver(([entry]) => {
    const was = visible; visible = entry.isIntersecting;
    if (visible && !was) wake();
  }).observe(canvas);
  calm.addEventListener('change', () => { if (visible) wake(); });
  const area = canvas.parentElement;
  area.addEventListener('pointermove', event => {
    const box = canvas.getBoundingClientRect();
    pointer.x = (event.clientX - box.left) / box.width * 2 - 1;
    pointer.y = (event.clientY - box.top) / box.height * 2 - 1;
    pointer.want = 1;
  });
  area.addEventListener('pointerleave', () => { pointer.want = 0; });
  return { set(values) { Object.assign(to, values); if (calm.matches) still(); } };
}

// Replaces text through a short run of random hex digits.
function scramble(node, text) {
  cancelAnimationFrame(node.run);
  if (calm.matches) { node.textContent = text; return; }
  const from = performance.now();
  const tick = at => {
    const done = Math.min(1, (at - from) / 900), solid = Math.floor(done * text.length);
    let rest = '';
    for (let i = solid; i < text.length; i++) rest += /[\s:@.…-]/.test(text[i]) ? text[i] : '0123456789abcdef'[Math.random() * 16 | 0];
    node.textContent = text.slice(0, solid) + rest;
    if (done < 1) node.run = requestAnimationFrame(tick);
  };
  node.run = requestAnimationFrame(tick);
}

// Blocks are ordinary HTML, the canvas above them only draws what moves between them.
const INK = '#15162e', KEY = '#8a3ffc', KMS = '#2436e8', TEAL = '#19a98f', RED = '#d23c17';
const sprites = {};
function halo(color, size) {
  const id = color + size;
  if (sprites[id]) return sprites[id];
  const s = document.createElement('canvas'), n = size * 2, c = s.getContext('2d');
  s.width = s.height = n; c.strokeStyle = color; c.lineWidth = 1.5; c.globalAlpha = 0.75;
  for (let k = 0; k < 7; k++) {
    c.beginPath();
    for (let i = 0; i <= 90; i++) {
      const th = i / 90 * TAU, r = n * (0.39 + 0.085 * Math.cos(5 * th + k / 7 * TAU));
      c.lineTo(n / 2 + r * Math.cos(th), n / 2 + r * Math.sin(th));
    }
    c.stroke();
  }
  return sprites[id] = s;
}
const clamp = v => Math.max(0, Math.min(1, v)), soft = v => { v = clamp(v); return v * v * (3 - 2 * v); };

function scene(el, paint, rest = 3.4) {
  const canvas = el.querySelector('canvas.flow'), c = canvas.getContext('2d');
  let w = 0, h = 0, time = calm.matches ? rest : 3.4, last = 0, seen = false, run = 0, boxes = {}, paths = {};
  const g = {
    c, time: 0,
    box(name) {
      if (boxes[name]) return boxes[name];
      const a = canvas.getBoundingClientRect(), r = el.querySelector('[data-b=' + name + ']').getBoundingClientRect(), z = a.width / w || 1;
      return boxes[name] = { x: (r.left - a.left) / z, y: (r.top - a.top) / z, w: r.width / z, h: r.height / z };
    },
    // A smooth path between the nearest sides of two blocks. "bend" pushes it sideways, so that two directions do not overlap.
    path(from, to, bend = 0) {
      const id = from + '>' + to + bend;
      if (paths[id]) return paths[id];
      const a = g.box(from), b = g.box(to);
      const ax = a.x + a.w / 2, ay = a.y + a.h / 2, bx = b.x + b.w / 2, by = b.y + b.h / 2;
      const gapX = Math.max(b.x - a.x - a.w, a.x - b.x - b.w), gapY = Math.max(b.y - a.y - a.h, a.y - b.y - b.h);
      const flat = gapX > gapY, s = flat ? Math.sign(bx - ax) : Math.sign(by - ay), side = bend * s;
      const near = v => Math.max(-1, Math.min(1, v / 60)) * Math.min(Math.abs(v), 26);
      const p = flat ? [[ax + s * a.w / 2, ay + near(side)], [bx - s * b.w / 2, by + near(side)]] : [[ax - near(side), ay + s * a.h / 2], [bx - near(side), by - s * b.h / 2]];
      const half = (flat ? p[1][0] - p[0][0] : p[1][1] - p[0][1]) / 2;
      const q = flat ? [[p[0][0] + half, p[0][1] + side], [p[1][0] - half, p[1][1] + side]] : [[p[0][0] - side, p[0][1] + half], [p[1][0] - side, p[1][1] - half]];
      const at = t => { const u = 1 - t; return [0, 1].map(n => u * u * u * p[0][n] + 3 * u * u * t * q[0][n] + 3 * u * t * t * q[1][n] + t * t * t * p[1][n]); };
      return paths[id] = { p, q, at };
    },
    line(path, color = '#c6c9de', live = false, part = 1) {
      c.save(); c.strokeStyle = color; c.lineWidth = live ? 1.8 : 1.3; c.lineCap = 'round';
      if (live) { c.setLineDash([1, 9]); c.lineDashOffset = -g.time * 34; c.lineWidth = 3.4; }
      c.beginPath();
      for (let i = 0; i <= 30; i++) c.lineTo(...path.at(i / 30 * part));
      c.stroke(); c.restore();
    },
    dot(x, y, color, r = 6) { c.fillStyle = color; c.beginPath(); c.arc(x, y, r, 0, TAU); c.fill(); },
    key(x, y, color = KEY, wrap) {
      if (wrap) g.halo(x, y, wrap, 52);
      c.save(); c.translate(x, y); c.rotate(-0.7 + Math.sin(g.time * 2 + x / 60) * 0.25); c.strokeStyle = color; c.lineWidth = 3; c.lineCap = 'round';
      c.beginPath(); c.arc(-5, 0, 5, 0, TAU); c.moveTo(0, 0); c.lineTo(12, 0); c.moveTo(7, 0); c.lineTo(7, 5); c.moveTo(12, 0); c.lineTo(12, 5); c.stroke(); c.restore();
    },
    halo(x, y, color, size = 46) { c.save(); c.translate(x, y); c.rotate(g.time * 0.5); c.drawImage(halo(color, size), -size / 2, -size / 2, size, size); c.restore(); },
    record(x, y, wrap, core = INK) { c.fillStyle = 'rgba(248,248,252,.9)'; c.beginPath(); c.arc(x, y, 19, 0, TAU); c.fill(); g.halo(x, y, wrap, 48); g.dot(x, y, core, 7); },
    chip(x, y, text, color = INK) {
      c.font = '500 13px "JetBrains Mono", monospace'; const n = c.measureText(text).width + 22;
      c.fillStyle = color; c.beginPath(); c.roundRect(x - n / 2, y - 14, n, 28, 14); c.fill();
      c.fillStyle = '#fff'; c.textAlign = 'center'; c.textBaseline = 'middle'; c.fillText(text, x, y + 0.5);
    },
    cross(x, y) { c.strokeStyle = RED; c.lineWidth = 3.5; c.lineCap = 'round'; c.beginPath(); c.moveTo(x - 8, y - 8); c.lineTo(x + 8, y + 8); c.moveTo(x + 8, y - 8); c.lineTo(x - 8, y + 8); c.stroke(); },
  };
  function draw() {
    if (!w) return;
    const ratio = Math.min(devicePixelRatio || 1, 2);
    if (canvas.width !== Math.round(w * ratio) || canvas.height !== Math.round(h * ratio)) { canvas.width = Math.round(w * ratio); canvas.height = Math.round(h * ratio); }
    c.setTransform(ratio, 0, 0, ratio, 0, 0); c.clearRect(0, 0, w, h); g.time = time; g.w = w; g.h = h; paint(g);
  }
  function frame(at) {
    if (!seen || calm.matches || !canvas.isConnected) return;
    time += Math.min(0.05, (at - last) / 1000 || 0.016); last = at; draw(); run = requestAnimationFrame(frame);
  }
  const wake = () => { cancelAnimationFrame(run); last = 0; if (calm.matches) draw(); else run = requestAnimationFrame(frame); };
  const measure = () => { w = canvas.clientWidth; h = canvas.clientHeight; boxes = {}; paths = {}; draw(); };
  const watch = new ResizeObserver(measure); watch.observe(canvas); el.querySelectorAll('[data-b]').forEach(b => watch.observe(b));
  new IntersectionObserver(([e]) => { const was = seen; seen = e.isIntersecting; if (seen && !was) wake(); }).observe(canvas);
  calm.addEventListener('change', () => { if (seen) wake(); });
  return { restart() { time = calm.matches ? rest : 0; draw(); }, draw };
}

function landing(page) {
  const L = (ru, en) => page.lang === 'ru' ? ru : en;
  const part = name => page.querySelector('[data-part=' + name + ']');
  const pick = (group, act) => { const list = [...group.querySelectorAll('button')]; list.forEach(b => b.addEventListener('click', () => { list.forEach(x => x.setAttribute('aria-pressed', x === b)); act(b.value); })); };
  const say = (el, title, text, bad) => { const s = el.querySelector('.say'); s.className = 'say' + (bad ? ' bad' : ''); s.querySelector('b').textContent = title; s.querySelector('p').textContent = text; };
  const HEX = ['c4 5a e1 90 7b', '18 f3 6a 0d c2', '9e 27 d8 44 b1', '71 e8 3c 06 5f', 'e0 95 31 a7 5c', '53 c8 0f 6b 92'];
  const NAMES = ['anna@…', 'ivan@…', 'mira@…', 'oleg@…', 'lena@…', 'max@…'];

  // Hero. Every record brings its own key: the key flies to the KMS and comes back wrapped.
  const hero = part('hero'), stage = hero.querySelector('.scene'), rows = [...stage.querySelectorAll('[data-b=store] code')], plain = stage.querySelector('[data-b=app] code');
  let mode = 'write', shown = -1;
  ring(stage.querySelector('[data-b=core] canvas'), { tiltX: -0.25, tiltY: 0.2, tube: 0.2, threads: 26, points: 240 });
  rows.forEach((r, i) => { r.textContent = HEX[i] + ' …'; });
  const machine = scene(stage, g => {
    const app = g.box('app'), core = g.box('core');
    if (Math.abs(app.y + app.h / 2 - core.y - core.h / 2) < 40) {
      const x = app.x - 26, y = core.y - 14, r = core.x + core.w + 18;
      g.c.save(); g.c.strokeStyle = '#a9adc9'; g.c.setLineDash([5, 6]); g.c.lineWidth = 1.2; g.c.beginPath(); g.c.roundRect(x, y, r - x, core.h + 44, 30); g.c.stroke();
      g.c.font = '400 16px Onest, sans-serif'; g.c.fillStyle = '#565a78'; g.c.textAlign = 'left'; g.c.textBaseline = 'alphabetic'; g.c.fillText(L('Процесс вашего сервиса', 'Your service process'), x + 24, y + 34); g.c.restore();
    }
    const back = mode === 'read', tall = g.box('kms').y < core.y, bend = tall ? 96 : 28;
    const give = back ? g.path('core', 'app') : g.path('app', 'core'), keep = back ? g.path('store', 'core') : g.path('core', 'store');
    const up = g.path('core', 'kms', bend), down = g.path('kms', 'core', bend);
    [give, keep, up, down].forEach(p => g.line(p));
    const step = 1.05, first = Math.floor(g.time / step);
    for (let n = first; n > first - 7 && n >= 0; n--) {
      const age = g.time - n * step, name = NAMES[n % 6];
      if (!back) {
        if (age < 1.3) g.chip(...give.at(soft(age / 1.3)), name);
        else if (age < 2.7) g.key(...up.at(soft((age - 1.3) / 1.4)));
        else if (age < 4.1) g.key(...down.at(soft((age - 2.7) / 1.4)), KEY, KMS);
        else if (age < 5.5) g.record(...keep.at(soft((age - 4.1) / 1.4)), KMS);
        if (age > 5.5 && n > shown) { shown = n; scramble(rows[n % 4], HEX[n % 6] + ' …'); }
        if (n === first) plain.textContent = NAMES[(n + 1) % 6].replace('…', 'example.com');
      } else {
        if (age < 1.4) g.record(...keep.at(soft(age / 1.4)), KMS);
        else if (age < 2.8) g.key(...up.at(soft((age - 1.4) / 1.4)), KEY, KMS);
        else if (age < 4.2) g.key(...down.at(soft((age - 2.8) / 1.4)));
        else if (age < 5.5) g.chip(...give.at(soft((age - 4.2) / 1.3)), name);
        if (age > 5.5 && n > shown) { shown = n; plain.textContent = name.replace('…', 'example.com'); }
      }
    }
  });
  pick(hero, v => { mode = v; shown = -1; machine.restart(); });

  // The life of a data key: one line through three places. A tube around the line is the wrapping.
  {
  const life = part('life'), map = life.querySelector('.life'), NS = 'http://www.w3.org/2000/svg';
  const K = 0, M = 1, S = 2;
  const places = [[L('KMS', 'KMS'), L('здесь главный ключ, наружу он не выходит', 'home of the main key, it never leaves')], [L('Память сервиса', 'Service memory'), L('здесь ключ шифрует и открывает данные', 'here the key encrypts and opens the data')], [L('Хранилище', 'Storage'), L('видит только обёртку', 'sees only the wrapping')]];
  const times = [[0.19, L('Запись', 'Write'), ''], [0.53, L('Хранение', 'Storage'), L(', часы или годы', ', hours or years')], [0.83, L('Чтение', 'Read'), '']];
  const stops = [
    [0.05, M, L('создан', 'created'), L('Ключ создан в памяти сервиса', 'The key is created in the service memory'), L('Случайный, 32 байта, только для этой записи. Повторно он не используется.', 'Random, 32 bytes, for this record only. It is never reused.')],
    [0.19, K, L('завёрнут', 'wrapped'), L('KMS заворачивает копию ключа', 'The KMS wraps a copy of the key'), L('Главный ключ KMS закрывает ключ данных. Сами данные в KMS не попадают.', 'The main key of the KMS seals the data key. The data itself never gets there.')],
    [0.33, M, L('открытый ключ стёрт', 'open key erased'), L('Данные зашифрованы, открытый ключ стёрт', 'The data is encrypted, the open key is erased'), L('SDK обнуляет свою копию ключа. Дальше идёт только завёрнутый ключ вместе с шифротекстом.', 'The SDK clears its copy of the key. Only the wrapped key moves on, together with the ciphertext.')],
    [0.53, S, L('лежит в обёртке', 'stored wrapped'), L('Ключ лежит рядом с данными, но закрыт', 'The key lies next to the data, sealed'), L('Кто унесёт запись, получит шифротекст и обёртку. Без KMS их не открыть.', 'Whoever takes the record gets ciphertext and a wrapped key. Neither opens without the KMS.')],
    [0.74, K, L('развёрнут', 'unwrapped'), L('KMS снимает обёртку', 'The KMS removes the wrapping'), L('Каждое чтение вызывает KMS: открытые ключи не кешируются. Отзовите права у токена, и этот сервис больше не откроет запись.', 'Every read calls the KMS: open keys are not cached. Take the rights from the token and this service can no longer open the record.')],
    [0.86, M, L('открывает данные', 'opens the data'), L('Ключ снова открыт, но ненадолго', 'The key is open again, but briefly'), L('Сервис проверяет целостность, расшифровывает данные и сразу стирает ключ.', 'The service checks integrity, decrypts the data and erases the key at once.')],
  ];
  const END = 0.965;
  // Legs of the way: from, to, wrapped or not. The last one only shows that the open key waits in memory while the KMS works.
  const legs = [[[0.05, M], [0.19, K], 0], [[0.19, K], [0.33, M], 1], [[0.33, M], [0.44, S], 1], [[0.44, S], [0.53, S], 1], [[0.53, S], [0.62, S], 1], [[0.62, S], [0.74, K], 1], [[0.74, K], [0.86, M], 0], [[0.86, M], [END, M], 0], [[0.05, M], [0.33, M], 0]];
  const from = [0, 1, 2, 4, 6, 7, 8];
  const make = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text) e.textContent = text; map.append(e); return e; };
  const svg = document.createElementNS(NS, 'svg'); svg.setAttribute('aria-hidden', 'true'); map.append(svg);
  const put = (tag, set) => { const e = document.createElementNS(NS, tag); for (const k in set) e.setAttribute(k, set[k]); svg.append(e); return e; };
  const names = places.map(([a, b]) => { const e = make('div', 'place'), n = document.createElement('b'), s = document.createElement('small'); n.textContent = a; s.textContent = b; e.append(n, s); return e; });
  const whens = times.map(([, a, b]) => { const e = make('div', 'when'), n = document.createElement('b'); n.textContent = a; e.append(n, b); return e; });
  const tags = [...stops.map(s => make('span', 'tag', s[2])), make('span', 'tag', L('стёрт', 'erased')), make('span', 'tag', L('шифрует данные', 'encrypts the data'))];
  const buttons = stops.map((s, i) => { const e = make('button', 'stop', String(i + 1)); e.type = 'button'; e.setAttribute('aria-label', (i + 1) + '. ' + s[3]); e.addEventListener('click', () => { stop(); go(i); }); return e; });
  let ways = [], runner, playing = !calm.matches, at = 0, clock = 0, lifeSeen = false, lifeLast = 0, run = 0;
  function plan() {
    const w = map.clientWidth, h = map.clientHeight; if (!w) return;
    const tall = matchMedia('(max-width:760px)').matches, left = 214, lane = tall ? [w / 6, w / 2, w * 5 / 6] : [98, 220, 342];
    const along = v => tall ? 74 + v * (h - 96) : left + v * (w - left), xy = ([v, l]) => tall ? [lane[l], along(v)] : [along(v), lane[l]];
    svg.replaceChildren();
    // Between a phone and a desktop there is room only for short labels.
    const tight = !tall && w < 1000;
    tags[2].textContent = tight ? L('стёрт', 'erased') : stops[2][2]; tags[7].hidden = tight; whens[1].lastChild.textContent = tight ? '' : times[1][2];
    lane.forEach((c, i) => { put('rect', tall ? { x: c - w / 6 + 3, y: 66, width: w / 3 - 6, height: h - 66, rx: 20 } : { x: left, y: c - 50, width: w - left, height: 100, rx: 22 }).setAttribute('style', 'fill:#fff;stroke:#dcdeea'); names[i].style.cssText = tall ? 'left:' + c + 'px;top:8px' : 'left:0;top:' + c + 'px'; });
    [0.4, 0.665].forEach(v => { if (tall) return; const p = along(v); put('line', tall ? { x1: 0, x2: w, y1: p, y2: p } : { x1: p, x2: p, y1: 6, y2: h - 26 }).setAttribute('style', 'stroke:#a9adc9;stroke-width:1.3;stroke-dasharray:4 6'); });
    // On a phone each phase starts with a strip across all three places.
    const strips = [51, along(0.4), along(0.665)];
    if (tall) strips.slice(1).forEach(y => put('rect', { x: 0, y: y - 17, width: w, height: 34, fill: '#f8f8fc' }));
    whens.forEach((e, i) => { e.style.cssText = tall ? 'left:4px;top:' + (strips[i] - 10) + 'px' : 'left:' + along(times[i][0]) + 'px'; });
    const line = ([a, b]) => { const p = xy(a), q = xy(b), m = tall ? (p[1] + q[1]) / 2 : (p[0] + q[0]) / 2; return a[1] === b[1] ? 'M' + p + 'L' + q : 'M' + p + 'C' + (tall ? [p[0], m, q[0], m] : [m, p[1], m, q[1]]) + ',' + q; };
    const stroke = (d, color, width) => put('path', { d, fill: 'none', stroke: color, 'stroke-width': width, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' });
    const shut = legs.filter(l => l[2]).map(line).join('');
    stroke(shut, KMS, 17); stroke(shut, '#fff', 11); legs.filter(l => !l[2]).forEach(l => stroke(line(l), KEY, 5)); stroke(shut, KEY, 5);
    const end = xy([END, M]); put('path', { d: 'M' + (end[0] - 8) + ' ' + (end[1] - 8) + 'l16 16m0 -16l-16 16', fill: 'none', stroke: INK, 'stroke-width': 3.5, 'stroke-linecap': 'round' });
    ways = legs.slice(0, 8).map(l => put('path', { d: line(l), fill: 'none', stroke: 'none' }));
    runner = put('g', { opacity: 0 }); runner.innerHTML = '<circle r="19" fill="#fff" stroke="' + KEY + '" stroke-width="2"/><g transform="rotate(-38)" fill="none" stroke="' + KEY + '" stroke-width="3" stroke-linecap="round"><circle cx="-5" r="5"/><path d="M0 0H12M7 0V5M12 0V5"/></g>';
    [...stops, [END, M], [0.2, M]].forEach((s, i) => {
      const [x, y] = xy(s), t = tags[i];
      if (buttons[i]) { buttons[i].style.left = x + 'px'; buttons[i].style.top = y + 'px'; }
      const above = s[1] === K || i > 5;
      t.className = tall ? 'tag ' + (i === 3 ? 'before' : 'after') : 'tag';
      t.style.left = x + (tall ? (i === 3 ? -26 : 26) : i === 2 ? (w < 1000 ? -20 : -62) : 0) + 'px'; t.style.top = y + (tall ? (i === 2 ? -15 : 0) : i === 7 ? -19 : above ? -33 : 34) + 'px';
    });
  }
  function go(i) {
    at = i; clock = 0; if (runner) runner.setAttribute('opacity', 0);
    buttons.forEach((b, n) => n === i ? b.setAttribute('aria-current', 'step') : b.removeAttribute('aria-current'));
    life.querySelector('h3').textContent = (i + 1) + '. ' + stops[i][3]; life.querySelector('.moment p').textContent = stops[i][4];
  }
  const STAY = 3.2, MOVE = 1.5;
  const walk = now => {
    if (!lifeSeen || !playing || calm.matches || !map.isConnected) return;
    clock += lifeLast ? Math.min(0.05, (now - lifeLast) / 1000) : 0; lifeLast = now;
    if (clock > STAY && at === stops.length - 1) { stop(); return; }
    if (clock > STAY && ways.length) {
      const path = ways.slice(from[at], from[at + 1]), part = soft((clock - STAY) / MOVE) * path.length, n = Math.min(path.length - 1, Math.floor(part)), p = path[n].getPointAtLength(path[n].getTotalLength() * (part - n)), shut = legs[from[at]][2];
      runner.setAttribute('transform', 'translate(' + p.x + ' ' + p.y + ')'); runner.setAttribute('opacity', clamp((clock - STAY) * 6)); runner.firstChild.setAttribute('stroke', shut ? KMS : KEY); runner.firstChild.setAttribute('stroke-width', shut ? 5 : 2);
      if (clock > STAY + MOVE) go((at + 1) % stops.length);
    }
    run = requestAnimationFrame(walk);
  };
  const start = () => { cancelAnimationFrame(run); lifeLast = 0; run = requestAnimationFrame(walk); };
  // The key walks the way once. After that, or after any action, the reader leads.
  const words = life.querySelector('.moment'), [play, next] = life.querySelectorAll('.steps button');
  const tell = () => { play.hidden = calm.matches; play.textContent = playing ? L('Пауза', 'Pause') : L('Показать путь', 'Show the way'); words.setAttribute('aria-live', playing ? 'off' : 'polite'); };
  function stop() { playing = false; if (runner) runner.setAttribute('opacity', 0); tell(); }
  play.addEventListener('click', () => { if (playing) { stop(); return; } playing = true; if (at === stops.length - 1) go(0); clock = STAY; tell(); start(); });
  next.addEventListener('click', () => { stop(); go((at + 1) % stops.length); });
  calm.addEventListener('change', () => { if (calm.matches) stop(); else tell(); });
  new ResizeObserver(plan).observe(map); plan(); go(0); tell();
  new IntersectionObserver(([e]) => { const was = lifeSeen; lifeSeen = e.isIntersecting; if (lifeSeen && !was) start(); }).observe(map);
  }

  // Services, policies and keys.
  const services = part('services'), who = [...services.querySelectorAll('button.b')];
  const routes = [{ s: 's0', p: 'p0', k: 'k0', c: KMS }, { s: 's1', p: 'p1', k: 'k1', c: TEAL }, { s: 's2', p: 'p0', k: 'k0', c: KMS }, { s: 's2', p: 'p1', k: 'k1', c: RED, no: true }];
  let only = null;
  const net = scene(services.querySelector('.scene'), g => {
    routes.forEach((r, i) => {
      const live = !only || only === r.s, a = g.path(r.s, r.p), b = g.path(r.p, r.k, i > 1 ? 34 : 0);
      g.c.globalAlpha = live ? 1 : 0.25;
      g.line(a, live ? r.c : undefined, live); g.line(b, live ? r.c : undefined, live);
      if (live) {
        const t = (g.time * 0.42 + i * 0.27) % 1.6;
        if (t < 0.6) g.dot(...a.at(soft(t / 0.6)), r.c, 7);
        else if (!r.no) { if (t < 1.4) g.key(...b.at(soft((t - 0.6) / 0.8)), KEY, r.c); }
        else { const u = Math.min(1, (t - 0.6) / 0.5); g.key(...b.at(soft(u) * 0.8), KEY, r.c); if (u === 1) g.cross(...b.at(0.8)); }
      }
      g.c.globalAlpha = 1;
    });
  });
  const words = {
    all: [L('Ключи разные, код одинаковый', 'Different keys, the same code'), L('Каждый сервис шифрует у себя, встроенным SDK. К ключу его ведёт политика, а разрешает им пользоваться токен KMS.', 'Each service encrypts at home, with the SDK inside. A policy leads it to the key, and its KMS token permits the use.')],
    s0: [L('Профили идут к profile-key', 'Profiles go to profile-key'), L('Код называет назначение profile.email. Имени ключа и адреса KMS он не знает.', 'The code names the purpose, profile.email. It knows neither the key name nor the KMS address.')],
    s1: [L('Платежи идут к payment-key', 'Payments go to payment-key'), L('У других данных другой ключ. Утечка одного не открывает записи под вторым.', 'Other data has another key. A leak of one does not open records under the other.')],
    s2: [L('Отчётам платежи не открыть', 'Reports cannot open payments'), L('Почту читать можно, а на payment-key у токена прав нет: KMS отказывает, и данные остаются закрытыми.', 'It may read emails, but its token has no rights to payment-key: the KMS refuses and the data stays sealed.')],
  };
  function choose(id) { only = id; who.forEach(b => b.setAttribute('aria-pressed', b.dataset.b === id)); const no = id === 's2', box = services.querySelector('[data-b=k1]'); box.classList.toggle('bad', no); box.querySelector('small').textContent = no ? L('KMS отказал', 'the KMS refused') : L('ключ в KMS', 'key in the KMS'); say(services, ...words[id || 'all'], no); net.draw(); }
  who.forEach(b => b.addEventListener('click', () => choose(only === b.dataset.b ? null : b.dataset.b)));
  choose('s2');

  // Records leave the storage one by one and come back with a new wrapping or completely new.
  const recode = part('recode'), cells = [...recode.querySelectorAll('.grid i')], tally = recode.querySelector('[data-b=job] code');
  const order = cells.map((_, i) => i).sort((a, b) => noise(a + 3) - noise(b + 3));
  let way = 'wrap', count = -1;
  const NEW = '#e0479e';
  const belt = scene(recode.querySelector('.scene'), g => {
    const out = g.path('grid', 'job', 34), home = g.path('job', 'grid', 34), up = g.path('job', 'kms', 34), down = g.path('kms', 'job', 34);
    [out, home, up, down].forEach(p => g.line(p));
    const step = 0.55, total = cells.length, now = g.time % (total * step + 7), full = way === 'full';
    let ready = 0;
    order.forEach((cell, n) => {
      const age = now - n * step, el = cells[cell], done = age >= 4.16; if (done) ready++;
      const look = age < 0 ? '' : done ? 'done' : 'away';
      if (el.look !== look + way) { el.look = look + way; el.className = look === 'away' ? 'away' : ''; el.style.setProperty('--o', done ? TEAL : KMS); el.style.setProperty('--n', done && full ? NEW : INK); }
      if (age < 0 || done) return;
      // The old wrapping goes to the KMS and the open key comes back, then the open key goes there again for a new wrapping.
      const leg = (path, from, long) => path.at(soft((age - from) / long));
      if (age < 0.7) g.record(...leg(out, 0, 0.7), KMS);
      else if (age < 1.39) g.key(...leg(up, 0.7, 0.69), KEY, KMS);
      else if (age < 2.08) g.key(...leg(down, 1.39, 0.69));
      else if (age < 2.77) g.key(...leg(up, 2.08, 0.69), full ? NEW : KEY);
      else if (age < 3.46) g.key(...leg(down, 2.77, 0.69), full ? NEW : KEY, TEAL);
      else g.record(...leg(home, 3.46, 0.7), TEAL, full ? NEW : INK);
    });
    if (ready !== count) { count = ready; tally.textContent = ready + L(' из ', ' of ') + total; }
  }, 27);
  const ways = {
    wrap: [L('Данные остаются байт в байт', 'The data stays the same byte for byte'), L('Меняется только обёртка ключа. Этого хватает для плановой ротации и переезда в другой KMS. По умолчанию ключ данных ненадолго открывается в памяти задания. Keyshift меняет обёртку, а обход базы и сохранение пишете вы.', 'Only the key wrapping changes. That is enough for planned rotation and for a move to another KMS. By default the data key is open in the memory of the job for a moment. Keyshift changes the wrapping, you write the loop over the database and the saving.')],
    full: [L('Новый ключ данных и новый шифротекст', 'A new data key and new ciphertext'), L('Нужно, если ключ могли украсть. Приложение читает запись и пишет её заново. Копию, которую уже унесли, это не закроет.', 'Needed when the key may have been stolen. The application reads the record and writes it again. A copy that is already gone stays exposed.')],
  };
  pick(recode, v => { way = v; count = -1; recode.querySelector('[data-new]').hidden = v !== 'full'; say(recode, ...ways[v]); belt.restart(); });
  say(recode, ...ways.wrap);

  // Two layers. A stolen key opens its layer quietly, a broken cipher tears every layer made with it.
  const layers = part('layers'), [outer, inner] = layers.querySelectorAll('.shell canvas'), groups = layers.querySelectorAll('.choice');
  const FLAME = [[214, 40, 40], [255, 150, 60], [235, 80, 60]], VIOLET = [[110, 40, 220], [225, 90, 220], [70, 60, 230]];
  const tilt = { tiltX: -0.2, tiltY: 0.15, b: FLAME };
  const rings = [ring(outer, { ...tilt, tube: 0.13, threads: 26, points: 260 }), ring(inner, { ...tilt, a: GREEN, size: 0.74, tube: 0.2, threads: 24, points: 220 })];
  const looks = { ok: { mix: 0, wind: 1, depth: 1, burst: null }, key: { mix: 1, wind: 0.04, depth: 0.8, burst: null }, math: { mix: 1, wind: 1, depth: 0.75, burst: shatter } };
  let kind = 'keys', hit = 'a', state = ['ok', 'ok'];
  const shell = scene(layers.querySelector('.scene'), g => {
    const s = g.box('shell'), t = g.box('thief'), cx = s.x + s.w / 2, cy = s.y + s.h / 2, wide = t.x > s.x + s.w * 0.8;
    ['ka', 'kb'].forEach((name, i) => {
      const b = g.box(name), color = i ? TEAL : KMS, r = i ? 0.25 : 0.44;
      const x0 = wide ? b.x + b.w : b.x + b.w / 2, y0 = wide ? b.y + b.h / 2 : b.y + b.h;
      const a = wide ? Math.PI + (i ? -0.35 : 0.35) : -Math.PI / 2 + (i ? 0.35 : -0.35), x1 = cx + Math.cos(a) * s.w * r, y1 = cy + Math.sin(a) * s.w * r;
      const link = { at: v => [x0 + (x1 - x0) * v, y0 + (y1 - y0) * v] };
      g.line(link, color, true); g.key(...link.at((g.time * 0.3 + i * 0.5) % 1), color);
      if (state[i] !== 'key') return;
      // The stolen key goes around the rings straight to the attacker.
      const p = wide
        ? [[b.x + b.w / 2, i ? b.y + b.h : b.y], [b.x + b.w, i ? g.h + 40 : -40], [t.x, i ? g.h + 40 : -40], [t.x + t.w / 2, i ? t.y + t.h : t.y]]
        : [[i ? b.x + b.w - 20 : b.x + 20, b.y + b.h], [i ? g.w - 13 : 13, cy], [i ? g.w - 13 : 13, cy], [i ? t.x + t.w - 40 : t.x + 40, t.y]];
      const way = { at: v => { const u = 1 - v; return [0, 1].map(n => u * u * u * p[0][n] + 3 * u * u * v * p[1][n] + 3 * u * v * v * p[2][n] + v * v * v * p[3][n]); } };
      g.line(way, RED, true);
      for (let k = 0; k < 2; k++) g.key(...way.at((g.time * 0.22 + k / 2) % 1), RED);
    });
    const depth = state[0] === 'ok' ? 0 : state[1] === 'ok' ? 1 : 2;
    const x0 = wide ? t.x : t.x + t.w / 2, y0 = wide ? t.y + t.h / 2 : t.y, dx = x0 - cx, dy = y0 - cy, len = Math.hypot(dx, dy);
    const reach = [s.w * 0.47, s.w * 0.3, wide ? 84 : 26][depth], x1 = cx + dx / len * reach, y1 = cy + dy / len * reach;
    const beam = { at: v => [x0 + (x1 - x0) * v, y0 + (y1 - y0) * v] };
    g.line(beam, RED, true);
    for (let i = 0; i < 3; i++) g.dot(...beam.at((g.time * 0.55 + i / 3) % 1), RED, 4.5);
    if (depth < 2) g.cross(x1, y1);
  });
  const thief = {
    none: L('унёс копию записей', 'took a copy of the records'), a: L('копия записей и доступ к KMS A', 'a copy of the records and access to KMS A'),
    ab: L('копия записей и доступ к обоим KMS', 'a copy of the records and access to both KMSs'), aes: L('копия записей, доступа к KMS нет, но AES вскрыт', 'a copy of the records, no access to a KMS, but AES is broken'),
  };
  const plot = {
    none: [L('Запись закрыта дважды', 'The record is sealed twice'), L('Два вызова Keyshift, два ключа данных, два KMS. Чтобы прочитать запись, нужны оба.', 'Two Keyshift calls, two data keys, two KMSs. Reading the record takes both.')],
    a: [L('Через KMS A открыли только внешний слой', 'KMS A opened only the outer layer'), L('Внутренний держит KMS B. Есть время отозвать доступ к KMS A и перешифровать записи.', 'KMS B holds the inner one. There is time to revoke the access to KMS A and re-encrypt the records.')],
    ab: [L('Оба слоя открыты через KMS', 'Both layers were opened through the KMSs'), L('Шифр цел, но взломщик вошёл как хозяин. Держите KMS раздельно: разные серверы, токены и администраторы.', 'The cipher is intact, but the attacker walked in as the owner. Keep the KMSs apart: different servers, tokens and administrators.')],
    aes: [L('Два KMS не помогли: шифр общий', 'Two KMSs did not help: the cipher is the same'), L('Доступа к KMS никто не получал. Оба слоя используют AES-256-GCM, и взлом шифра рвёт их вместе.', 'Nobody got into a KMS. Both layers use AES-256-GCM, so a broken cipher tears both.')],
    aes2: [L('AES взломан, ChaCha20 держит', 'AES is broken, ChaCha20 holds'), L('Второй шифр защищает и данные внутреннего слоя, и обёртку его ключа: для этого в KMS B нужен ключ chacha20-poly1305. Режим есть в пакетах с версии 0.1.0-preview.3.', 'The second cipher protects both the inner data and the wrapping of its key, so KMS B needs a chacha20-poly1305 key. The packages have this mode since 0.1.0-preview.3.')],
  };
  const told = { ok: L('цел', 'intact'), key: L('открыт через KMS', 'opened through the KMS'), math: L('шифр взломан', 'cipher broken') };
  function strike() {
    const two = kind === 'algs';
    state = { none: ['ok', 'ok'], a: ['key', 'ok'], ab: ['key', 'key'], aes: ['math', two ? 'ok' : 'math'] }[hit];
    const read = state[1] !== 'ok';
    rings[0].set(looks[state[0]]); rings[1].set({ ...looks[state[1]], a: two ? VIOLET : GREEN });
    layers.querySelector('.core span').textContent = read ? 'anna@example.com' : 'c4 5a e1 90 …';
    ['ka', 'kb'].forEach((name, i) => {
      const box = layers.querySelector('[data-b=' + name + ']'); box.classList.toggle('bad', state[i] === 'key');
      box.querySelector('code').textContent = i && two ? 'ChaCha20-Poly1305' : 'AES-256-GCM';
    });
    layers.querySelector('[data-b=thief] small').textContent = thief[hit];
    [...layers.querySelectorAll('.state li')].forEach((li, i) => {
      const bad = i < 2 ? state[i] !== 'ok' : read;
      li.className = bad ? 'bad' : ''; li.querySelector('span').textContent = i < 2 ? told[state[i]] : read ? L('прочитаны', 'read') : L('закрыты', 'sealed');
    });
    say(layers, ...plot[hit === 'aes' && two ? 'aes2' : hit], read); shell.draw();
  }
  const algs = layers.querySelector('[data-algs]');
  pick(groups[0], v => { hit = v; algs.hidden = v !== 'aes'; if (algs.hidden && kind !== 'keys') groups[1].querySelector('[value=keys]').click(); else strike(); }); pick(groups[1], v => { kind = v; strike(); });
  strike();

  // Recorded traffic: what a future quantum computer can do with it.
  const pq = part('pq'), tap = pq.querySelector('[data-b=tap]');
  let tls = 'old';
  const wire = scene(pq.querySelector('.scene'), g => {
    const link = g.path('svc', 'kms'), rest = g.path('svc', 'store'), safe = tls === 'hyb', color = safe ? TEAL : RED;
    g.line(rest); g.record(...rest.at(soft((g.time * 0.35) % 1)), KMS);
    const [a, b] = link.p, across = Math.abs(b[0] - a[0]) > Math.abs(b[1] - a[1]);
    g.c.save(); g.c.strokeStyle = color; g.c.lineWidth = 1.6; g.c.globalAlpha = 0.8;
    for (const s of safe ? [-19, -14, 14, 19] : [-16, 16]) { g.c.beginPath(); g.c.moveTo(a[0] + (across ? 0 : s), a[1] + (across ? s : 0)); g.c.lineTo(b[0] + (across ? 0 : s), b[1] + (across ? s : 0)); g.c.stroke(); }
    g.c.restore();
    for (let i = 0; i < 2; i++) g.key(...link.at((g.time * 0.35 + i / 2) % 1), KEY);
    const m = link.at(0.5), t = g.box('tap'), x1 = across ? m[0] : t.x + t.w * 0.8, y1 = t.y, beside = t.x + t.w < m[0], drop = { at: v => beside ? [m[0] - 22 + (t.x + t.w - m[0] + 22) * v, m[1]] : across ? [m[0], m[1] + 22 + (y1 - m[1] - 22) * v] : [m[0] + (t.x + t.w * 0.9 - m[0]) * Math.min(1, v * 2.5), m[1] + (y1 - m[1]) * Math.max(0, (v - 0.4) / 0.6)] };
    g.line(drop, color, true);
    const [kx, ky] = drop.at((g.time * 0.3) % 1); if (safe) g.halo(kx, ky, TEAL, 44); else g.key(kx, ky, RED);
  });
  const tlsWords = { old: [L('Записанный трафик однажды могут вскрыть', 'Recorded traffic may be opened one day'), L('По соединению идёт ключ данных. Обычный обмен ключами TLS квантовый компьютер сможет разобрать, даже если трафик записан сегодня. Чтобы прочитать данные, нужна ещё и копия записи.', 'The data key travels here. A quantum computer could undo an ordinary TLS key exchange, even in traffic recorded today. Reading the data also takes a copy of the record.')], hyb: [L('Записанный трафик останется закрытым', 'Recorded traffic stays sealed'), L('Гибридный обмен сочетает X25519 и ML-KEM: чтобы его вскрыть, нужно взломать оба. Включается на платформе и KMS. По умолчанию Keyshift его не требует, для одного провайдера это делает экспериментальный пакет Levante.Keyshift.Vault.StrictTls.', 'Hybrid exchange combines X25519 and ML-KEM: an attacker has to break both. It is turned on in the platform and the KMS. Keyshift does not require it by default, the experimental package Levante.Keyshift.Vault.StrictTls does that for one provider.')] };
  const talk = v => { tls = v; tap.className = 'b ' + (v === 'old' ? 'bad' : 'good'); say(pq, ...tlsWords[v], v === 'old'); wire.draw(); };
  pick(pq, talk); talk('old');

  const swap = part('swap'), id = swap.querySelector('em'); let target = 'a';
  const fork = scene(swap.querySelector('.scene'), g => {
    ['a', 'b'].forEach(k => { const p = g.path('k', k), on = k === target, color = k === 'a' ? KMS : TEAL; g.line(p, on ? color : undefined, on); if (on) for (let i = 0; i < 2; i++) g.key(...p.at((g.time * 0.4 + i / 2) % 1), KEY, color); });
  });
  const turn = v => { target = v; id.style.setProperty('--k', v === 'a' ? KMS : '#00806c'); scramble(id, v === 'a' ? '"vault-a"' : '"openbao-b"'); fork.draw(); };
  pick(swap, turn); turn('a');

  // The big rings.
  const one = name => page.querySelector('[data-ring=' + name + ']');
  ring(one('world'), { turns: [7, 9], tube: 0.19, threads: 34, points: 340, b: CORAL, a: CORAL, speed: 0.8 });
  ring(one('data'), { size: 0.76, turns: [4, 9], threads: 20, points: 220, tiltX: -0.4, tiltY: 0.2, burst: crown, a: [[36, 54, 232], [30, 170, 255], [60, 90, 240]] });
  ring(one('key'), { size: 0.76, turns: [7, 9], threads: 18, points: 240, tiltX: -0.4, tiltY: -0.2, burst: swell, a: [[110, 40, 220], [225, 90, 220], [70, 60, 230]] });
  ring(one('tls'), { size: 0.76, turns: [5, 9], threads: 20, points: 260, tiltX: -0.35, tiltY: 0.1, burst: shatter, speed: 1.2, a: [[214, 40, 40], [255, 165, 40], [240, 80, 60]] });
  ring(one('end'), { turns: [9, 9], tube: 0.16, threads: 36, points: 400, speed: 0.7, b: GREEN, a: [[36, 54, 232], [0, 150, 140], [70, 60, 200]] });

  page.querySelectorAll('.menu a').forEach(a => a.addEventListener('click', () => { a.closest('details').open = false; }));
  const holds = [...page.querySelectorAll('.hold')], holdText = () => holds.forEach(b => { b.hidden = system.matches; b.textContent = calm.held ? L('Включить анимацию', 'Resume animation') : L('Остановить анимацию', 'Stop animation'); });
  holds.forEach(b => b.addEventListener('click', () => { calm.hold(!calm.held); holdText(); }));
  system.addEventListener('change', holdText); calm.held = false; holdText();
  const all = (selector, inside) => [...inside.querySelectorAll(selector)];
  const press = (buttons, chosen) => buttons.forEach(b => b.setAttribute('aria-pressed', String(b === chosen)));
  // Quick start: one panel at a time.
  const quick = page.querySelector('.quick'), tabs = all('.choice button', quick), panels = all('.code > div', quick);
  const open = i => { press(tabs, tabs[i]); panels.forEach((panel, n) => { panel.hidden = n !== i; }); };
  tabs.forEach((tab, i) => tab.addEventListener('click', () => open(i)));
  open(0);
  const copy = quick.querySelector('.copy'), label = copy.textContent;
  copy.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(panels.find(panel => !panel.hidden).querySelector('code').textContent.trim()); copy.textContent = copy.dataset.done; }
    catch { copy.textContent = copy.dataset.fail; }
    setTimeout(() => { copy.textContent = label; }, 1800);
  });
}

// The start page follows the browser language until the reader chooses one: see the script in index.html.
document.querySelectorAll('a[hreflang]').forEach(link => link.addEventListener('click', () => {
  try { localStorage.setItem('keyshift-lang', link.hreflang); } catch { /* Storage is off: the link still works. */ }
}));

landing(document.querySelector('.page'));
