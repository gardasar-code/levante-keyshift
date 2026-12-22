'use strict';

const TAU = Math.PI * 2;
const calm = matchMedia('(prefers-reduced-motion: reduce)');
const BLUE = [[36, 54, 232], [86, 150, 255], [70, 60, 200]];
const GREEN = [[0, 128, 108], [120, 200, 90], [0, 150, 160]];
const CORAL = [[36, 54, 232], [240, 90, 50], [255, 160, 110]];

// A ring wound from threads on a torus. Every number in "to" is a target: "now" follows it smoothly.
function ring(canvas, options) {
  const c = canvas.getContext('2d');
  const base = { mix: 0, wind: 1, open: 0, size: 0.99, tube: 0.23, tiltX: 0, tiltY: 0, threads: 26, points: 240, turns: [5, 9], a: BLUE, b: GREEN, speed: 1, depth: 1 };
  const now = { ...base, ...options };
  const to = { ...now };
  const pointer = { x: 0, y: 0, on: 0, want: 0 };
  let time = 4, width = 0, visible = false, last = 0;
  const layers = 5;

  function draw() {
    if (!width) return;
    const ratio = Math.min(devicePixelRatio || 1, 2);
    if (canvas.width !== Math.round(width * ratio)) canvas.width = canvas.height = Math.round(width * ratio);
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
    const gap = now.open * 0.42, count = Math.round(now.points), mix = now.mix;
    const px = half + pointer.x * half, py = half + pointer.y * half, reach = width * 0.13;
    for (let k = 0; k < now.threads; k++) {
      const phase = k / now.threads * TAU;
      let oldX = 0, oldY = 0;
      for (let i = 0; i <= count; i++) {
        const part = i / count;
        const th = -0.6 + gap + part * (TAU - 2 * gap);
        const edge = now.open * Math.exp(-Math.min(part, 1 - part) * 11);
        const tube = now.tube * now.wind * (1 + 0.16 * Math.sin(3 * th + time * 0.5) + edge * (1.1 + 0.9 * Math.sin(k * 2.4 + time * 1.7)));
        const p1 = now.turns[0] * th + phase + time * 0.22, p2 = now.turns[1] * th - phase * 2 - time * 0.3;
        const out = big + tube * (Math.cos(p1) * (1 - mix) + Math.cos(p2) * mix);
        const z0 = tube * (Math.sin(p1) * (1 - mix) + Math.sin(p2) * mix);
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
        if (i) {
          const layer = Math.max(0, Math.min(layers - 1, Math.floor((z2 / (now.tube + Math.abs(sx) * 0.6 + Math.abs(sy) * 0.6 + 0.02) * 0.5 + 0.5) * layers)));
          paths[layer].moveTo(oldX, oldY); paths[layer].lineTo(x, y);
        }
        oldX = x; oldY = y;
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
    if (!visible || !canvas.isConnected) return;
    const step = Math.min(0.05, (at - last) / 1000 || 0.016); last = at;
    time += step * now.speed;
    const ease = 1 - Math.exp(-step * 3.2);
    for (const key of ['mix', 'wind', 'open', 'tiltX', 'tiltY', 'speed', 'depth']) now[key] += (to[key] - now[key]) * ease;
    pointer.on += (pointer.want - pointer.on) * ease;
    draw();
    requestAnimationFrame(frame);
  }
  function still() { Object.assign(now, to); pointer.on = 0; draw(); }
  function wake() { last = 0; if (calm.matches) still(); else requestAnimationFrame(frame); }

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

function start(page) {
  const all = (selector, inside = page) => [...inside.querySelectorAll(selector)];
  const one = name => page.querySelector('[data-ring=' + name + ']');
  const press = (buttons, chosen) => buttons.forEach(b => b.setAttribute('aria-pressed', String(b === chosen)));

  const hero = page.querySelector('.demo');
  const main = ring(one('hero'), { tiltX: -0.3, tiltY: 0.24, tube: 0.18, threads: 30, points: 280 });
  const kms = all('.choice button', hero);
  kms.forEach(button => button.addEventListener('click', () => {
    press(kms, button);
    hero.dataset.kms = button.value;
    main.set({ mix: button.value === 'b' ? 1 : 0 });
    all('dd[data-a]', hero).forEach(node => scramble(node, node.dataset[button.value]));
    const note = hero.querySelector('p[data-a]'); note.textContent = note.dataset[button.value];
  }));

  ring(one('world'), { turns: [7, 9], tube: 0.19, threads: 34, points: 340, b: CORAL, a: CORAL, speed: 0.8 });
  ring(one('data'), { size: 0.92, turns: [4, 9], threads: 16, points: 130, tiltX: -0.5, tiltY: 0.2 });
  ring(one('key'), { size: 0.92, turns: [7, 9], threads: 16, points: 170, tiltX: -0.5, tiltY: -0.2 });
  ring(one('tls'), { size: 0.92, turns: [5, 9], threads: 14, points: 150, tiltX: -0.4, tiltY: 0.1, open: 1, speed: 1.5, a: [[210, 60, 23], [255, 140, 90], [230, 90, 50]] });
  ring(one('end'), { turns: [9, 9], tube: 0.16, threads: 36, points: 400, speed: 0.7, b: GREEN, a: [[36, 54, 232], [0, 150, 140], [70, 60, 200]] });

  // Write and read, step by step.
  const flow = page.querySelector('.flow'), text = flow.querySelector('.core span');
  const seal = ring(one('flow'), { tiltX: -0.3, tiltY: -0.25, tube: 0.18, wind: 0.02, depth: 0.4 });
  const plain = 'anna@example.com', cipher = 'c4 5a e1 90 …';
  const scenes = {
    write: [[0.02, 0.4, plain], [1, 0.75, plain], [1, 0.75, cipher], [1, 1, cipher]],
    read: [[1, 1, cipher], [0.25, 0.6, cipher], [0.02, 0.4, plain]],
  };
  const modes = all('.choice button', flow), lists = all('.steps', flow);
  let mode = 'write', at = 0, timer = 0, shown = plain, seen = false;
  function show() {
    lists.forEach(list => { list.hidden = list.dataset.mode !== mode; press(all('button', list), all('button', list)[at]); });
    const [wind, depth, value] = scenes[mode][at];
    seal.set({ wind, depth });
    if (value !== shown) scramble(text, value);
    shown = value;
  }
  function play() {
    clearInterval(timer);
    if (calm.matches || !seen) return;
    timer = setInterval(() => {
      if (!flow.isConnected) { clearInterval(timer); return; }
      at++;
      if (at >= scenes[mode].length) { at = 0; mode = mode === 'write' ? 'read' : 'write'; press(modes, modes.find(b => b.value === mode)); }
      show();
    }, 3200);
  }
  modes.forEach(button => button.addEventListener('click', () => { mode = button.value; at = 0; press(modes, button); show(); play(); }));
  lists.forEach(list => all('button', list).forEach((button, i) => button.addEventListener('click', () => { at = i; show(); clearInterval(timer); })));
  new IntersectionObserver(([entry]) => { seen = entry.isIntersecting; play(); }, { threshold: 0.35 }).observe(flow);
  show();

  // Quick start: one panel at a time.
  const quick = page.querySelector('.quick'), tabs = all('.choice button', quick), panels = all('.code > div', quick);
  const open = i => { press(tabs, tabs[i]); panels.forEach((panel, n) => { panel.hidden = n !== i; }); };
  tabs.forEach((tab, i) => tab.addEventListener('click', () => open(i)));
  open(0);
  const copy = quick.querySelector('.copy'), label = copy.textContent;
  copy.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(panels.find(panel => !panel.hidden).textContent.trim()); copy.textContent = copy.dataset.done; }
    catch { copy.textContent = copy.dataset.fail; }
    setTimeout(() => { copy.textContent = label; }, 1800);
  });
}

start(document.querySelector('.page'));
