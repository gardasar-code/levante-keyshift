'use strict';

// A canvas draws the scenes, everything else on the page is HTML. Colors come from the tokens in landing.css, goals from the page state.
const TAU = Math.PI * 2;
const noise = n => {
  const v = Math.sin(n * 127.1 + 11.7) * 43758.5453;
  return v - Math.floor(v);
};
const around = a => Math.atan2(Math.sin(a), Math.cos(a)),
  bell = (d, w) => Math.exp((-d * d) / (2 * w * w));
const clamp = v => Math.max(0, Math.min(1, v)),
  soft = v => {
    v = clamp(v);
    return v * v * (3 - 2 * v);
  };
const cubic = (p, t) => {
  const u = 1 - t;
  return [0, 1].map(n => u * u * u * p[0][n] + 3 * u * u * t * p[1][n] + 3 * u * t * t * p[2][n] + t * t * t * p[3][n]);
};

// A ring tears: one wide gap, three smaller ones, then cracks all around.
const CRACKS = 6,
  TEARS = [
    [0.6, 0, 0, 0, 0, 0],
    [0.2, 0, 0.34, 0, 0.26, 0],
    [0.13, 0.1, 0.15, 0.11, 0.14, 0.1],
  ];
function crack(j, time) {
  const at = time * 0.17,
    n = Math.floor(at),
    s = soft((at - n - 0.6) / 0.4),
    a = TEARS[n % 3][j],
    b = TEARS[(n + 1) % 3][j];
  return a + (b - a) * s;
}

// A fan: every thread goes to its own point. grow is a number or a function of the thread number, stop frays the end where a field lets nothing through.
function spread(g, out, from, ends, color, grow, power, stop, flat) {
  if (power <= 0 || out <= 0) return;
  const { f, ink } = g,
    far = typeof grow === 'function' ? grow : () => grow,
    rows = [new Path2D(), new Path2D(), new Path2D()],
    live = [];
  ends.forEach(([x1, y1], j) => {
    const long = far(j);
    if (long <= 0) return;
    const lane = ends.length > 1 ? (j / (ends.length - 1)) * 2 - 1 : 0,
      x0 = from[0] + (flat ? 0 : lane * 9),
      y0 = from[1] + (flat ? lane * 7 : 0),
      p = flat
        ? [
            [x0, y0],
            [x0 + (x1 - x0) * 0.4, y0 + flat],
            [x0 + (x1 - x0) * 0.6, y1 + flat],
            [x1, y1],
          ]
        : [
            [x0, y0],
            [x0, y0 + (y1 - y0) * 0.6],
            [x1, y1 - (y1 - y0) * 0.6],
            [x1, y1],
          ],
      w = noise(j + 3) * TAU,
      row = rows[j % 3];
    const spot = u => {
      const q = cubic(p, u),
        d = 5 * Math.sin(Math.PI * u) * Math.sin(u * 8 + w - g.time * 1.6);
      return flat ? [q[0], q[1] + d] : [q[0] + d, q[1]];
    };
    for (let k = 0; k <= 24; k++) row[k ? 'lineTo' : 'moveTo'](...spot((k / 24) * long));
    live.push([spot, long]);
    if (stop && long > 0.97)
      for (let k = 0; k < 6; k++) {
        const a = -Math.PI / 2 + (k - 2.5) * 0.5 + Math.sin(g.time * 3 + j + k) * 0.12,
          r = 7 + 5 * noise(j * 7 + k);
        row.moveTo(x1, y1);
        row.lineTo(x1 + Math.cos(a) * r, y1 + Math.sin(a) * r);
      }
  });
  if (!live.length) return;
  f.save();
  f.strokeStyle = color;
  rows.forEach((row, k) => {
    f.globalAlpha = Math.min(1, [0.34, 0.5, 0.72][k] * power * out * ink.gain);
    f.lineWidth = [0.8, 1, 1.2][k];
    f.stroke(row);
  });
  f.strokeStyle = ink.dark ? '#fff' : color;
  f.lineWidth = 2.4;
  for (let k = 0; k < 3; k++) {
    const [spot, long] = live[(k * 5 + 1) % live.length],
      head = ((g.time * 0.55 + k / 3) % 1) * long;
    f.globalAlpha = 0.85 * power * out;
    f.beginPath();
    f.moveTo(...spot(head));
    f.lineTo(...spot(Math.max(0, head - 0.05)));
    f.stroke();
  }
  f.restore();
}

// One loop for all scenes. It draws only what is visible and stops on the button and on the system setting.
function stage(root, state) {
  const items = [],
    sys = matchMedia('(prefers-reduced-motion: reduce)');
  let run = 0,
    last = 0,
    cost = 0,
    odd = false,
    ink = {},
    sprites = {};
  const still = () => sys.matches || state().held;
  const $ = q => root.querySelector(q);
  // One palette for the page. On dark, threads add up to light. On light, colors stay clean and the glow lies under the threads.
  function palette() {
    const css = getComputedStyle(document.documentElement),
      v = n => css.getPropertyValue('--ks-' + n).trim(),
      next = {};
    for (const n of [
      'bg',
      'text',
      'text-soft',
      'line',
      'line-strong',
      'dek',
      'on-dek',
      'kek',
      'kek-new',
      'cipher-new',
      'danger',
      'plain',
      'on-plain',
    ])
      next[n] = v(n);
    next.ring = {};
    for (const n of ['kek', 'dek', 'new', 'break', 'dusk'])
      next.ring[n] = v('ring-' + n)
        .split(/\s+/)
        .map(h => [1, 3, 5].map(i => parseInt(h.slice(i, i + 2), 16)));
    next.dark = parseInt(next.bg.slice(1, 3), 16) < 128;
    next.blend = next.dark ? 'lighter' : 'source-over';
    next.gain = next.dark ? 1 : 1.3;
    ink = next;
  }
  const tick = (item, step, rest) => item.tick(step, rest);
  // The glow is a small copy of the frame stretched back.
  const small = document.createElement('canvas');
  function bloom(c, w, h, power = 0.75) {
    const sw = Math.max(1, Math.round(w / 7)),
      sh = Math.max(1, Math.round(h / 7));
    if (small.width !== sw || small.height !== sh) {
      small.width = sw;
      small.height = sh;
    }
    const m = small.getContext('2d');
    m.clearRect(0, 0, sw, sh);
    m.drawImage(c.canvas, 0, 0, sw, sh);
    c.save();
    c.globalCompositeOperation = ink.dark ? 'lighter' : 'destination-over';
    c.globalAlpha = power * (ink.dark ? 1 : 0.8);
    c.imageSmoothingQuality = 'high';
    c.drawImage(small, 0, 0, w, h);
    c.restore();
  }
  function loop(at) {
    run = 0;
    if (still()) return;
    run = requestAnimationFrame(loop);
    if (cost > 9 && (odd = !odd)) return;
    const step = Math.min(0.05, last ? (at - last) / 1000 : 0.016),
      t0 = performance.now();
    last = at;
    for (const i of items) if (i.seen) tick(i, step, false);
    cost = cost * 0.9 + (performance.now() - t0) * 0.1;
  }
  function wake() {
    if (still()) {
      cancelAnimationFrame(run);
      run = 0;
      for (const i of items) if (i.seen) tick(i, 0, true);
      return;
    }
    if (!run && items.some(i => i.seen)) {
      last = 0;
      run = requestAnimationFrame(loop);
    }
  }
  const io = new IntersectionObserver(list => {
    list.forEach(e => {
      items.find(i => i.canvas === e.target).seen = e.isIntersecting;
    });
    wake();
  });
  const add = item => {
    items.push(item);
    io.observe(item.canvas);
    const ro = new ResizeObserver(() => {
      item.fit();
      tick(item, 0, still());
    });
    [item.canvas, ...(item.watch || [])].forEach(e => ro.observe(e));
  };
  sys.addEventListener('change', wake);

  // A ring of bands, six threads each. want(state) tells what the ring should be, and it moves there smoothly.
  function ring(canvas, options, want) {
    if (!canvas) return;
    const c = canvas.getContext('2d'),
      layers = 4,
      base = {
        knit: [2, -3, 1, 3, -2, -1],
        mix: 0,
        wind: 1,
        burst: null,
        size: 0.99,
        tube: 0.25,
        tiltX: 0,
        tiltY: 0,
        threads: 60,
        points: 110,
        a: 'kek',
        b: 'new',
        speed: 1,
        depth: 1,
        ...options,
      };
    const now = { ...base },
      pointer = { x: 0, y: 0, on: 0, want: 0 },
      r = { out: 0, z: 0, th: 0, tube: 0, cut: false };
    const strands = Array.from({ length: base.threads }, (_, k) => {
      const band = Math.floor(k / 6),
        one = i => noise(k * 13 + i * 7.3),
        n = i => noise(band * 17 + i * 5.1);
      return {
        turns: base.knit[band % 6],
        phase: n(1) * TAU + (one(1) - 0.5) * 0.55,
        rad: 0.35 + 0.75 * Math.sqrt(clamp(n(2) + (one(2) - 0.5) * 0.4)),
        rate: 0.16 + n(3) * 0.2,
        wave: n(4) * TAU,
      };
    });
    let time = 4,
      width = 0,
      tones = null,
      knit = base.knit,
      veil = 1;
    function draw() {
      const ratio = Math.min(devicePixelRatio || 1, 2, 2200 / width),
        px = Math.round(width * ratio);
      if (canvas.height !== px) canvas.width = canvas.height = px;
      c.setTransform(ratio, 0, 0, ratio, 0, 0);
      c.clearRect(0, 0, width, width);
      const half = width / 2,
        big = 1 - now.tube * 0.4,
        mix = now.mix;
      const ax = now.tiltX + pointer.on * pointer.y * 0.28 + Math.sin(time * 0.21) * 0.05,
        ay = now.tiltY + pointer.on * pointer.x * 0.28 + Math.cos(time * 0.17) * 0.05;
      const cx = Math.cos(ax),
        sx = Math.sin(ax),
        cy = Math.cos(ay),
        sy = Math.sin(ay),
        near = (Math.abs(sx) + Math.abs(sy)) * 0.75 + now.tube * 0.5;
      const scale = (((half * now.size) / (1 + now.tube * 0.8)) * (3.4 - near)) / 3.4,
        paths = Array.from({ length: layers }, () => new Path2D());
      const hx = half + pointer.x * half,
        hy = half + pointer.y * half,
        reach = width * 0.13;
      const spot = (f, k, th) => {
        const p = f.turns * th + f.phase + time * f.rate * Math.sign(f.turns),
          tube = now.tube * now.wind * f.rad * (1 + 0.2 * Math.sin(3 * th + time * 0.5 + f.wave));
        let out = big + tube * Math.cos(p),
          z0 = tube * Math.sin(p);
        let turn = th;
        if (now.burst) {
          r.out = r.z = r.th = 0;
          r.tube = tube;
          r.cut = false;
          now.burst(th, p, k, time, r);
          if (r.cut) return null;
          out += r.out;
          z0 += r.z;
          turn += r.th;
        }
        const x0 = out * Math.cos(turn),
          y0 = out * Math.sin(turn),
          y1 = y0 * cx - z0 * sx,
          z1 = y0 * sx + z0 * cx,
          x1 = x0 * cy + z1 * sy,
          z2 = z1 * cy - x0 * sy,
          view = 3.4 / (3.4 - z2);
        let x = half + x1 * scale * view,
          y = half + y1 * scale * view;
        if (pointer.on > 0.01) {
          const dx = x - hx,
            dy = y - hy,
            push = pointer.on * 0.55 * Math.exp(-(dx * dx + dy * dy) / (2 * reach * reach));
          x += dx * push;
          y += dy * push;
        }
        return [x, y, z2];
      };
      const deep = now.tube + Math.abs(sx) * 0.6 + Math.abs(sy) * 0.6 + 0.02;
      strands.forEach((f, k) => {
        let old = null,
          was = -1;
        for (let i = 0; i <= now.points; i++) {
          const q = spot(f, k, -0.6 + (i / now.points) * TAU);
          if (!q) {
            old = null;
            was = -1;
            continue;
          }
          if (old) {
            const n = Math.max(0, Math.min(layers - 1, Math.floor(((q[2] / deep) * 0.5 + 0.5) * layers)));
            if (n !== was) {
              paths[n].moveTo(old[0], old[1]);
              was = n;
            }
            paths[n].lineTo(q[0], q[1]);
          }
          old = q;
        }
      });
      const rip = now.burst && now.burst.rip;
      if (rip)
        for (let s = 0; s < 44; s++) {
          const j = s % CRACKS,
            w = rip.width(j, time),
            life = (time * 0.32 + noise(s)) % 1;
          if (w < 0.06) continue;
          const th = rip.at(j, time) + (noise(s + 50) - 0.5) * 2 * w,
            far = big + (noise(s + 90) - 0.3) * (0.15 + life * 0.75),
            x = half + Math.cos(th) * far * cy * scale,
            y = half + Math.sin(th) * far * cx * scale,
            long = width * 0.04 * (1 - life),
            turn = th + s + life * 2;
          const path = paths[Math.round((layers - 1) * (1 - life))];
          path.moveTo(x, y);
          path.lineTo(x + Math.cos(turn) * long, y + Math.sin(turn) * long);
        }
      const lean = 0.35 + Math.sin(time * 0.13) * 0.35,
        gx = Math.cos(lean) * half * 0.8,
        gy = Math.sin(lean) * half * 0.8,
        tone = c.createLinearGradient(half - gx, half - gy, half + gx, half + gy);
      [0, 2, 1].forEach((s, i) =>
        tone.addColorStop(i / 2, 'rgb(' + tones.a[s].map((v, n) => Math.round(v + (tones.b[s][n] - v) * mix)).join() + ')'),
      );
      const thick = Math.max(0.75, Math.min(1.5, width / 420));
      c.globalCompositeOperation = ink.blend;
      c.strokeStyle = tone;
      c.lineCap = c.lineJoin = 'round';
      paths.forEach((path, i) => {
        c.globalAlpha = Math.min(1, [0.16, 0.26, 0.42, 0.6][i] * now.depth * ink.gain);
        c.lineWidth = (0.65 + 0.16 * i) * thick;
        c.stroke(path);
      });
      // Sparks run along the threads.
      c.strokeStyle = ink.dark ? '#fff' : tone;
      c.lineWidth = 2 * thick;
      for (let j = 0; j < 5; j++) {
        const k = (j * 13 + 4) % strands.length,
          f = strands[k],
          head = time * 0.55 * Math.sign(f.turns) + j * 1.3;
        for (let i = 0; i < 9; i++) {
          const a = spot(f, k, head - i * 0.035 * Math.sign(f.turns)),
            b = a && spot(f, k, head - (i + 1) * 0.035 * Math.sign(f.turns));
          if (!b) continue;
          c.globalAlpha = 0.85 * (1 - i / 9);
          c.beginPath();
          c.moveTo(a[0], a[1]);
          c.lineTo(b[0], b[1]);
          c.stroke();
        }
      }
      bloom(c, width, width);
      c.globalAlpha = 1;
      c.globalCompositeOperation = 'source-over';
    }
    const move = e => {
        const box = canvas.getBoundingClientRect();
        pointer.x = ((e.clientX - box.left) / box.width) * 2 - 1;
        pointer.y = ((e.clientY - box.top) / box.height) * 2 - 1;
        pointer.want = 1;
      },
      leave = () => {
        pointer.want = 0;
      };
    const area = canvas.parentElement;
    area.addEventListener('pointermove', move);
    area.addEventListener('pointerleave', leave);
    add({
      canvas,
      seen: false,
      fit() {
        width = canvas.clientWidth;
      },
      tick(step, rest) {
        if (!width) return;
        const to = want ? { ...base, ...want(state()) } : base,
          ease = rest ? 1 : 1 - Math.exp(-step * 3.2),
          aim = { a: ink.ring[to.a], b: ink.ring[to.b] };
        if (to.knit !== knit) {
          veil = rest ? 0 : Math.max(0, veil - step * 5);
          if (!veil) {
            knit = to.knit;
            strands.forEach((f, k) => {
              f.turns = knit[Math.floor(k / 6) % 6];
            });
          }
        } else veil = rest ? 1 : Math.min(1, veil + step * 5);
        if (rest) veil = 1;
        canvas.style.opacity = veil;
        time += step * now.speed;
        now.burst = to.burst;
        tones = tones || aim;
        tones = {
          a: tones.a.map((s, i) => s.map((v, n) => v + (aim.a[i][n] - v) * ease)),
          b: tones.b.map((s, i) => s.map((v, n) => v + (aim.b[i][n] - v) * ease)),
        };
        for (const k of ['mix', 'wind', 'tiltX', 'tiltY', 'speed', 'depth']) now[k] += (to[k] - now[k]) * ease;
        pointer.on = rest ? 0 : pointer.on + (pointer.want - pointer.on) * ease;
        draw();
      },
    });
  }

  // A small ring around a key or a record: the same weave, drawn once.
  function halo(color, size) {
    const id = color + size + ink.dark;
    if (sprites[id]) return sprites[id];
    const s = document.createElement('canvas'),
      n = size * 3,
      c = s.getContext('2d');
    s.width = s.height = n;
    c.strokeStyle = color;
    c.lineWidth = size / 34;
    c.lineCap = 'round';
    for (let k = 0; k < 20; k++) {
      const band = Math.floor(k / 5),
        w = [5, -5, 6, -4][band],
        ph = noise(band + 2) * TAU + (k % 5) * 0.2,
        rad = 0.04 + 0.035 * noise(k + 31);
      c.globalAlpha = 0.35 + 0.4 * noise(k + 7);
      c.beginPath();
      for (let i = 0; i <= 90; i++) {
        const th = (i / 90) * TAU,
          q = n * (0.37 + rad * Math.cos(w * th + ph));
        c.lineTo(n / 2 + q * Math.cos(th), n / 2 + q * Math.sin(th));
      }
      c.stroke();
    }
    bloom(c, n, n, ink.dark ? 0.3 : 0.7);
    return (sprites[id] = s);
  }

  // A scene: blocks stand in HTML, the canvas draws what moves between them. A change of key(state) starts it again.
  function scene(name, paint, key = () => 0, rest = 3.4) {
    const el = $('[data-scene=' + name + ']');
    if (!el) return;
    const canvas = el.querySelector('canvas.flow'),
      c = canvas.getContext('2d'),
      f = document.createElement('canvas').getContext('2d');
    let w = 0,
      h = 0,
      time = 3.4,
      was,
      boxes = {},
      paths = {};
    const g = {
      c,
      f,
      el,
      time: 0,
      dt: 0,
      late: [],
      box(n) {
        if (boxes[n]) return boxes[n];
        const a = canvas.getBoundingClientRect(),
          r = el.querySelector('[data-b=' + n + ']').getBoundingClientRect(),
          z = a.width / w || 1;
        return (boxes[n] = { x: (r.left - a.left) / z, y: (r.top - a.top) / z, w: r.width / z, h: r.height / z });
      },
      // A smooth path between the near sides of two blocks. bend keeps opposite directions apart.
      path(from, to, bend = 0) {
        const id = from + '>' + to + bend;
        if (paths[id]) return paths[id];
        const a = g.box(from),
          b = g.box(to),
          ax = a.x + a.w / 2,
          ay = a.y + a.h / 2,
          bx = b.x + b.w / 2,
          by = b.y + b.h / 2;
        const flat = Math.max(b.x - a.x - a.w, a.x - b.x - b.w) > Math.max(b.y - a.y - a.h, a.y - b.y - b.h),
          s = flat ? Math.sign(bx - ax) : Math.sign(by - ay),
          side = bend * s,
          near = v => Math.max(-1, Math.min(1, v / 60)) * Math.min(Math.abs(v), 26);
        const p = flat
            ? [
                [ax + (s * a.w) / 2, ay + near(side)],
                [bx - (s * b.w) / 2, by + near(side)],
              ]
            : [
                [ax - near(side), ay + (s * a.h) / 2],
                [bx - near(side), by - (s * b.h) / 2],
              ],
          half = (flat ? p[1][0] - p[0][0] : p[1][1] - p[0][1]) / 2;
        const q = flat
          ? [
              [p[0][0] + half, p[0][1] + side],
              [p[1][0] - half, p[1][1] + side],
            ]
          : [
              [p[0][0] - side, p[0][1] + half],
              [p[1][0] - side, p[1][1] - half],
            ];
        return (paths[id] = { p, at: t => cubic([p[0], q[0], q[1], p[1]], t) });
      },
      // A bundle of threads along a path. twist braids it, flat keeps its width up to the ends.
      line(path, color, live, { n = live ? 11 : 6, wide = live ? 8 : 5, steps = 26, twist = 0, flat = false, sparks = 3, power = 1 } = {}) {
        const t = g.time,
          pts = Array.from({ length: steps + 1 }, (_, i) => path.at(i / steps)),
          rows = [new Path2D(), new Path2D(), new Path2D()];
        let far = 0;
        const base = pts.map(([x, y], i) => {
          const a = pts[Math.max(0, i - 1)],
            b = pts[Math.min(steps, i + 1)],
            dx = b[0] - a[0],
            dy = b[1] - a[1],
            l = Math.hypot(dx, dy) || 1;
          if (i) far += Math.hypot(x - a[0], y - a[1]);
          return { x, y, nx: -dy / l, ny: dx / l, d: far };
        });
        const place = (i, j) => {
          const b = base[i],
            u = i / steps,
            lane = ((j + 0.5) / n) * 2 - 1,
            wave = noise(j + 5) * TAU,
            env = flat ? 1 : 0.5 + 0.5 * Math.sin(Math.PI * u);
          const off = twist
            ? wide * Math.sin((b.d / twist) * (j % 2 ? 1 : -1) + wave - t * 1.1)
            : env * wide * (lane * 0.8 + 0.45 * Math.sin(b.d / 46 + wave - t * 1.5));
          return [b.x + b.nx * off, b.y + b.ny * off];
        };
        for (let j = 0; j < n; j++) {
          const row = rows[j % 3];
          for (let i = 0; i <= steps; i++) row[i ? 'lineTo' : 'moveTo'](...place(i, j));
        }
        f.save();
        f.strokeStyle = color || ink['line-strong'];
        const dim = c.globalAlpha * power * (live ? 1 : 0.6) * ink.gain;
        rows.forEach((row, i) => {
          f.globalAlpha = Math.min(1, [0.24, 0.38, 0.56][i] * dim);
          f.lineWidth = [0.8, 1, 1.15][i];
          f.stroke(row);
        });
        if (live) {
          f.strokeStyle = ink.dark ? '#fff' : color;
          f.lineWidth = 2.4;
          for (let q = 0; q < sparks; q++) {
            const head = ((t * 0.42 + q / sparks) % 1) * (steps + 5);
            for (let i = 0; i < 5; i++) {
              const a = Math.floor(head) - i;
              if (a < 1 || a > steps) continue;
              f.globalAlpha = 0.85 * c.globalAlpha * (1 - i / 5);
              f.beginPath();
              f.moveTo(...place(a, (q * 4) % n));
              f.lineTo(...place(a - 1, (q * 4) % n));
              f.stroke();
            }
          }
        }
        f.restore();
      },
      dot(x, y, color, q = 6) {
        c.fillStyle = color;
        c.beginPath();
        c.arc(x, y, q, 0, TAU);
        c.fill();
      },
      halo(x, y, color, size = 46) {
        c.save();
        c.globalCompositeOperation = 'source-over';
        c.translate(x, y);
        c.rotate(g.time * 0.5);
        c.drawImage(halo(color, size), -size / 2, -size / 2, size, size);
        c.restore();
      },
      plate(x, y, q) {
        c.save();
        c.globalAlpha *= 0.92;
        g.dot(x, y, ink.bg, q);
        c.restore();
      },
      key(x, y, color, wrap) {
        if (wrap) {
          g.plate(x, y, 20);
          g.halo(x, y, wrap, 52);
        }
        c.save();
        c.translate(x, y);
        c.rotate(-0.7 + Math.sin(g.time * 2 + x / 60) * 0.25);
        c.strokeStyle = color;
        c.lineWidth = 3;
        c.lineCap = 'round';
        const shape = new Path2D();
        shape.arc(-5, 0, 5, 0, TAU);
        shape.moveTo(0, 0);
        shape.lineTo(12, 0);
        shape.moveTo(7, 0);
        shape.lineTo(7, 5);
        shape.moveTo(12, 0);
        shape.lineTo(12, 5);
        if (!wrap) {
          c.strokeStyle = ink.bg;
          c.lineWidth = 10;
          c.stroke(shape);
          c.strokeStyle = color;
          c.lineWidth = 3;
        }
        c.stroke(shape);
        c.restore();
      },
      record(x, y, wrap, core) {
        g.plate(x, y, 19);
        g.halo(x, y, wrap, 48);
        c.fillStyle = core;
        c.beginPath();
        c.roundRect(x - 6, y - 6, 12, 12, 3);
        c.fill();
      },
      chip(x, y, text) {
        c.font = '600 13px ui-monospace, Menlo, monospace';
        const n = c.measureText(text).width + 20;
        c.fillStyle = ink.plain;
        c.beginPath();
        c.roundRect(x - n / 2, y - 14, n, 28, 14);
        c.fill();
        c.fillStyle = ink['on-plain'];
        c.textAlign = 'center';
        c.textBaseline = 'middle';
        c.fillText(text, x, y + 0.5);
      },
      cross(x, y, color = ink.danger) {
        c.strokeStyle = color;
        c.lineWidth = 3.5;
        c.lineCap = 'round';
        c.beginPath();
        c.moveTo(x - 8, y - 8);
        c.lineTo(x + 8, y + 8);
        c.moveTo(x + 8, y - 8);
        c.lineTo(x - 8, y + 8);
        c.stroke();
      },
    };
    add({
      canvas,
      seen: false,
      watch: [...el.querySelectorAll('[data-b]')],
      fit() {
        w = canvas.clientWidth;
        h = canvas.clientHeight;
        boxes = {};
        paths = {};
      },
      tick(step, calm) {
        if (!w) return;
        const s = state(),
          k = key(s);
        if (was !== undefined && k !== was) time = 0;
        was = k;
        time += step;
        const ratio = Math.min(devicePixelRatio || 1, 2),
          W = Math.round(w * ratio),
          H = Math.round(h * ratio);
        if (canvas.width !== W || canvas.height !== H) {
          canvas.width = W;
          canvas.height = H;
        }
        if (f.canvas.width !== W || f.canvas.height !== H) {
          f.canvas.width = W;
          f.canvas.height = H;
        }
        for (const x of [c, f]) {
          x.setTransform(ratio, 0, 0, ratio, 0, 0);
          x.clearRect(0, 0, w, h);
        }
        f.globalCompositeOperation = ink.blend;
        f.lineCap = f.lineJoin = 'round';
        Object.assign(g, { time: calm ? Math.max(time, rest) : time, dt: step, calm, w, h, ink });
        paint(g, s);
        // Threads are drawn separately, glow and go under keys and records.
        bloom(f, w, h);
        c.save();
        c.globalAlpha = 1;
        c.globalCompositeOperation = 'destination-over';
        c.drawImage(f.canvas, 0, 0, w, h);
        c.restore();
      },
    });
  }
  palette();
  return {
    $,
    ring,
    scene,
    update() {
      palette();
      if (still() || !run) wake();
    },
  };
}

const HEX = ['3f 09 92 9f', '18 f3 6a 0d', '9e 27 d8 44', '71 e8 3c 06', 'e0 95 31 a7', '53 c8 0f 6b'],
  NAMES = ['anna@…', 'ivan@…', 'mira@…', 'oleg@…', 'lena@…', 'max@…'];
const STOP_AT = [
    [0.05, 1],
    [0.19, 0],
    [0.33, 1],
    [0.53, 2],
    [0.74, 0],
    [0.86, 1],
  ],
  END = [0.965, 1];
const LEGS = [
    [STOP_AT[0], STOP_AT[1], 0],
    [STOP_AT[1], STOP_AT[2], 1],
    [STOP_AT[2], [0.44, 2], 1],
    [[0.44, 2], STOP_AT[3], 1],
    [STOP_AT[3], [0.62, 2], 1],
    [[0.62, 2], STOP_AT[4], 1],
    [STOP_AT[4], STOP_AT[5], 0],
    [STOP_AT[5], END, 0],
    [STOP_AT[0], STOP_AT[2], 0],
  ],
  FROM = [0, 1, 2, 4, 6, 7];

function scenes(root, self) {
  const st = stage(root, () => self.state),
    { $, ring, scene } = st,
    set = o => self.setState(o);

  // First screen: every record has its own key, which flies to the KMS and comes back wrapped.
  ring($('[data-ring=core]'), { tiltX: -0.3, tiltY: 0.2, tube: 0.24, threads: 78, a: 'dusk' });
  let shown = -1,
    dir = '';
  scene(
    'hero',
    (g, s) => {
      const { ink } = g,
        back = s.read,
        rows = g.el.querySelectorAll('[data-b=store] code'),
        plain = g.el.querySelector('[data-b=app] code');
      if (dir !== back) {
        dir = back;
        shown = -1;
        if (!rows[0].textContent)
          rows.forEach((r, i) => {
            r.textContent = HEX[i] + ' …';
          });
        if (!plain.textContent) plain.textContent = PLAIN;
      }
      const give = back ? g.path('core', 'app') : g.path('app', 'core'),
        keep = back ? g.path('store', 'core') : g.path('core', 'store'),
        up = g.path('core', 'kms', 88),
        down = g.path('kms', 'core', 88);
      g.line(give, ink.text, true, { power: 0.7 });
      g.line(keep, ink.kek, true);
      (back
        ? [
            [up, ink.kek],
            [down, ink.dek],
          ]
        : [
            [up, ink.dek],
            [down, ink.kek],
          ]
      ).forEach(([p, color]) => g.line(p, color, true, { n: 9, wide: 6 }));
      const step = 1.05,
        first = Math.floor(g.time / step);
      for (let n = first; n > first - 7 && n >= 0; n--) {
        const age = g.time - n * step,
          name = NAMES[n % 6],
          leg = (p, a, l) => p.at(soft((age - a) / l));
        if (!back) {
          if (age < 1.3) g.chip(...leg(give, 0, 1.3), name);
          else if (age < 2.7) g.key(...leg(up, 1.3, 1.4), ink.dek);
          else if (age < 4.1) g.key(...leg(down, 2.7, 1.4), ink.dek, ink.kek);
          else if (age < 5.5) g.record(...leg(keep, 4.1, 1.4), ink.kek, ink['text-soft']);
          if (age > 5.5 && n > shown) {
            shown = n;
            rows[n % rows.length].textContent = HEX[n % 6] + ' …';
          }
          if (n === first) plain.textContent = NAMES[(n + 1) % 6].replace('…', 'example.com');
        } else {
          if (age < 1.4) g.record(...leg(keep, 0, 1.4), ink.kek, ink['text-soft']);
          else if (age < 2.8) g.key(...leg(up, 1.4, 1.4), ink.dek, ink.kek);
          else if (age < 4.2) g.key(...leg(down, 2.8, 1.4), ink.dek);
          else if (age < 5.5) g.chip(...leg(give, 4.2, 1.3), name);
          if (age > 5.5 && n > shown) {
            shown = n;
            plain.textContent = name.replace('…', 'example.com');
          }
        }
      }
    },
    s => s.read,
  );

  // One record: a thief reads the names and gets no further. For the service the KMS unwraps the key, and the key opens the address.
  const span = f => BYTES.reduce((a, b, n) => (b.f === f && a.push(n), a), []),
    FIELD = { route: span('route'), key: span('key'), data: span('data') };
  const pick = (list, n) => Array.from({ length: n }, (_, k) => list[Math.floor(((k + 0.5) * list.length) / n)]);
  let marks = [];
  scene(
    'bytes',
    (g, s) => {
      const { f, ink } = g,
        eye = g.box('eye'),
        kms = g.box('kms'),
        map = g.box('map'),
        cells = g.el.querySelectorAll('.map i'),
        cols = Math.round(map.w / (cells[0].offsetWidth + 1)),
        cw = (map.w + 1) / cols;
      const at = n => [map.x + ((n % cols) + 0.5) * cw, map.y + (Math.floor(n / cols) + 0.5) * cw],
        LOOP = 12,
        quiet = !!s.field,
        t = quiet ? 8 : g.calm ? (s.owner ? 6.2 : g.time) : g.time % LOOP,
        out = quiet ? 0.25 : 1 - soft((t - LOOP + 0.8) / 0.8),
        go = (from, long) => soft((t - from) / long);
      const mark = (n, v) => {
        if (marks[n] !== v || (cells[n].dataset.now || '') !== v) {
          marks[n] = v;
          if (v) cells[n].dataset.now = v;
          else delete cells[n].dataset.now;
        }
      };
      const fan = (...a) => spread(g, out, ...a);
      const near = ([x, y], n) => Array.from({ length: n }, (_, k) => [x + ((k / (n - 1)) * 2 - 1) * 8, y]),
        side = (x, y, n) => Array.from({ length: n }, (_, k) => [x, y + ((k / (n - 1)) * 2 - 1) * 7]);
      const foot = [eye.x + eye.w / 2, eye.y + eye.h],
        hand = [eye.x + eye.w, eye.y + eye.h / 2],
        door = [kms.x, kms.y + kms.h / 2],
        sole = [kms.x + kms.w / 2, kms.y + kms.h],
        bow = Math.min(26, eye.h * 0.3, (door[0] - hand[0]) * 0.2);
      if (!s.owner) {
        const a = go(0.2, 1.3),
          k = go(2.2, 1.3),
          d = go(4.2, 1.2),
          m = go(6, 1),
          fade = v => 1 - 0.55 * soft((t - v) / 0.8);
        fan(foot, pick(FIELD.route, 14).map(at), ink.danger, a, fade(2));
        fan(foot, pick(FIELD.key, 16).map(at), ink.danger, k, fade(4), true);
        fan(foot, pick(FIELD.data, 12).map(at), ink.danger, d, fade(6), true);
        const wall = [door[0] - (door[0] - hand[0]) * 0.3, door[1]];
        fan(hand, side(...wall, 9), ink.danger, m, 1, false, bow);
        if (m > 0.97) {
          g.c.globalAlpha = out;
          g.cross(...wall);
          g.c.globalAlpha = 1;
        }
        cells.forEach((c, n) => {
          const kind = BYTES[n].f;
          mark(
            n,
            quiet || out < 0.5
              ? ''
              : kind === 'route' && a > 0.9
                ? 'read'
                : (kind === 'key' && k > 0.95 && t < 4) || (kind === 'data' && d > 0.95 && t < 6)
                  ? 'hold'
                  : '',
          );
        });
        return;
      }
      const keyAt = [at(FIELD.key[Math.min(FIELD.key.length - 1, 1 + cols + Math.floor(cols * 0.6))])[0], map.y - 24],
        up = go(0.4, 1.5),
        back = go(2.3, 1.4),
        open = go(4, 1.1),
        gone = 1 - soft((t - 6.4) / 0.9);
      // The wrapped key rises from the record to the KMS. The open one comes to the service, spreads over the address and is erased.
      const rise = [keyAt, [keyAt[0], keyAt[1] - (keyAt[1] - sole[1]) * 0.6], [sole[0], sole[1] + (keyAt[1] - sole[1]) * 0.6], sole],
        pass = [door, [door[0] + (hand[0] - door[0]) * 0.4, door[1] + bow], [door[0] + (hand[0] - door[0]) * 0.6, hand[1] + bow], hand];
      fan(sole, pick(FIELD.key, 16).map(at), ink.kek, up > 0 ? 1 : 0, up * (1 - soft((t - 2.6) / 0.8)));
      fan(door, side(...hand, 9), ink.dek, back, gone, false, bow);
      fan(foot, pick(FIELD.data.slice(2), 16).map(at), ink.dek, open, gone);
      g.c.globalAlpha = out;
      if (up > 0 && up < 1) g.key(...cubic(rise, up), ink.dek, ink.kek);
      if (back > 0 && back < 1) g.key(...cubic(pass, back), ink.dek);
      g.c.globalAlpha = 1;
      cells.forEach((c, n) => {
        const { f: kind, i } = BYTES[n];
        mark(
          n,
          quiet
            ? ''
            : kind === 'key' && t > 0.4 && t < 2.3
              ? 'hold'
              : kind === 'data' && i > 1 && (t < 4.7 + i * 0.07 || out < 0.5)
                ? 'shut'
                : '',
        );
      });
    },
    s => s.owner + (s.field || ''),
    8,
  );

  // The path of a key: one line through three places. The braid around the line is the wrapping.
  let clock = 0,
    at = 0;
  scene('life', (g, s) => {
    const { c, ink } = g,
      lanes = ['l0', 'l1', 'l2'].map(g.box),
      tall = lanes[0].h > lanes[0].w;
    const xy = ([a, l]) => {
      const b = lanes[l];
      return tall ? [b.x + b.w / 2, b.y + a * b.h] : [b.x + a * b.w, b.y + b.h / 2];
    };
    const curve = ([a, b]) => {
      const p = xy(a),
        q = xy(b),
        m = tall ? (p[1] + q[1]) / 2 : (p[0] + q[0]) / 2;
      return a[1] === b[1] ? [p, p, q, q] : tall ? [p, [p[0], m], [q[0], m], q] : [p, [m, p[1]], [m, q[1]], q];
    };
    const chain = list => ({
      at: v => {
        const n = Math.min(list.length - 1, Math.floor(v * list.length));
        return cubic(curve(list[n]), v * list.length - n);
      },
    });
    // The purple core is the key, the blue braid around it is the wrapping.
    const shut = LEGS.slice(1, 6),
      key = { n: 7, wide: 3.5, flat: true };
    g.line(chain(shut), ink.dek, true, { ...key, steps: 130, sparks: 4 });
    g.line(chain(shut), ink.kek, true, { n: 12, wide: 12, twist: 15, steps: 210, sparks: 6 });
    [LEGS[0], LEGS[6], LEGS[7], LEGS[8]].forEach(l => g.line(chain([l]), ink.dek, true, { ...key, steps: 30 }));
    g.cross(...xy(END), ink.text);
    if (at !== s.stop) {
      at = s.stop;
      clock = 0;
    }
    if (g.calm || !s.walk) return;
    clock += g.dt;
    const STAY = 2.8,
      MOVE = 1.5;
    if (clock <= STAY) return;
    if (at === 5) {
      set({ walk: false });
      return;
    }
    const way = LEGS.slice(FROM[at], FROM[at + 1]),
      part = soft((clock - STAY) / MOVE) * way.length,
      n = Math.min(way.length - 1, Math.floor(part)),
      [x, y] = cubic(curve(way[n]), part - n),
      wrapped = LEGS[FROM[at]][2];
    c.globalAlpha = clamp((clock - STAY) * 6);
    g.plate(x, y, 24);
    g.key(x, y, ink.dek, wrapped ? ink.kek : null);
    c.globalAlpha = 1;
    if (clock > STAY + MOVE) {
      clock = 0;
      set({ stop: at + 1 });
    }
  });

  // Service, policy, key.
  scene('services', (g, s) => {
    const { ink, c } = g,
      routes = [
        ['s0', 'p0', 'k0', ink.kek],
        ['s1', 'p1', 'k1', ink.kek],
        ['s2', 'p0', 'k0', ink.kek],
        ['s2', 'p1', 'k1', ink.danger, true],
      ];
    routes.forEach(([a0, p0, k0, color, no], i) => {
      const live = !s.who || s.who === a0,
        a = g.path(a0, p0),
        b = g.path(p0, k0, i > 1 ? 34 : 0);
      c.globalAlpha = live ? 1 : 0.3;
      g.line(a, live && color, live);
      g.line(b, live && color, live);
      if (live) {
        const t = (g.time * 0.42 + i * 0.27) % 1.6;
        if (t < 0.6) g.dot(...a.at(soft(t / 0.6)), color, 7);
        else if (!no) {
          if (t < 1.4) g.key(...b.at(soft((t - 0.6) / 0.8)), ink.dek, color);
        } else {
          const u = Math.min(1, (t - 0.6) / 0.5);
          g.key(...b.at(soft(u) * 0.76), ink.dek, color);
          if (u === 1) g.cross(...b.at(0.76));
        }
      }
      c.globalAlpha = 1;
    });
  });

  // Records leave the database one by one and come back with a new wrapping or completely new.
  const order = Array.from({ length: 40 }, (_, i) => i).sort((a, b) => noise(a + 3) - noise(b + 3));
  scene(
    'recode',
    (g, s) => {
      const { ink } = g,
        cells = g.el.querySelectorAll('.grid i'),
        out = g.path('grid', 'job', 34),
        home = g.path('job', 'grid', 34),
        up = g.path('job', 'kms', 34),
        down = g.path('kms', 'job', 34);
      const tint = s.full ? ink['cipher-new'] : ink.dek;
      g.line(out, ink.kek, true);
      g.line(home, ink['kek-new'], true);
      g.line(up, tint, true, { n: 9 });
      g.line(down, ink['kek-new'], true, { n: 9 });
      const plot = g.box('grid'),
        gap = 10,
        side = (plot.w - gap * 7) / 8;
      const step = 0.55,
        now = g.time % (40 * step + 7),
        full = s.full,
        old = ink['text-soft'],
        fresh = full ? ink['cipher-new'] : old;
      let ready = 0;
      order.forEach((cell, n) => {
        const age = now - n * step,
          el = cells[cell],
          done = age >= 4.16,
          look = age < 0 ? '' : done ? 'done' : 'away';
        if (done) ready++;
        if (el.className !== look) el.className = look;
        {
          const x = plot.x + (cell % 8) * (side + gap) + side / 2,
            y = plot.y + Math.floor(cell / 8) * (side + gap) + side / 2,
            q = side * 0.15;
          g.c.globalAlpha = look === 'away' ? 0.18 : 1;
          g.halo(x, y, done ? ink['kek-new'] : ink.kek, side * 1.16);
          g.c.fillStyle = done ? fresh : old;
          g.c.beginPath();
          g.c.roundRect(x - q, y - q, q * 2, q * 2, 3);
          g.c.fill();
          g.c.globalAlpha = 1;
        }
        if (age < 0 || done) return;
        const leg = (p, a, l) => p.at(soft((age - a) / l)),
          open = full ? ink['cipher-new'] : ink.dek;
        if (age < 0.7) g.record(...leg(out, 0, 0.7), ink.kek, old);
        else if (age < 1.39) g.key(...leg(up, 0.7, 0.69), ink.dek, ink.kek);
        else if (age < 2.08) g.key(...leg(down, 1.39, 0.69), ink.dek);
        else if (age < 2.77) g.key(...leg(up, 2.08, 0.69), open);
        else if (age < 3.46) g.key(...leg(down, 2.77, 0.69), open, ink['kek-new']);
        else g.record(...leg(home, 3.46, 0.7), ink['kek-new'], fresh);
      });
      g.el.querySelector('[data-b=job] code').textContent = TEXT.progress(ready);
    },
    s => s.full,
    14,
  );

  // One record being re-encoded: old threads leave the cells, new ones weave into their place, and the number grows with them.
  const OLD = { key: 'kek', nonce: 'old', data: 'old', tag: 'old', commit: 'old' },
    KEYS = span('key'),
    REST = BYTES.reduce((a, b, n) => (OLD[b.f] === 'old' && a.push(n), a), []);
  const worn = [];
  scene(
    'weave',
    (g, s) => {
      const { ink } = g,
        sum = g.box('sum'),
        map = g.box('map'),
        cells = g.el.querySelectorAll('.map i'),
        cols = Math.round(map.w / (cells[0].offsetWidth + 1)),
        cw = (map.w + 1) / cols,
        t = g.calm ? 4.9 : g.time % 11;
      const at = n => [map.x + ((n % cols) + 0.5) * cw, map.y + (Math.floor(n / cols) + 0.5) * cw],
        beside = map.x > sum.x + sum.w,
        from = beside ? [sum.x + sum.w, sum.y + sum.h / 2] : [sum.x + sum.w / 2, sum.y + sum.h];
      const look = Array(cells.length).fill('');
      let ready = 0;
      const part = (list, threads, was, next, start) => {
        const ends = pick(list, threads).map(at),
          each = list.length / threads,
          land = j => start + j * 0.05 + 0.8,
          fade = 1 - soft((t - land(threads) - 0.7) / 0.9);
        spread(g, 1, from, ends, was, j => 1 - soft((t - 0.9 - j * 0.03) / 0.9), soft((t - 0.3) / 0.6), false, beside && 0.01);
        spread(g, 1, from, ends, next, j => soft((t - land(j) + 0.8) / 0.8), fade, false, beside && 0.01);
        list.forEach((n, i) => {
          const j = Math.floor(i / each),
            off = Math.abs(i - (j + 0.5) * each),
            fresh = t > land(j) + off * 0.07;
          if (t > 10.3 || t < 0.9 + j * 0.03 + off * 0.03) look[n] = OLD[BYTES[n].f] + (t > 0.3 && t < 10 ? ' thin' : '');
          else if (!fresh) look[n] = 'none';
          else {
            ready++;
            if (t < land(threads) + 1.1) look[n] = 'thin';
          }
        });
      };
      part(KEYS, 26, ink.kek, ink['kek-new'], 2.1);
      if (s.full) part(REST, 26, ink['text-soft'], ink['cipher-new'], 2.7);
      cells.forEach((c, n) => {
        if (worn[n] !== look[n] || (c.dataset.now || '') !== look[n]) {
          worn[n] = look[n];
          if (look[n]) c.dataset.now = look[n];
          else delete c.dataset.now;
        }
      });
      const count = g.el.querySelector('[data-count]');
      if (count.textContent !== String(ready)) count.textContent = ready;
    },
    s => s.full,
    4.9,
  );

  // Two layers. A closed ring bends under a strike and holds. One opened with a key parts like a gate and stays whole.
  // A broken one tears from the place of the strike. The same weave means the same cipher: such rings tear together.
  const calmLayer = () => ({ hit: 0, open: 0, rip: 0 }),
    raid = [0, 1].map(calmLayer),
    CHACHA = [8, -8, 8, -8, 8, -8];
  let aim = 0;
  const strike = (H, face) => {
      const late = j => (Math.abs(around((j / CRACKS) * TAU)) / Math.PI) * 1.2,
        width = (j, time) => (j ? crack(j, time) : Math.max(0.3, crack(0, time) * 0.7)) * soft(H.rip * 2.2 - late(j)),
        at = (j, time) => face() + (j / CRACKS) * TAU + (j ? Math.sin(time * 0.2 + j) * 0.12 : 0);
      const f = (th, p, k, time, r) => {
        const d = around(th - face()),
          a = Math.abs(d);
        if (H.open > 0.01) {
          if (a < 0.03) {
            r.cut = true;
            return;
          }
          r.th = Math.sign(d) * H.open * 0.4 * (1 - a / Math.PI);
          const q = 0.8 * H.open * bell(a, 0.3);
          r.out -= q * r.tube * Math.cos(p);
          r.z -= q * r.tube * Math.sin(p);
        }
        if (H.hit) r.out -= H.hit * (0.17 * bell(d, 0.24) - 0.07 * bell(a - 0.62, 0.2));
        if (H.rip > 0.01)
          for (let j = 0; j < CRACKS; j++) {
            const w = width(j, time);
            if (w < 0.01) continue;
            const e = Math.abs(around(th - at(j, time)));
            if (e < w * (0.7 + 0.6 * noise(k * 7 + j))) {
              r.cut = true;
              return;
            }
            const loose = Math.exp(-Math.max(0, e - w) * 8) * Math.min(1, w * 4);
            r.out += loose * 0.3 * Math.sin(k * 2.4 + time * 1.7);
            r.z += loose * 0.3 * Math.cos(k * 1.7 + time * 1.3);
          }
      };
      f.rip = { width, at };
      return f;
    },
    warp = raid.map(H => strike(H, () => aim));
  scene(
    'layers',
    (g, s) => {
      const { ink, f } = g,
        id = s.thief,
        L = LAYERS[id],
        shell = g.box('shell'),
        him = g.box('thief'),
        cx = shell.x + shell.w / 2,
        cy = shell.y + shell.h / 2,
        wide = him.x > shell.x + shell.w * 0.8;
      const t = g.calm ? 8 : g.time % 13,
        out = 1 - soft((t - 12.1) / 0.8),
        go = (from, long) => soft((t - from) / long) * out,
        keyed = L[0] === 'key',
        both = id === 'ab' || id === 'aes';
      aim = wide ? 0 : Math.PI / 2;
      const ux = wide ? 1 : 0,
        uy = 1 - ux,
        far = wide ? him.x - cx : him.y - cy,
        edge = shell.w * 0.445,
        deep = shell.w * 0.28,
        core = wide ? 88 : 30,
        at = r => [cx + ux * r, cy + uy * r];
      // Steps: reach the outer layer, pass it, reach the inner one, pass it too.
      const start = keyed ? 2 : 0.3,
        pass = !L[0] ? 99 : keyed ? 2.8 : 2.7,
        second = pass + (keyed ? 0.8 : 1.1),
        inner = id === 'ab' ? 4.8 : 99,
        last = id === 'ab' ? 5.6 : id === 'aes' ? second : 99,
        read = last + 0.8;
      // Strikes repeat while the layer holds.
      const beats = [
        [0, start + 0.7, keyed ? 0 : L[0] ? pass + 0.2 : 99],
        [1, second + 0.7, L[1] ? 0 : 99],
      ];
      let back = 0,
        wall = null;
      raid.forEach(r => {
        r.hit = 0;
      });
      beats.forEach(([n, from, to]) => {
        if (t < from || t > to) return;
        const x = (t - from) % 1.7;
        raid[n].hit = Math.exp(-3.2 * x) * Math.cos(9 * x) * out;
        back = 30 * soft((x - 0.4) / 0.7) * (1 - soft((x - 1.45) / 0.25));
        wall = [n, x];
      });
      raid[0].open = keyed ? go(pass, 0.8) : 0;
      raid[1].open = id === 'ab' ? go(inner, 0.8) : 0;
      raid[0].rip = L[0] === 'math' ? go(pass, 1.2) : 0;
      raid[1].rip = L[1] === 'math' ? go(pass, 1.2) : 0;
      const r =
          far +
          (edge - far) * go(start, 0.7) +
          (L[0] ? (id === 'aes' ? 0 : (deep - edge) * go(second, 0.7)) : 0) +
          (both ? (core - (id === 'aes' ? edge : deep)) * go(last, 0.8) : 0),
        tip = Math.min(far, r + back * out);
      // Each KMS holds its layer. The key stays at the KMS and leaves only when access is given away.
      ['ka', 'kb'].forEach((name, i) => {
        const b = g.box(name),
          color = i ? ink['kek-new'] : ink.kek,
          q = i ? 0.27 : 0.45,
          x0 = wide ? b.x + b.w : b.x + b.w / 2,
          y0 = wide ? b.y + b.h / 2 : b.y + b.h,
          a = wide ? Math.PI + (i ? -0.35 : 0.35) : -Math.PI / 2 + (i ? 0.35 : -0.35),
          x1 = cx + Math.cos(a) * shell.w * q,
          y1 = cy + Math.sin(a) * shell.w * q,
          link = { at: v => [x0 + (x1 - x0) * v, y0 + (y1 - y0) * v] };
        g.line(link, color, true, { sparks: 1 });
        g.key(...link.at(i && wide ? 0.2 : 0.45), color);
        if (L[i] !== 'key') return;
        const p = wide
          ? [
              [b.x + b.w / 2, i ? b.y + b.h : b.y],
              [b.x + b.w, i ? g.h + 40 : -40],
              [him.x, i ? g.h + 40 : -40],
              [him.x + him.w / 2, i ? him.y + him.h : him.y],
            ]
          : [
              [i ? b.x + b.w - 20 : b.x + 20, b.y + b.h],
              [i ? g.w - 13 : 13, cy],
              [i ? g.w - 13 : 13, cy],
              [i ? him.x + him.w - 40 : him.x + 40, him.y],
            ];
        const sent = go(0.3 + i * 0.25, 1.5),
          use = i ? go(second + 0.2, 1) : go(start, 0.7);
        if (sent < 0.01) return;
        g.line({ at: v => cubic(p, v * sent) }, ink.danger, true, { power: 0.45 + 0.55 * (1 - use) });
        if (sent < 1 && !use) g.key(...cubic(p, sent), ink.danger);
        if (use) {
          const mark = i ? deep : edge,
            [kx, ky] = at(far + (mark - far) * use);
          g.late.push(() => {
            g.c.globalAlpha = 1 - soft((t - read + 0.4) / 0.4);
            g.key(kx, ky, ink.danger);
            g.c.globalAlpha = 1;
          });
        }
      });
      if (far - tip > 3) g.line({ at: v => at(far + (tip - far) * v) }, ink.danger, true, { steps: 18 });
      // The layer holds: threads of the attack fray against it.
      if (wall) {
        const [n, x] = wall,
          [wx, wy] = at((n ? deep : edge) + 4 - raid[n].hit * shell.w * 0.05),
          power = (0.3 + 0.7 * Math.exp(-2.4 * x)) * out;
        f.save();
        f.strokeStyle = ink.danger;
        f.lineWidth = 1.1;
        for (let k = 0; k < 18; k++) {
          const v = ((k / 17) * 2 - 1) * 1.25,
            l = (16 + 30 * noise(k + 3)) * (0.5 + 0.7 * power),
            a = aim + v,
            bend = aim + v * 1.7;
          f.globalAlpha = Math.min(1, power * (0.45 + 0.5 * noise(k + 9)) * ink.gain);
          f.beginPath();
          f.moveTo(wx, wy);
          f.quadraticCurveTo(wx + Math.cos(a) * l * 0.6, wy + Math.sin(a) * l * 0.6, wx + Math.cos(bend) * l, wy + Math.sin(bend) * l);
          f.stroke();
        }
        f.restore();
        const holds = n ? !L[1] : !L[0];
        if (holds) {
          g.c.globalAlpha = out;
          g.cross(...at((n ? deep : edge) + 24));
          g.c.globalAlpha = 1;
        }
      }
      g.late.splice(0).forEach(draw => draw());
      // Data that has been read goes to the attacker.
      const text = g.el.querySelector('.rings p'),
        shut = both && (t < read - 0.2 || out < 0.5) ? 'shut' : '';
      if ((text.dataset.now || '') !== shut) {
        if (shut) text.dataset.now = shut;
        else delete text.dataset.now;
      }
      if (both && t > read)
        for (let k = 0; k < 2; k++) {
          const u = (t - read) / 2.6 - k * 0.5;
          if (u < 0) continue;
          const v = u % 1;
          g.c.globalAlpha = Math.min(1, v * 6) * out;
          g.chip(...at(core + 34 + (far - core) * v), 'anna@…');
          g.c.globalAlpha = 1;
        }
    },
    s => s.thief,
    8,
  );
  const pose = { tiltX: -0.2, tiltY: 0.15 },
    wear = i => s => {
      const L = LAYERS[s.thief][i],
        H = raid[i];
      return {
        burst: warp[i],
        mix: Math.max(H.open, soft(H.rip * 1.6)),
        b: L === 'math' ? 'break' : 'dek',
        depth: 1 - 0.15 * Math.max(H.open, H.rip),
        ...(i && s.thief === 'aes2' ? { knit: CHACHA } : {}),
      };
    };
  ring($('[data-ring=outer]'), { ...pose, tube: 0.15, threads: 48, points: 130 }, wear(0));
  ring($('[data-ring=inner]'), { ...pose, a: 'new', tube: 0.24, threads: 60, points: 150 }, wear(1));

  // The ball is a quantum computer. It gathers strength, strikes three protections in turn and takes what it has opened.
  const hit = { x: 0, y: 0, on: 0, want: 0 },
    sky = $('[data-scene=sky]'),
    pass = [0, 0, 0],
    siege = [0, 1, 2].map(calmLayer),
    recoil = [0, 0, 0],
    BEAT = 2.7,
    LOOP = 10.8;
  let since = 0,
    mode = null;
  sky.addEventListener('pointermove', e => {
    const r = sky.querySelector('canvas.flow').getBoundingClientRect();
    hit.x = e.clientX - r.left;
    hit.y = e.clientY - r.top;
    hit.want = 1;
  });
  sky.addEventListener('pointerleave', () => {
    hit.want = 0;
  });
  const fibers = Array.from({ length: 216 }, (_, k) => {
    // Threads go in bands of nine: a band shares an orbit, a thread is slightly shifted.
    const kind = k < 63 ? 0 : k < 135 ? 1 : 2,
      band = kind === 2 ? 40 + (k % 6) : Math.floor(k / 9),
      one = i => noise(k * 13 + i * 7.3),
      n = i => noise(band * 17 + i * 5.1),
      near = (i, v) => n(i) + (one(i) - 0.5) * v;
    return {
      kind,
      j: k % 3,
      lane: kind ? one(1) * 2 - 1 : clamp(near(1, 0.3)) * 2 - 1,
      far: near(2, 0.3),
      a0: near(3, 0.12) * TAU,
      tilt: 0.2 + near(4, 0.16) * 1.3,
      roll: near(5, 0.05) * TAU,
      r: 0.5 + 0.5 * Math.sqrt(clamp(near(6, 0.34))),
      turn: 0.6 + n(7) * 0.7,
      way: band % 4 ? 1 : -1,
      wave: near(8, 0.1) * TAU,
    };
  });
  scene('sky', (g, s) => {
    const { f: c, ink, w, h } = g,
      t = g.time,
      goal = [0, 1, 2].map(j => g.box('t' + j)),
      tall = goal[0].y > 200;
    hit.on += (hit.want - hit.on) * Math.min(1, g.dt * 5);
    if (g.calm) hit.on = 0;
    if (mode !== s.hybrid) {
      mode = s.hybrid;
      since = t;
    }
    const T = g.calm ? 6.35 : (t - since) % LOOP,
      out = 1 - soft((T - LOOP + 0.8) / 0.7),
      HIT = [0.9, 1.8, 2.7];
    let force = 0;
    // A strike: a clot flies for 0.8 s, the protection bends, the bundle bounces off. Ordinary TLS tears at the first strike.
    const blow = [0, 1, 2].map(j => {
      const breaks = j === 2 && !s.hybrid,
        x = T - HIT[j],
        age = x < 0 ? -1 : breaks ? x : x % BEAT,
        left = x < 0 ? -x : breaks ? 9 : BEAT - age,
        H = siege[j];
      const ring = age < 0 ? 0 : Math.exp(-3 * age) * Math.cos(8 * age);
      H.hit = g.calm && !breaks ? 0.6 : breaks ? 0 : ring;
      H.rip = breaks ? soft(x / 1.1) * out : 0;
      pass[j] = H.rip;
      recoil[j] = breaks || age < 0 || g.calm ? 0 : soft((age - 0.35) / 0.6) * (1 - soft((age - BEAT + 0.75) / 0.6));
      force += 0.05 * soft(1 - Math.abs(left - 0.8) / 0.5) * -1 + 0.05 * bell(left - 0.35, 0.18);
      return { breaks, age, left, y: 0 };
    });
    const prize = s.hybrid ? 0 : soft((T - 4.3) / 2.6),
      won = s.hybrid ? 0 : bell(T - 6.9, 0.25);
    const R = tall ? Math.min(w * 0.33, 138) : Math.min(h * 0.4, goal[0].x * 0.27),
      cx = tall ? w / 2 : goal[0].x * 0.52,
      cy = tall ? 172 : h * 0.47,
      breathe0 = 1 + 0.03 * Math.sin(t * 0.9);
    const [blue, amber, pale] = ink.ring.dusk,
      red = ink.ring.break[0],
      cold = ink.ring.kek[0],
      mix = (a, b, v) => a.map((x, i) => Math.round(x + (b[i] - x) * v));
    const breathe = breathe0 + force + won * 0.07;
    // A point of a thread: smooth curves in and out, an orbit in the middle.
    const spot = (f, u) => {
      const a = f.a0 + f.way * (u * f.turn * TAU + t * 0.32),
        roll = f.roll + t * 0.06,
        q = R * f.r * breathe * (1 + 0.07 * Math.sin(3 * a + t * 0.7 + f.wave));
      const X = Math.cos(a) * q,
        Y = Math.sin(a) * q * Math.cos(f.tilt),
        z = Math.sin(a) * Math.sin(f.tilt);
      let x = cx + X * Math.cos(roll) - Y * Math.sin(roll),
        y = cy + X * Math.sin(roll) + Y * Math.cos(roll);
      if (f.kind === 0) {
        const v = soft((u - 0.38) / 0.42),
          fx = -20 + (cx + 20) * u * 1.25,
          neck = 1 - 0.55 * soft(u * 2);
        const fy = cy + f.lane * R * 1.15 * neck + Math.sin(u * 5 - t * 0.8 + f.lane * 1.8) * R * 0.34 * (1 - u * 0.6);
        x = fx + (x - fx) * v;
        y = fy + (y - fy) * v;
      } else if (f.kind === 2) {
        const b = goal[f.j],
          open = pass[f.j],
          end = b.x - 4 - (1 - open) * 20 - recoil[f.j] * (tall ? 4 : 34),
          ty = b.y + (tall ? 44 : b.h / 2 - (f.j === 2 ? 28 : 0)),
          v = soft((u - 0.22) / 0.3),
          e = clamp((u - 0.3) / 0.7);
        const p = tall
          ? [
              [cx, cy + R * 0.7],
              [cx - R, cy + R * 1.5],
              [6 + f.j * 5, cy + R * 1.2],
              [6 + f.j * 5, ty - 30],
            ]
          : [
              [cx + R * 0.55, cy],
              [cx + R * 1.5, cy + (ty - cy) * 0.15],
              [end - (end - cx) * 0.3, ty],
              [end, ty],
            ];
        let [fx, fy] = tall
          ? e < 0.86
            ? cubic(p, e / 0.86)
            : [p[3][0] + (end - p[3][0]) * soft((e - 0.86) / 0.14), ty - 30 + 30 * Math.sin((((e - 0.86) / 0.14) * Math.PI) / 2)]
          : cubic(p, e);
        fy += f.lane * (3.2 + 16 * (1 - e) ** 2) + Math.sin(e * 9 - t * 1.6 + f.wave) * 4 * (1 - e);
        const burst = soft((e - 0.95) / 0.05) * (1 - open) * (0.35 + 0.95 * Math.abs(siege[f.j].hit));
        fy += f.lane * burst * 26;
        fx -= Math.abs(f.lane) ** 2 * burst * 16;
        x += (fx - x) * v;
        y += (fy - y) * v;
      }
      if (hit.on > 0.01) {
        const dx = x - hit.x,
          dy = y - hit.y,
          push = hit.on * 0.7 * Math.exp(-(dx * dx + dy * dy) / (2 * 62 * 62));
        x += dx * push;
        y += dy * push;
      }
      return [x, y, z];
    };
    const runs = new Map(),
      steps = tall ? 44 : 60;
    fibers.forEach(f => {
      let id = '',
        path,
        px,
        py;
      for (let i = 0; i <= steps; i++) {
        const u = i / steps,
          [x, y, z] = spot(f, u),
          late = f.kind === 2 ? clamp((u - 0.25) / 0.35) : 0,
          near = z > 0.15 ? 2 : z > -0.4 ? 1 : 0;
        const shade = Math.round(clamp(0.5 + (x - cx) / (R * 2.4) + (f.far - 0.5) * 0.7) * 5),
          fade = f.kind === 0 ? Math.min(3, Math.floor(u * 9)) : 3,
          next = shade + '|' + near + '|' + fade + '|' + (late > 0 ? f.j + ':' + Math.round(late * 4) : '');
        if (next !== id) {
          id = next;
          path = runs.get(id);
          if (!path) runs.set(id, (path = new Path2D()));
          path.moveTo(i ? px : x, i ? py : y);
        }
        path.lineTo(x, y);
        px = x;
        py = y;
      }
    });
    runs.forEach((path, id) => {
      const [shade, near, fade, late] = id.split('|'),
        v = shade / 5;
      let rgb = v < 0.55 ? mix(blue, pale, v * 0.9) : mix(pale, amber, (v - 0.55) / 0.45);
      if (late) {
        const [j, k] = late.split(':');
        rgb = mix(rgb, red, k / 4);
      }
      c.strokeStyle = 'rgb(' + rgb.join() + ')';
      c.globalAlpha = Math.min(1, [0.13, 0.24, 0.42][near] * [0.25, 0.5, 0.8, 1][fade] * (late ? 1.25 : 1) * ink.gain);
      c.lineWidth = [0.7, 0.9, 1.15][near];
      c.stroke(path);
    });
    // The shield bends and holds, the clot flies along the bundle, a cross marks where it was stopped.
    goal.forEach((b, j) => {
      const y = b.y + (tall ? 44 : b.h / 2 - (j === 2 ? 28 : 0)),
        B = blow[j],
        H = siege[j],
        push = H.hit * 9;
      c.strokeStyle = 'rgb(' + cold.join() + ')';
      c.lineWidth = 2.5 + 2 * Math.abs(H.hit);
      c.globalAlpha = 1 - soft(H.rip * 3);
      c.beginPath();
      for (let n = -8; n <= 8; n++) {
        const a = (n / 8) * 0.62;
        c.lineTo(b.x + 34 - 48 * Math.cos(a) + push * bell(a, 0.26), y + 48 * Math.sin(a));
      }
      c.stroke();
      if (B.left < 0.8 || (B.breaks && B.age > 0)) {
        const lane = B.breaks && B.age > 0 ? (t * 0.45) % 1 : 1 - B.left / 0.8;
        c.strokeStyle = ink.dark ? '#fff' : 'rgb(' + red.join() + ')';
        for (let q = 0; q < 6; q++) {
          const lead = { ...fibers[135 + j + q * 3], lane: (q - 2.5) * 0.3 },
            at = 0.3 + 0.7 * lane;
          c.lineWidth = 2.6;
          for (let n = 0; n < 9; n++) {
            const u = at - n * 0.013;
            if (u < 0.3) break;
            c.globalAlpha = 0.9 * (1 - n / 9);
            c.beginPath();
            c.moveTo(...spot(lead, u).slice(0, 2));
            c.lineTo(...spot(lead, u - 0.013).slice(0, 2));
            c.stroke();
          }
        }
      }
      const stop = B.breaks ? 0 : g.calm ? 1 : B.age < 0 ? 0 : soft(B.age / 0.12) * (1 - soft((B.age - 1.5) / 0.5)) * out;
      if (stop > 0.01) {
        g.c.globalAlpha = stop;
        if (tall) g.plate(b.x - 26, y, 15);
        g.cross(b.x - (tall ? 26 : 50), y);
        g.c.globalAlpha = 1;
      }
    });
    // The loot: the data key from the opened TLS goes into the ball and stays there.
    if (prize > 0) {
      const lead = { ...fibers[137], lane: 0 },
        u = Math.max(0.5, 1 - prize * 0.75),
        [x, y] = spot(lead, u),
        v = soft((prize - 0.55) / 0.45),
        big = 1 + v;
      g.c.save();
      g.c.globalAlpha = Math.min(1, prize * 12) * out;
      g.c.translate(x + (cx - x) * v, y + (cy - y) * v);
      g.c.scale(big, big);
      g.key(0, 0, ink.danger);
      g.c.restore();
    }
  });
  const small = { size: 0.76, threads: 30, points: 110, knit: [5, -5, 4, -4, 6, -6], b: 'break' },
    face = () => Math.PI,
    hits = siege.map(H => strike(H, face));
  [
    ['data', 0.2],
    ['wrap', -0.2],
    ['tls', 0.1],
  ].forEach(([name, tiltY], j) =>
    ring($('[data-ring=' + name + ']'), { ...small, tiltX: -0.35, tiltY }, s => ({
      burst: hits[j],
      mix: soft(siege[j].rip * 1.6),
      ...(j === 2 && s.hybrid ? { knit: CHACHA } : {}),
    })),
  );
  ring($('[data-ring=end]'), { a: 'dusk', tube: 0.18, threads: 90, points: 160, speed: 0.7 });

  // Recorded traffic: what the one who saved it gets.
  scene('wire', (g, s) => {
    const { c, ink } = g,
      link = g.path('svc', 'kms'),
      rest = g.path('svc', 'store'),
      safe = s.hybrid,
      color = safe ? ink.kek : ink.danger;
    g.line(rest, ink.kek, true);
    g.record(...rest.at(soft((g.time * 0.35) % 1)), ink.kek, ink['text-soft']);
    const [from, to] = link.p,
      many = Math.hypot(to[0] - from[0], to[1] - from[1]) > 110 ? 2 : 1;
    for (let i = 0; i < many; i++) g.key(...link.at((g.time * 0.35 + i / many) % 1), ink.dek);
    if (safe) g.line(link, color, true, { n: 14, wide: 20, twist: 17, steps: 60, sparks: 5 });
    else g.line(link, color, true, { n: 14, wide: 15, flat: true, steps: 40, sparks: 5 });
    const m = link.at(0.5),
      t = g.box('tap'),
      beside = t.x + t.w < m[0],
      curve = beside
        ? [
            [m[0], m[1] - 46],
            [m[0], m[1]],
            [m[0] - 12, m[1]],
            [t.x + t.w, m[1]],
          ]
        : [
            [m[0] - 46, m[1]],
            [m[0], m[1]],
            [m[0], m[1] + 12],
            [m[0], t.y],
          ],
      drop = { at: v => cubic(curve, v) };
    g.line(drop, color, true);
    const go = (g.time * 0.35) % 1,
      [x, y] = drop.at(0.66 + go * 0.34);
    g.c.globalAlpha = Math.min(1, go * 6);
    if (safe) {
      g.plate(x, y, 18);
      g.halo(x, y, ink.kek, 44);
    } else g.key(x, y, ink.danger);
    g.c.globalAlpha = 1;
  });
  scene('swap', (g, s) => {
    ['a', 'b'].forEach(k => {
      const p = g.path('k', k),
        on = (k === 'b') === s.bao,
        color = k === 'a' ? g.ink.kek : g.ink['kek-new'];
      g.line(p, on && color, on);
      if (on) for (let i = 0; i < 2; i++) g.key(...p.at((g.time * 0.4 + i / 2) % 1), g.ink.dek, color);
    });
  });
  return st;
}
