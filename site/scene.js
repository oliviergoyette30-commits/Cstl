/* Amthego — scroll-driven journey, drawn live in a canvas (no video to download).
   Aurora collision -> fusion -> light tunnel guarded by Amthego shields -> the path.
   Sharp at any resolution, ~10 KB, paused when off screen, still frame if the
   visitor asks for reduced motion. */
(() => {
  'use strict';
  const root = document.documentElement;
  root.classList.remove('no-js');
  root.classList.add('js');

  const journey = document.querySelector('.journey');
  if (!journey) return;
  const canvas = journey.querySelector('canvas');
  const ctx = canvas.getContext('2d');
  if (!ctx) return;
  const caps = Array.from(journey.querySelectorAll('[data-from]'));
  const bar = journey.querySelector('.progress i');
  const word = (journey.getAttribute('data-word') || 'AMTHEGO').toUpperCase();
  const reduce = window.matchMedia('(prefers-reduced-motion: reduce)');

  // Small offscreen layer for glows: drawn at 1/4 size, scaled up = soft blur for free.
  const glow = document.createElement('canvas');
  const g = glow.getContext('2d');
  const starLayer = document.createElement('canvas');
  const s = starLayer.getContext('2d');

  let W = 0, H = 0, DPR = 1, GW = 0, GH = 0;
  let p = 0, target = 0, time = 0, last = 0, raf = 0, onScreen = true, dirty = true;

  const clamp = (x, a, b) => (x < a ? a : x > b ? b : x);
  const lerp = (a, b, t) => a + (b - a) * t;
  const ss = (a, b, x) => { const t = clamp((x - a) / (b - a), 0, 1); return t * t * (3 - 2 * t); };

  // Deterministic pseudo-random, so every visitor sees the same sky.
  let seed = 7;
  const rnd = () => ((seed = (seed * 16807) % 2147483647) - 1) / 2147483646;

  function resize() {
    const w = canvas.clientWidth, h = canvas.clientHeight;
    if (!w || !h) return;
    const area = w * h;
    DPR = Math.min(window.devicePixelRatio || 1, area > 1.6e6 ? 1.5 : 2);
    W = Math.round(w * DPR); H = Math.round(h * DPR);
    canvas.width = W; canvas.height = H;
    GW = Math.max(64, Math.round(W / 4)); GH = Math.max(64, Math.round(H / 4));
    glow.width = GW; glow.height = GH;
    starLayer.width = W; starLayer.height = H;
    seed = 7;
    s.fillStyle = '#02030a'; s.fillRect(0, 0, W, H);
    const neb = s.createRadialGradient(W * 0.7, H * 0.3, 0, W * 0.7, H * 0.3, Math.max(W, H) * 0.7);
    neb.addColorStop(0, 'rgba(60,30,110,0.35)'); neb.addColorStop(1, 'rgba(0,0,0,0)');
    s.fillStyle = neb; s.fillRect(0, 0, W, H);
    const n = Math.round(area / 2600);
    for (let i = 0; i < n; i++) {
      const r = rnd() * rnd() * 1.6 * DPR + 0.3;
      s.globalAlpha = 0.25 + rnd() * 0.75;
      s.fillStyle = rnd() > 0.85 ? '#bfe9ff' : rnd() > 0.9 ? '#ffd9f2' : '#ffffff';
      s.beginPath(); s.arc(rnd() * W, rnd() * H, r, 0, 6.2832); s.fill();
    }
    s.globalAlpha = 1;
    dirty = true;
  }

  // ---- Shapes ---------------------------------------------------------------
  function shieldPath(c, x, y, r) {
    c.beginPath();
    c.moveTo(x, y - r);
    c.lineTo(x + r * 0.82, y - r * 0.62);
    c.lineTo(x + r * 0.82, y + r * 0.05);
    c.quadraticCurveTo(x + r * 0.78, y + r * 0.72, x, y + r);
    c.quadraticCurveTo(x - r * 0.78, y + r * 0.72, x - r * 0.82, y + r * 0.05);
    c.lineTo(x - r * 0.82, y - r * 0.62);
    c.closePath();
  }
  function check(c, x, y, r) {
    c.beginPath();
    c.moveTo(x - r * 0.36, y + r * 0.02);
    c.lineTo(x - r * 0.08, y + r * 0.3);
    c.lineTo(x + r * 0.4, y - r * 0.26);
  }

  // ---- Layers ---------------------------------------------------------------
  function aurora(c, cw, ch, a, fuse, t, fine) {
    // two curtains, from opposite corners, meeting in the middle
    const cx = cw / 2, cy = ch / 2;
    const ribbons = [
      { from: [-0.25 * cw, 0.2 * ch], to: [lerp(0.08 * cw, cx, a), lerp(0.32 * ch, cy, a)], col: [70, 255, 170], col2: [40, 200, 255], dir: 1 },
      { from: [1.25 * cw, 0.8 * ch], to: [lerp(0.92 * cw, cx, a), lerp(0.68 * ch, cy, a)], col: [190, 90, 255], col2: [255, 90, 200], dir: -1 },
    ];
    const fade = 1 - ss(0.3, 0.45, fuse);
    if (fade <= 0) return;
    c.globalCompositeOperation = 'lighter';
    const segs = fine ? Math.min(420, Math.round(cw / (3 * DPR))) : Math.max(90, cw);
    for (const rb of ribbons) {
      for (let i = 0; i <= segs; i++) {
        const k = i / segs;
        const x = lerp(rb.from[0], rb.to[0], k);
        const yb = lerp(rb.from[1], rb.to[1], k);
        const wav = Math.sin(k * 9 + t * 0.9 * rb.dir) * ch * 0.04 + Math.sin(k * 23 - t * 1.7) * ch * 0.012;
        const y = yb + wav;
        const hgt = ch * (0.16 + 0.1 * Math.sin(k * 5 + t * 0.6)) * (0.5 + 0.5 * k);
        const bright = (0.18 + 0.5 * k * k) * fade * (fine ? 0.45 : 1) * (1 - ss(0.86, 1, k) * 0.85);
        const col = k > 0.6 ? rb.col2 : rb.col;
        c.lineWidth = fine ? 1.1 * DPR : Math.max(1, cw / segs * 1.4);
        for (let L = 0; L < 3; L++) {
          c.strokeStyle = `rgba(${col[0]},${col[1]},${col[2]},${bright * (0.55 - L * 0.16)})`;
          c.beginPath();
          c.moveTo(x, y + hgt * 0.15 * rb.dir);
          c.lineTo(x, y - hgt * (0.45 + L * 0.35) * rb.dir);
          c.stroke();
        }
      }
    }
    c.globalCompositeOperation = 'source-over';
  }

  function fusion(c, cw, ch, f, out) {
    if (f <= 0 || out >= 1) return;
    const cx = cw / 2, cy = ch / 2;
    const R = lerp(2, Math.hypot(cw, ch) * 0.55, f) * (1 - out * 0.85);
    const k = 1 - out;
    c.globalCompositeOperation = 'lighter';
    const gr = c.createRadialGradient(cx, cy, 0, cx, cy, R);
    gr.addColorStop(0, `rgba(255,255,255,${0.95 * k})`);
    gr.addColorStop(0.18, `rgba(170,250,255,${0.75 * k})`);
    gr.addColorStop(0.45, `rgba(120,90,255,${0.35 * k})`);
    gr.addColorStop(1, 'rgba(0,0,0,0)');
    c.fillStyle = gr;
    c.fillRect(cx - R, cy - R, R * 2, R * 2);
    c.globalCompositeOperation = 'source-over';
  }

  const RING_COLORS = [[90, 240, 255], [170, 110, 255], [80, 255, 180], [255, 120, 220]];

  function tunnel(c, cw, ch, vis, travel, t, sideBlock) {
    if (vis <= 0) return;
    const cx = cw / 2, cy = ch / 2;
    const R0 = Math.min(cw, ch) * 0.42;
    const DEPTH = 7, N = 34;
    c.globalCompositeOperation = 'lighter';
    // streaks along the walls
    const NS = 64;
    for (let i = 0; i < NS; i++) {
      const ang = (i / NS) * 6.2832 + Math.sin(i * 12.9) * 0.05;
      const zz = (((i * 0.37 + travel * 1.6) % 1) + 1) % 1;
      const z1 = lerp(DEPTH, 0.25, zz), z2 = Math.max(0.18, z1 - 0.9);
      const r1 = R0 / z1, r2 = R0 / z2;
      const col = RING_COLORS[i % 4];
      c.strokeStyle = `rgba(${col[0]},${col[1]},${col[2]},${0.5 * vis * zz})`;
      c.lineWidth = Math.max(1, 2.2 * zz * DPR);
      c.beginPath();
      c.moveTo(cx + Math.cos(ang) * r1, cy + Math.sin(ang) * r1);
      c.lineTo(cx + Math.cos(ang) * r2, cy + Math.sin(ang) * r2);
      c.stroke();
    }
    // rings
    for (let i = 0; i < N; i++) {
      let z = ((i / N) * DEPTH - travel * DEPTH) % DEPTH;
      if (z < 0) z += DEPTH;
      z += 0.22;
      const r = R0 / z;
      if (r > Math.hypot(cw, ch)) continue;
      const near = clamp(1 - z / DEPTH, 0, 1);
      const col = RING_COLORS[i % 4];
      c.strokeStyle = `rgba(${col[0]},${col[1]},${col[2]},${(0.12 + 0.55 * near) * vis})`;
      c.lineWidth = Math.max(1, 3 * near * DPR);
      c.beginPath();
      c.ellipse(cx, cy, r, r * 0.96, Math.sin(t * 0.3 + i) * 0.05, 0, 6.2832);
      c.stroke();
    }
    c.globalCompositeOperation = 'source-over';
    // far light at the end of the tunnel
    const fl = c.createRadialGradient(cx, cy, 0, cx, cy, R0 * 0.5);
    fl.addColorStop(0, `rgba(255,255,255,${0.9 * vis})`);
    fl.addColorStop(0.3, `rgba(150,240,255,${0.35 * vis})`);
    fl.addColorStop(1, 'rgba(0,0,0,0)');
    c.globalCompositeOperation = 'lighter';
    c.fillStyle = fl; c.fillRect(cx - R0, cy - R0, R0 * 2, R0 * 2);
    c.globalCompositeOperation = 'source-over';

    // the branch the AI may not take: a side portal held shut in red
    if (sideBlock > 0 && sideBlock < 1) {
      const z = lerp(3.2, 0.8, sideBlock);
      const ang = 2.45;
      const rr = (R0 / z) * 0.72;
      const bx = cx + Math.cos(ang) * rr * 1.05, by = cy + Math.sin(ang) * rr * 1.05;
      const br = (R0 / z) * 0.34;
      const a = Math.sin(sideBlock * Math.PI) * vis;
      c.globalCompositeOperation = 'lighter';
      const rg = c.createRadialGradient(bx, by, 0, bx, by, br * 1.8);
      rg.addColorStop(0, `rgba(255,40,60,${0.45 * a})`); rg.addColorStop(1, 'rgba(0,0,0,0)');
      c.fillStyle = rg; c.fillRect(bx - br * 2, by - br * 2, br * 4, br * 4);
      c.globalCompositeOperation = 'source-over';
      c.strokeStyle = `rgba(255,70,80,${0.95 * a})`;
      c.lineWidth = Math.max(1.5, br * 0.09);
      c.beginPath(); c.arc(bx, by, br, 0, 6.2832); c.stroke();
      c.beginPath();
      c.moveTo(bx - br * 0.5, by - br * 0.5); c.lineTo(bx + br * 0.5, by + br * 0.5);
      c.moveTo(bx + br * 0.5, by - br * 0.5); c.lineTo(bx - br * 0.5, by + br * 0.5);
      c.stroke();
    }
  }

  // Amthego gates: shields coming toward the AI, scanning it, then opening.
  function gates(c, cw, ch, vis, travel, t) {
    if (vis <= 0) return;
    const cx = cw / 2, cy = ch / 2;
    const R0 = Math.min(cw, ch) * 0.42;
    const DEPTH = 7, NG = 4;
    for (let i = 0; i < NG; i++) {
      let z = ((i / NG) * DEPTH - travel * DEPTH * 0.999) % DEPTH;
      if (z < 0) z += DEPTH;
      z += 0.4;
      const r = (R0 / z) * 0.62;
      const near = clamp(1 - z / DEPTH, 0, 1);
      const open = ss(1.3, 0.75, z);          // splits as it reaches the AI
      const scan = ss(2.4, 1.5, z) * (1 - open);
      const a = vis * near * (1 - ss(0.75, 0.45, z));
      if (a <= 0.01) continue;
      const split = open * r * 1.4;
      for (const side of [-1, 1]) {
        c.save();
        c.beginPath();
        c.rect(side < 0 ? 0 : cx, 0, side < 0 ? cx : cw - cx, ch);
        c.clip();
        c.translate(side * split, 0);
        c.globalCompositeOperation = 'lighter';
        c.lineWidth = Math.max(1.5, r * 0.05);
        c.strokeStyle = `rgba(90,255,190,${0.9 * a})`;
        shieldPath(c, cx, cy, r); c.stroke();
        c.fillStyle = `rgba(40,200,150,${0.08 * a})`;
        c.fill();
        c.lineWidth = Math.max(1.5, r * 0.07);
        c.strokeStyle = `rgba(230,255,245,${(0.6 + 0.4 * scan) * a})`;
        c.lineCap = 'round'; c.lineJoin = 'round';
        check(c, cx, cy, r); c.stroke();
        c.globalCompositeOperation = 'source-over';
        c.restore();
      }
      if (scan > 0) {
        // the verification beam sweeping across the AI
        const sy = cy + Math.sin(t * 6 + i) * r * 0.6;
        c.globalCompositeOperation = 'lighter';
        c.fillStyle = `rgba(110,255,200,${0.35 * scan * vis})`;
        c.fillRect(cx - r * 0.8, sy - 1.5 * DPR, r * 1.6, 3 * DPR);
        c.globalCompositeOperation = 'source-over';
      }
    }
  }

  function orb(c, x, y, r, a, t) {
    if (a <= 0) return;
    c.globalCompositeOperation = 'lighter';
    const pulse = 1 + Math.sin(t * 3) * 0.08;
    const gr = c.createRadialGradient(x, y, 0, x, y, r * 4 * pulse);
    gr.addColorStop(0, `rgba(255,255,255,${a})`);
    gr.addColorStop(0.15, `rgba(140,210,255,${0.9 * a})`);
    gr.addColorStop(0.45, `rgba(60,120,255,${0.3 * a})`);
    gr.addColorStop(1, 'rgba(0,0,0,0)');
    c.fillStyle = gr;
    c.fillRect(x - r * 5, y - r * 5, r * 10, r * 10);
    c.globalCompositeOperation = 'source-over';
  }

  function road(c, cw, ch, vis, travel, t, wordA) {
    if (vis <= 0) return { hx: cw / 2, hy: ch * 0.42 };
    const hx = cw / 2, hy = ch * 0.42;
    const bw = cw * 0.7;
    c.globalCompositeOperation = 'lighter';
    // galaxy at the horizon
    const gal = c.createRadialGradient(hx, hy, 0, hx, hy, cw * 0.6);
    gal.addColorStop(0, `rgba(255,240,255,${0.55 * vis})`);
    gal.addColorStop(0.12, `rgba(180,120,255,${0.3 * vis})`);
    gal.addColorStop(0.4, `rgba(40,120,200,${0.12 * vis})`);
    gal.addColorStop(1, 'rgba(0,0,0,0)');
    c.save(); c.translate(hx, hy); c.scale(1, 0.32);
    c.fillStyle = gal; c.fillRect(-cw, -cw, cw * 2, cw * 2);
    c.restore();
    // the path surface
    const surf = c.createLinearGradient(0, ch, 0, hy);
    surf.addColorStop(0, `rgba(60,220,190,${0.22 * vis})`);
    surf.addColorStop(1, `rgba(140,120,255,${0.05 * vis})`);
    c.fillStyle = surf;
    c.beginPath();
    c.moveTo(hx - bw / 2, ch); c.lineTo(hx - 2, hy); c.lineTo(hx + 2, hy); c.lineTo(hx + bw / 2, ch);
    c.closePath(); c.fill();
    // edges
    c.lineWidth = 2.5 * DPR;
    c.strokeStyle = `rgba(110,255,210,${0.85 * vis})`;
    c.beginPath(); c.moveTo(hx - bw / 2, ch); c.lineTo(hx, hy); c.lineTo(hx + bw / 2, ch); c.stroke();
    // moving light dashes along the center
    const NDASH = 14;
    for (let i = 0; i < NDASH; i++) {
      const k = (((i / NDASH) + travel * 2) % 1 + 1) % 1;   // 0 far .. 1 near
      const e = k * k;
      const y1 = lerp(hy, ch, e), y2 = lerp(hy, ch, Math.min(1, e + 0.02 + 0.05 * k));
      c.strokeStyle = `rgba(220,255,250,${0.8 * vis * k})`;
      c.lineWidth = Math.max(1, 5 * k * DPR);
      c.beginPath(); c.moveTo(hx, y1); c.lineTo(hx, y2); c.stroke();
    }
    // Amthego shields marking both sides of the path
    const NS = 8;
    for (let i = 0; i < NS; i++) {
      const k = (((i / NS) + travel * 1.2) % 1 + 1) % 1;
      const e = k * k;
      const y = lerp(hy, ch, e);
      const half = lerp(0, bw / 2, e) + lerp(4, Math.min(cw, ch) * 0.09, e);
      const r = lerp(2, Math.min(cw, ch) * 0.075, e);
      for (const side of [-1, 1]) {
        const x = hx + side * half;
        c.lineWidth = Math.max(1, r * 0.09);
        c.strokeStyle = `rgba(90,255,190,${0.9 * vis * Math.min(1, k * 3)})`;
        shieldPath(c, x, y - r, r); c.stroke();
        c.lineCap = 'round'; c.lineJoin = 'round';
        c.strokeStyle = `rgba(240,255,250,${0.8 * vis * Math.min(1, k * 3)})`;
        check(c, x, y - r, r); c.stroke();
      }
    }
    c.globalCompositeOperation = 'source-over';
    // the word, in light, at the end of the path
    if (wordA > 0) drawWord(c, hx, hy - ch * 0.08, Math.min(cw * 0.12, ch * 0.16), wordA);
    return { hx, hy };
  }

  function drawWord(c, hx, wy, fs, wordA) {
    {
      c.font = `800 ${fs}px "Avenir Next", "Segoe UI", system-ui, sans-serif`;
      c.textAlign = 'center'; c.textBaseline = 'alphabetic';
      if ('letterSpacing' in c) c.letterSpacing = `${Math.round(fs * 0.12)}px`;
      c.globalCompositeOperation = 'lighter';
      c.shadowColor = `rgba(90,255,200,${wordA})`;
      c.shadowBlur = fs * 0.45;
      c.fillStyle = `rgba(120,255,210,${0.55 * wordA})`;
      c.fillText(word, hx, wy);
      c.shadowBlur = fs * 0.12;
      c.shadowColor = `rgba(200,240,255,${wordA})`;
      c.fillStyle = `rgba(245,255,252,${wordA})`;
      c.fillText(word, hx, wy);
      c.shadowBlur = 0;
      c.globalCompositeOperation = 'source-over';
      if ('letterSpacing' in c) c.letterSpacing = '0px';
    }
  }

  // ---- Frame ----------------------------------------------------------------
  // ---- Film (optional): a generated video scrubbed by the scroll -------------
  const film = journey.querySelector('video.film');
  const FILM_END = 0.97;          // the film covers the whole journey
  let filmReady = false;
  // The film plays by itself, like a trailer; captions follow its time.
  let filmMode = false;
  const replay = journey.querySelector('.replay');
  function loadFilm() {
    if (!film || reduce.matches) return;
    const small = Math.min(window.innerWidth, window.innerHeight) < 600 || (navigator.connection && navigator.connection.saveData);
    const src = (small && film.dataset.srcSmall) || film.dataset.src;
    if (!src) return;
    filmMode = true;
    journey.classList.add('film-mode');
    measure();
    const fail = () => {
      filmMode = false; filmReady = false;
      journey.classList.remove('film-mode', 'has-film', 'ended');
      resize(); measure(); dirty = true; kick();
    };
    film.addEventListener('error', fail, { once: true });
    film.addEventListener('loadeddata', () => {
      filmReady = true; journey.classList.add('has-film'); dirty = true;
      const pr = film.play();
      if (pr && pr.catch) pr.catch(() => journey.classList.add('ended'));   // autoplay refused: show the replay button
      kick();
    }, { once: true });
    film.addEventListener('playing', () => { journey.classList.remove('ended'); kick(); });
    film.addEventListener('ended', () => { journey.classList.add('ended'); target = p = 1; dirty = true; kick(); });
    if (replay) replay.addEventListener('click', () => { film.currentTime = 0; target = p = 0; film.play(); kick(); });
    film.preload = 'auto';
    film.src = src;
    film.load();
  }
  function syncFilm() {
    const d = film.duration;
    if (!d) return;
    target = film.ended ? 1 : clamp(film.currentTime / d, 0, 1) * FILM_END;
    p = target;
  }

  function draw() {
    if (!W) return;
    let canvasOn = true;
    if (filmReady) {
      // the film plays the journey; the canvas only writes AMTHEGO over its last shot
      syncFilm();
      const wd = ss(0.86, 0.95, p);
      canvas.style.opacity = '1';
      ctx.clearRect(0, 0, W, H);
      if (wd > 0) drawWord(ctx, W / 2, H * 0.27, Math.min(W * 0.11, H * 0.15), wd);
      canvasOn = false;
    }
    if (canvasOn) drawScene();
    updateOverlay();
  }

  function drawScene() {
    const t = time;
    const a = ss(0.0, 0.26, p);          // auroras approach
    const f = ss(0.22, 0.4, p);          // collision and fusion
    const fOut = ss(0.36, 0.48, p);      // fusion opens into the tunnel
    const tun = ss(0.36, 0.48, p) * (1 - ss(0.8, 0.88, p));
    const travel = (p - 0.36) * 3.2 + t * 0.02;
    const side = clamp((p - 0.58) / 0.22, 0, 1);
    const rd = ss(0.8, 0.9, p);
    const wd = ss(0.88, 0.97, p);

    // stars, slowly pushed toward the viewer while travelling
    const zoom = 1 + ss(0.3, 0.85, p) * 0.35;
    ctx.globalCompositeOperation = 'source-over';
    ctx.globalAlpha = 1;
    ctx.fillStyle = '#02030a'; ctx.fillRect(0, 0, W, H);
    ctx.drawImage(starLayer, (W - W * zoom) / 2, (H - H * zoom) / 2, W * zoom, H * zoom);

    // soft glow layer at quarter size
    g.globalCompositeOperation = 'source-over';
    g.clearRect(0, 0, GW, GH);
    aurora(g, GW, GH, a, f, t, false);
    fusion(g, GW, GH, f, fOut);
    ctx.globalCompositeOperation = 'lighter';
    ctx.imageSmoothingEnabled = true;
    ctx.drawImage(glow, 0, 0, W, H);
    ctx.globalCompositeOperation = 'source-over';
    // a crisp core over the blur, for detail
    aurora(ctx, W, H, a, f, t, true);

    tunnel(ctx, W, H, tun, travel, t, side);
    gates(ctx, W, H, tun, travel, t);

    let hx = W / 2, hy = H * 0.42;
    if (rd > 0) ({ hx, hy } = road(ctx, W, H, rd, travel, t, wd));

    // the AI: present from the fusion on, then travelling up the path
    const orbA = ss(0.34, 0.44, p);
    const oy = lerp(H / 2 + H * 0.06, lerp(H * 0.86, hy + H * 0.06, ss(0.86, 1, p)), rd);
    const orr = lerp(Math.min(W, H) * 0.018, Math.min(W, H) * 0.012, rd);
    orb(ctx, W / 2, oy, orr, orbA, t);

    // a dark floor under the final caption, so the text stays readable
    if (wd > 0) {
      const fl = ctx.createLinearGradient(0, H, 0, H * 0.55);
      fl.addColorStop(0, `rgba(2,3,10,${0.82 * wd})`); fl.addColorStop(1, 'rgba(2,3,10,0)');
      ctx.fillStyle = fl; ctx.fillRect(0, H * 0.55, W, H * 0.45);
    }
    // vignette
    const v = ctx.createRadialGradient(W / 2, H / 2, Math.min(W, H) * 0.3, W / 2, H / 2, Math.hypot(W, H) * 0.6);
    v.addColorStop(0, 'rgba(0,0,0,0)'); v.addColorStop(1, 'rgba(0,0,0,0.6)');
    ctx.fillStyle = v; ctx.fillRect(0, 0, W, H);

  }

  function updateOverlay() {
    for (const el of caps) {
      const from = +el.dataset.from, to = +el.dataset.to;
      const op = (from <= 0 ? 1 : ss(from, from + 0.03, p)) *(1 - (to >= 1 ? 0 : ss(to - 0.03, to, p)));
      el.style.opacity = op.toFixed(3);
      el.style.visibility = op > 0.01 ? 'visible' : 'hidden';
      el.style.transform = `translate3d(0,${((1 - op) * 14).toFixed(1)}px,0)`;
    }
    if (bar) bar.style.transform = `scaleX(${p.toFixed(4)})`;
  }

  function measure() {
    if (filmMode) return;            // time, not scroll, drives the film
    const r = journey.getBoundingClientRect();
    const span = r.height - window.innerHeight;
    target = span > 0 ? clamp(-r.top / span, 0, 1) : 1;
  }

  function loop(now) {
    raf = 0;
    const dt = Math.min(0.05, (now - (last || now)) / 1000);
    last = now;
    const still = reduce.matches;
    if (!still) time += dt;
    const prev = p;
    p = still ? target : p + (target - p) * Math.min(1, dt * 9);
    if (Math.abs(target - p) < 0.0004) p = target;
    if (!still || prev !== p || dirty) { draw(); dirty = false; }
    if (onScreen && !document.hidden && (!still || p !== target || (filmReady && !film.paused))) raf = requestAnimationFrame(loop);
  }
  function kick() { if (!raf && onScreen && !document.hidden) { last = 0; raf = requestAnimationFrame(loop); } }

  function applyMotionPref() {
    journey.classList.toggle('still', reduce.matches);
    resize(); measure();
    if (reduce.matches) { p = target; dirty = true; }
    kick();
  }

  window.addEventListener('scroll', () => { measure(); kick(); }, { passive: true });
  let rt = 0;
  window.addEventListener('resize', () => { clearTimeout(rt); rt = setTimeout(() => { resize(); measure(); kick(); }, 120); });
  document.addEventListener('visibilitychange', kick);
  if (reduce.addEventListener) reduce.addEventListener('change', applyMotionPref);
  if ('IntersectionObserver' in window) {
    new IntersectionObserver((es) => { onScreen = es[0].isIntersecting; kick(); }).observe(journey);
  }

  // Reveal the content sections as they arrive.
  const rev = document.querySelectorAll('.reveal');
  if ('IntersectionObserver' in window && !reduce.matches) {
    const io = new IntersectionObserver((es) => {
      for (const e of es) if (e.isIntersecting) { e.target.classList.add('in'); io.unobserve(e.target); }
    }, { rootMargin: '0px 0px -8% 0px' });
    rev.forEach((el) => io.observe(el));
  } else rev.forEach((el) => el.classList.add('in'));

  applyMotionPref();
  loadFilm();
})();
