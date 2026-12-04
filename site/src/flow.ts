// "Two sides": a request streams from the browser through the portal on the seam to the
// laptop, and the response streams back on a lower, mirrored path. Particles are black on the
// white side and white on the black side; the network list and the terminal follow the streams.
import { animate, fitCanvas, prng } from "./loop";

const TAU = Math.PI * 2;
const DEG = Math.PI / 180;
const N = 36; // particles per stream
const K = 48; // samples per particle path (uniform in time)
const EMIT = 820; // ms over which a stream leaves its source
const FLIGHT = 1300; // ms a particle takes end to end
const THINK = 220; // ms the app takes to answer
const CYCLE = 4000; // ms per exchange
// Share of the flight spent on each leg: in-curve, in-spiral, out-spiral, out-curve.
const F1 = 0.4;
const F2 = 0.12;
const F3 = 0.12;
const TRAIL = [0.025, 0.05, 0.08];

interface Exchange {
  m: string;
  p: string;
  c: string;
  ms: number;
  ui: string;
}

const EX: Exchange[] = [
  { m: "GET", p: "/", c: "200 OK", ms: 4, ui: "Page loaded" },
  { m: "POST", p: "/api/signup", c: "201 Created", ms: 7, ui: "You\u2019re on the list." },
  { m: "GET", p: "/api/me", c: "200 OK", ms: 3, ui: "Signed in as sam@example.com" },
];

const pad = (s: string, n: number): string => (s + " ".repeat(n)).slice(0, n);

interface Stream {
  xs: Float32Array;
  ys: Float32Array;
  sz: Float32Array;
  emit: Float32Array;
  dur: Float32Array;
  jit: Float32Array; // 6 random numbers per particle
  guide: Path2D | null;
  first: number; // ms after stream start when the leading particle arrives
}

function stream(rnd: () => number): Stream {
  const jit = new Float32Array(N * 6);
  for (let i = 0; i < jit.length; i++) jit[i] = rnd() * 2 - 1;
  const emit = new Float32Array(N);
  const dur = new Float32Array(N);
  let first = Infinity;
  for (let i = 0; i < N; i++) {
    emit[i] = (i / N) * EMIT + rnd() * 25;
    dur[i] = FLIGHT * (1 + 0.07 * jit[i * 6 + 5]);
    first = Math.min(first, emit[i] + dur[i]);
  }
  return {
    xs: new Float32Array(N * K),
    ys: new Float32Array(N * K),
    sz: new Float32Array(N * K),
    emit,
    dur,
    jit,
    guide: null,
    first,
  };
}

export function initFlow(split: HTMLElement): void {
  const cv = split.querySelector<HTMLCanvasElement>("[data-flow]");
  const portal = split.querySelector<HTMLElement>("[data-portal]");
  const bw = split.querySelector<HTMLElement>("[data-browser]");
  const term = split.querySelector<HTMLElement>("[data-term]");
  const net = split.querySelector<HTMLElement>("[data-net]");
  const status = split.querySelector<HTMLElement>("[data-status]");
  const lblQ = split.querySelector<HTMLElement>("[data-lbl-q]");
  const lblS = split.querySelector<HTMLElement>("[data-lbl-s]");
  const ctx = cv?.getContext("2d");
  if (!cv || !ctx || !portal || !bw || !term || !net || !status || !lblQ || !lblS) return;
  const stacked = window.matchMedia("(max-width: 820px)");
  const rnd = prng(42);
  const req = stream(rnd);
  const res = stream(rnd);
  const RESP_AT = req.first + THINK; // response leaves the laptop
  const RESP_IN = RESP_AT + res.first; // response reaches the browser

  let w = 0;
  let h = 0;
  let cx = 0;
  let cy = 0;
  let vert = false;

  // Local frame: origin at the portal centre, u along the request direction (browser -> laptop),
  // v across it (negative = the request side). Desktop maps u to x; stacked rotates 90 degrees.
  const X = (u: number, v: number): number => (vert ? cx - v : cx + u);
  const Y = (u: number, v: number): number => (vert ? cy + u : cy + v);

  // Build one stream's sampled paths. dir = +1 request, -1 response (the response is the request
  // turned 180 degrees about the portal centre, so both spiral clockwise).
  function build(st: Stream, dir: number, srcU: number, dstU: number, lane: number, P: number, withGuide: boolean): void {
    const D = P * (30 / 32); // the portal disc hides everything inside it
    const rIn = D * 0.35;
    const g = withGuide ? new Path2D() : null;
    const count = withGuide ? N + 1 : N;
    for (let i = 0; i < count; i++) {
      const guide = i === N;
      const j = guide ? null : st.jit.subarray(i * 6, i * 6 + 6);
      const r = (k: number): number => (j ? j[k] : 0);
      // Request angles; the response adds 180 degrees.
      const rot = dir > 0 ? 0 : Math.PI;
      const thA = rot + (-165 + 9 * r(0)) * DEG;
      const thB = rot - 125 * DEG;
      const dIn = 110 * DEG;
      const dOut = 110 * DEG + 9 * r(1) * DEG;
      const RsA = P * (1.85 + 0.15 * r(2));
      const RsB = P * (1.85 + 0.15 * r(3));
      const su = srcU;
      const sv = dir * -lane + 10 * r(4) * (guide ? 0 : 1);
      const du = dstU;
      const dv = dir * -lane + 18 * r(3) * (guide ? 0 : 1);
      const spiral = (th0: number, dth: number, r0: number, r1: number, q: number, out: Float32Array): void => {
        const th = th0 + dth * q;
        const rr = r0 + (r1 - r0) * q;
        out[0] = rr * Math.cos(th);
        out[1] = rr * Math.sin(th);
      };
      const a = new Float32Array(2);
      const b = new Float32Array(2);
      spiral(thA, dIn, RsA, rIn, 0, a);
      spiral(thA, dIn, RsA, rIn, 0.02, b);
      const p0u = a[0];
      const p0v = a[1];
      let tu = b[0] - a[0];
      let tv = b[1] - a[1];
      let tl = Math.hypot(tu, tv) || 1;
      const t0u = tu / tl;
      const t0v = tv / tl;
      spiral(thB, dOut, rIn, RsB, 1, a);
      spiral(thB, dOut, rIn, RsB, 0.98, b);
      const p3u = a[0];
      const p3v = a[1];
      tu = a[0] - b[0];
      tv = a[1] - b[1];
      tl = Math.hypot(tu, tv) || 1;
      const t3u = tu / tl;
      const t3v = tv / tl;
      const L1 = Math.hypot(p0u - su, p0v - sv);
      const L4 = Math.hypot(du - p3u, dv - p3v);
      // in-curve: leaves the source heading along u, bends into the spiral's tangent
      const c1u = su + dir * L1 * 0.45;
      const c1v = sv;
      const c2u = p0u - t0u * L1 * 0.42;
      const c2v = p0v - t0v * L1 * 0.42;
      // out-curve: leaves the spiral along its tangent, arrives heading along u
      const c3u = p3u + t3u * L4 * 0.42;
      const c3v = p3v + t3v * L4 * 0.42;
      const c4u = du - dir * L4 * 0.45;
      const c4v = dv;
      const base = 1.7 + 0.45 * r(5);
      const pt = new Float32Array(3);
      const at = (tau: number): void => {
        let u: number;
        let v: number;
        let s: number;
        if (tau < F1) {
          const p = Math.pow(tau / F1, 1.7); // speeds up towards the portal
          const q = 1 - p;
          u = q * q * q * su + 3 * q * q * p * c1u + 3 * q * p * p * c2u + p * p * p * p0u;
          v = q * q * q * sv + 3 * q * q * p * c1v + 3 * q * p * p * c2v + p * p * p * p0v;
          s = base;
        } else if (tau < F1 + F2) {
          const q = (tau - F1) / F2;
          const th = thA + dIn * q;
          const rr = RsA + (rIn - RsA) * q;
          u = rr * Math.cos(th);
          v = rr * Math.sin(th);
          s = base * Math.max(0.15, (rr - rIn * 0.5) / (RsA - rIn * 0.5));
        } else if (tau < F1 + F2 + F3) {
          const q = (tau - F1 - F2) / F3;
          const th = thB + dOut * q;
          const rr = rIn + (RsB - rIn) * q;
          u = rr * Math.cos(th);
          v = rr * Math.sin(th);
          s = base * Math.max(0.15, (rr - rIn * 0.5) / (RsB - rIn * 0.5));
        } else {
          const e = (tau - F1 - F2 - F3) / (1 - F1 - F2 - F3);
          const p = 1 - (1 - e) * (1 - e); // slows down towards the target
          const q = 1 - p;
          u = q * q * q * p3u + 3 * q * q * p * c3u + 3 * q * p * p * c4u + p * p * p * du;
          v = q * q * q * p3v + 3 * q * q * p * c3v + 3 * q * p * p * c4v + p * p * p * dv;
          s = base;
        }
        pt[0] = u;
        pt[1] = v;
        pt[2] = s;
      };
      if (guide && g) {
        for (let k = 0; k <= 120; k++) {
          at(k / 120);
          const x = X(pt[0], pt[1]);
          const y = Y(pt[0], pt[1]);
          if (k === 0) g.moveTo(x, y);
          else g.lineTo(x, y);
        }
      } else {
        for (let k = 0; k < K; k++) {
          at(k / (K - 1));
          const o = i * K + k;
          st.xs[o] = X(pt[0], pt[1]);
          st.ys[o] = Y(pt[0], pt[1]);
          st.sz[o] = pt[2];
        }
      }
    }
    st.guide = g;
  }

  const resize = (): void => {
    ({ w, h } = fitCanvas(cv, ctx));
    vert = stacked.matches;
    const P = portal.offsetWidth / 2;
    const seam = portal.offsetParent as HTMLElement | null;
    cx = (seam?.offsetLeft ?? 0) + portal.offsetLeft + P;
    cy = (seam?.offsetTop ?? 0) + portal.offsetTop + P;
    const sr = split.getBoundingClientRect();
    const br = bw.getBoundingClientRect();
    const tr = term.getBoundingClientRect();
    let bU: number;
    let tU: number;
    let lane: number;
    if (vert) {
      bU = br.bottom - sr.top - cy;
      tU = tr.top - sr.top - cy;
      lane = Math.max(34, P * 0.75);
    } else {
      bU = br.right - sr.left - cx;
      tU = tr.left - sr.left - cx;
      lane = P * 0.55;
    }
    build(req, 1, bU, tU, lane, P, true);
    build(res, -1, tU, bU, lane, P, true);
    // labels beside the guides, on their own sides
    if (vert) {
      lblQ.textContent = "REQUEST \u2193";
      lblS.textContent = "\u2191 RESPONSE";
      const bb = br.bottom - sr.top;
      const tt = tr.top - sr.top;
      place(lblQ, cx + lane + 14, bb + (cy - bb) * 0.22, false);
      place(lblS, cx - lane - 14, tt - (tt - cy) * 0.55, true);
    } else {
      lblQ.textContent = "REQUEST \u2192";
      lblS.textContent = "\u2190 RESPONSE";
      place(lblQ, br.right - sr.left + 10, cy - lane - 24, false);
      place(lblS, tr.left - sr.left - 10, cy + lane + 14, true);
    }
  };

  // x, y are split coordinates; the labels live in the seam layer, which is offset on narrow screens.
  function place(el: HTMLElement, x: number, y: number, alignRight: boolean): void {
    const layer = el.offsetParent as HTMLElement | null;
    const lx = x - (layer?.offsetLeft ?? 0) - (alignRight ? el.offsetWidth : 0);
    const ly = y - (layer?.offsetTop ?? 0);
    el.style.transform = `translate(${Math.round(lx)}px,${Math.round(ly)}px)`;
    el.classList.add("placed");
  }

  // Draw one stream at time k (ms since the stream started) in the current colour.
  function drawStream(st: Stream, k: number): number {
    let inside = 0;
    for (let lvl = 0; lvl < TRAIL.length; lvl++) {
      ctx!.globalAlpha = 0.5 - lvl * 0.15;
      ctx!.beginPath();
      for (let i = 0; i < N; i++) {
        const tau = (k - st.emit[i]) / st.dur[i];
        const t1 = tau - (lvl ? TRAIL[lvl - 1] : 0);
        const t2 = tau - TRAIL[lvl];
        if (t1 <= 0 || t2 >= 1) continue;
        sample(st, i, Math.max(0, t2));
        ctx!.moveTo(sx, sy);
        sample(st, i, Math.min(1, t1));
        ctx!.lineTo(sx, sy);
      }
      ctx!.stroke();
    }
    ctx!.globalAlpha = 1;
    ctx!.beginPath();
    for (let i = 0; i < N; i++) {
      const tau = (k - st.emit[i]) / st.dur[i];
      if (tau <= 0 || tau >= 1) continue;
      if (tau > F1 && tau < F1 + F2) inside++;
      sample(st, i, tau);
      ctx!.moveTo(sx + ss, sy);
      ctx!.arc(sx, sy, ss, 0, TAU);
    }
    ctx!.fill();
    return inside;
  }

  let sx = 0;
  let sy = 0;
  let ss = 0;
  function sample(st: Stream, i: number, tau: number): void {
    const f = tau * (K - 1);
    const k0 = Math.min(K - 2, Math.floor(f));
    const a = f - k0;
    const o = i * K + k0;
    sx = st.xs[o] + (st.xs[o + 1] - st.xs[o]) * a;
    sy = st.ys[o] + (st.ys[o + 1] - st.ys[o]) * a;
    ss = st.sz[o] + (st.sz[o + 1] - st.sz[o]) * a;
  }

  const sides: Array<[string, string]> = [
    ["#000", "rgba(0,0,0,0.3)"],
    ["#fff", "rgba(255,255,255,0.3)"],
  ];
  function paint(k: number, particles: boolean): number {
    ctx!.clearRect(0, 0, w, h);
    let inside = 0;
    for (let s = 0; s < 2; s++) {
      ctx!.save();
      ctx!.beginPath();
      if (vert) ctx!.rect(0, s ? cy : 0, w, s ? h - cy : cy);
      else ctx!.rect(s ? cx : 0, 0, s ? w - cx : cx, h);
      ctx!.clip();
      ctx!.lineWidth = 1;
      ctx!.strokeStyle = sides[s][1];
      ctx!.setLineDash([3, 5]);
      if (req.guide) ctx!.stroke(req.guide);
      if (res.guide) ctx!.stroke(res.guide);
      ctx!.setLineDash([]);
      if (particles) {
        ctx!.strokeStyle = sides[s][0];
        ctx!.fillStyle = sides[s][0];
        inside += drawStream(req, k);
        inside += drawStream(res, k - RESP_AT);
      }
      ctx!.restore();
    }
    return inside / 2;
  }

  // --- logs ---
  const head = Array.from(term.children).slice(0, 4);
  const termLines: HTMLElement[] = [];
  const netRows: HTMLElement[] = [];
  function line(cls: string, text: string): void {
    const d = document.createElement("div");
    d.className = cls;
    d.textContent = text;
    termLines.push(d);
    while (termLines.length > 7) termLines.shift();
    term!.replaceChildren(...head, ...termLines);
  }
  function row(e: Exchange): HTMLElement {
    const d = document.createElement("div");
    const m = document.createElement("em");
    m.textContent = pad(e.m, 5);
    const st = document.createElement("span");
    st.textContent = "pending\u2026";
    d.append(m, pad(e.p, 13), st);
    netRows.push(d);
    while (netRows.length > 3) netRows.shift();
    net!.replaceChildren(...netRows);
    return st;
  }

  let cycle = -1;
  let phase = 0;
  let pending: HTMLElement | null = null;
  let pulse = 0;
  let shown = -1;
  let started = false;

  const frame = (t: number): void => {
    if (!started) {
      started = true;
      term.replaceChildren(...head);
      net.replaceChildren();
      status.textContent = "";
    }
    const i = Math.floor(t / CYCLE);
    const k = t - i * CYCLE;
    const e = EX[i % EX.length];
    if (i !== cycle) {
      cycle = i;
      phase = 0;
      pending = row(e);
    }
    if (phase === 0 && k >= req.first) {
      phase = 1;
      line("in", `\u2192 ${pad(e.m, 5)}${e.p}`);
    }
    if (phase === 1 && k >= RESP_AT) {
      phase = 2;
      line("out", `\u2190 ${e.c} \u00b7 ${e.ms}ms`);
    }
    if (phase === 2 && k >= RESP_IN) {
      phase = 3;
      if (pending) {
        const c = document.createElement("em");
        c.textContent = e.c.split(" ")[0];
        pending.replaceChildren(c, ` \u00b7 ${e.ms}ms`);
      }
      status.textContent = e.ui;
    }
    const inside = paint(k, true);
    pulse += (Math.min(1, inside / 5) - pulse) * 0.12;
    const s = Math.round(pulse * 1000);
    if (s !== shown) {
      shown = s;
      portal.style.transform = s ? `scale(${(1 + 0.035 * pulse).toFixed(4)})` : "";
    }
  };

  const still = (): void => {
    paint(0, false);
  };

  stacked.addEventListener("change", resize);
  animate(split, { resize, frame, still });
}
