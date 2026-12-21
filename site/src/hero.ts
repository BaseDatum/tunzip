// "Horizon": the logo glyph as a huge glowing ring that bends a slowly rotating starfield.
import { animate, DPR_CAP, fitCanvas, prng } from "./loop";

const TAU = Math.PI * 2;
const N = 700;
const BUCKETS = 16;

// L glyph (glyph renders far above 48 px): outer r 26 / 3.5, inner ellipse (32,37) 13.5x12.5 / 2.6, dot r 4.2 at (32,42).
// White rings on black; the centre dot is the lapis accent (bright, for dark backgrounds).
function glyph(ctx: CanvasRenderingContext2D, cx: number, cy: number, R: number): void {
  const k = R / 26;
  ctx.strokeStyle = "#fff";
  ctx.fillStyle = "#6f8fc0";
  ctx.lineWidth = 3.5 * k;
  ctx.beginPath();
  ctx.arc(cx, cy, R, 0, TAU);
  ctx.stroke();
  ctx.lineWidth = 2.6 * k;
  ctx.beginPath();
  ctx.ellipse(cx, cy + 5 * k, 13.5 * k, 12.5 * k, 0, 0, TAU);
  ctx.stroke();
  ctx.beginPath();
  ctx.arc(cx, cy + 10 * k, 4.2 * k, 0, TAU);
  ctx.fill();
}

export function initHero(cv: HTMLCanvasElement): void {
  const ctx = cv.getContext("2d");
  if (!ctx) return;
  const rnd = prng(20261204);
  const ang = new Float32Array(N);
  const rad = new Float32Array(N);
  const bri = new Float32Array(N);
  const big = new Uint8Array(N);
  for (let i = 0; i < N; i++) {
    ang[i] = rnd() * TAU;
    rad[i] = Math.sqrt(rnd());
    bri[i] = 0.2 + rnd() * 0.8;
    big[i] = rnd() < 0.08 ? 1 : 0;
  }
  // Per size: star distance, half arc length, and the star order grouped by alpha bucket,
  // so each frame strokes 2 x BUCKETS paths instead of 700.
  const dist = new Float32Array(N);
  const half = new Float32Array(N);
  const order = new Uint16Array(N);
  const start = new Uint16Array(2 * BUCKETS + 1);
  const styles: string[] = [];
  for (let b = 0; b < BUCKETS; b++) styles.push(`rgba(255,255,255,${((b + 1) / BUCKETS).toFixed(3)})`);

  let w = 0;
  let h = 0;
  let cx = 0;
  let cy = 0;
  let R0 = 0;
  let fade: CanvasGradient | null = null;
  const glow = document.createElement("canvas");
  let gs = 0;

  const resize = (): void => {
    ({ w, h } = fitCanvas(cv, ctx));
    cx = w / 2;
    cy = h * (w < 600 ? 0.3 : 0.35);
    R0 = Math.min(w, h) * 0.2;
    const E = R0 * 1.05;
    const maxR = Math.hypot(w, h) * 0.62;
    const bucket = new Uint8Array(N);
    const count = new Uint16Array(2 * BUCKETS);
    for (let i = 0; i < N; i++) {
      const d = rad[i] * maxR + 2;
      const mag = Math.min(6, 1 + ((E * E) / (d * d)) * 2.2);
      dist[i] = d;
      half[i] = mag * 0.004 + 0.0001;
      const a = Math.min(1, bri[i] * (0.35 + 0.15 * mag));
      const g = big[i] * BUCKETS + Math.min(BUCKETS - 1, Math.floor(a * BUCKETS));
      bucket[i] = g;
      count[g]++;
    }
    start[0] = 0;
    for (let g = 0; g < 2 * BUCKETS; g++) start[g + 1] = start[g] + count[g];
    const fill = start.slice(0, 2 * BUCKETS);
    for (let i = 0; i < N; i++) order[fill[bucket[i]]++] = i;
    fade = ctx.createLinearGradient(0, h * 0.55, 0, h);
    fade.addColorStop(0, "rgba(0,0,0,0)");
    fade.addColorStop(1, "rgba(0,0,0,0.92)");
    // The glowing glyph is drawn once per size into an offscreen canvas.
    const dpr = Math.min(window.devicePixelRatio || 1, DPR_CAP);
    gs = Math.ceil(R0 * 3.2);
    glow.width = Math.ceil(gs * dpr);
    glow.height = Math.ceil(gs * dpr);
    const g = glow.getContext("2d");
    if (g) {
      g.setTransform(dpr, 0, 0, dpr, 0, 0);
      g.save();
      g.shadowColor = "rgba(255,255,255,.9)";
      g.shadowBlur = R0 * 0.35;
      glyph(g, gs / 2, gs / 2, R0);
      g.restore();
      glyph(g, gs / 2, gs / 2, R0);
    }
  };

  const draw = (t: number): void => {
    ctx.fillStyle = "#000";
    ctx.fillRect(0, 0, w, h);
    const pulse = 1 + 0.008 * Math.sin(t * 0.0012);
    const R = R0 * pulse;
    const E2 = R * 1.05 * (R * 1.05);
    const rot = t * 0.000035;
    for (let g = 0; g < 2 * BUCKETS; g++) {
      const a0 = start[g];
      const a1 = start[g + 1];
      if (a0 === a1) continue;
      ctx.strokeStyle = styles[g % BUCKETS];
      ctx.lineWidth = g >= BUCKETS ? 1.4 : 0.8;
      ctx.beginPath();
      for (let j = a0; j < a1; j++) {
        const i = order[j];
        const d = dist[i];
        const dd = d + E2 / d;
        const a = ang[i] + rot;
        const al = half[i];
        ctx.moveTo(cx + dd * Math.cos(a - al), cy + dd * Math.sin(a - al));
        ctx.arc(cx, cy, dd, a - al, a + al);
      }
      ctx.stroke();
    }
    ctx.fillStyle = "#000";
    ctx.beginPath();
    ctx.arc(cx, cy, R, 0, TAU);
    ctx.fill();
    const s = gs * pulse;
    ctx.drawImage(glow, cx - s / 2, cy - s / 2, s, s);
    if (fade) {
      ctx.fillStyle = fade;
      ctx.fillRect(0, h * 0.55, w, h * 0.45);
    }
  };

  animate(cv, { resize, frame: draw, still: () => draw(1000) }, 1000);
}
