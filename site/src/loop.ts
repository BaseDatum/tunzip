// One animation loop per element: runs only while the element is on screen, the tab is
// visible and the user has not asked for reduced motion. Time is virtual: it stops while
// paused, so a demo resumes where it left off.
export const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");

export const DPR_CAP = 2;

export function fitCanvas(cv: HTMLCanvasElement, ctx: CanvasRenderingContext2D): { w: number; h: number } {
  const w = cv.clientWidth;
  const h = cv.clientHeight;
  const d = Math.min(window.devicePixelRatio || 1, DPR_CAP);
  cv.width = Math.max(1, Math.round(w * d));
  cv.height = Math.max(1, Math.round(h * d));
  ctx.setTransform(d, 0, 0, d, 0, 0);
  return { w, h };
}

export interface Scene {
  resize(): void;
  frame(t: number): void;
  still(): void;
}

export function animate(el: Element, scene: Scene, t0 = 0): void {
  let visible = false;
  let raf = 0;
  let last = 0;
  let t = t0;
  const tick = (now: number): void => {
    if (last) t += Math.min(now - last, 50);
    last = now;
    scene.frame(t);
    raf = requestAnimationFrame(tick);
  };
  const sync = (): void => {
    const run = visible && !document.hidden && !reducedMotion.matches;
    if (run && !raf) {
      last = 0;
      raf = requestAnimationFrame(tick);
    } else if (!run && raf) {
      cancelAnimationFrame(raf);
      raf = 0;
    }
  };
  const paint = (): void => {
    if (reducedMotion.matches) scene.still();
    else if (!raf) scene.frame(t);
  };
  new IntersectionObserver(
    (entries) => {
      visible = entries[entries.length - 1].isIntersecting;
      sync();
    },
    { rootMargin: "120px 0px" },
  ).observe(el);
  document.addEventListener("visibilitychange", sync);
  reducedMotion.addEventListener("change", () => {
    sync();
    paint();
  });
  let pending = 0;
  new ResizeObserver(() => {
    cancelAnimationFrame(pending);
    pending = requestAnimationFrame(() => {
      scene.resize();
      paint();
    });
  }).observe(el);
  scene.resize();
  paint();
}

// Small deterministic PRNG, so a still frame and a resize keep the same stars and particles.
export function prng(seed: number): () => number {
  let s = seed >>> 0 || 1;
  return () => {
    s ^= s << 13;
    s ^= s >>> 17;
    s ^= s << 5;
    return (s >>> 0) / 4294967296;
  };
}
