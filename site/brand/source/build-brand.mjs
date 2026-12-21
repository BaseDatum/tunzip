// tun.zip brand asset generator — "The dot".
// Produces site/brand/* masters (incl. one-colour/ and social-preview.png), site/public web icons
// and site/src/assets/{og,apple-touch-icon}.svg.
// Run from a scratch dir that has opentype.js + @resvg/resvg-js installed and fonts/ with:
//   SpaceGrotesk-Bold.ttf, SpaceGrotesk-Regular.ttf (github.com/floriankarsten/space-grotesk, fonts/ttf/static)
//   IBMPlexMono-Medium.ttf (github.com/IBM/plex, packages/plex-mono/fonts/complete/ttf)
//   SITE=/path/to/tunzip/site bun build-brand.mjs
import opentype from 'opentype.js';
import { Resvg } from '@resvg/resvg-js';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const SITE = process.env.SITE;
const FONTS = process.env.FONTS || 'fonts';
if (!SITE) throw new Error('set SITE');
const BRAND = path.join(SITE, 'brand');
const PNG = path.join(BRAND, 'png');
const PUB = path.join(SITE, 'public');
const ASSETS = path.join(SITE, 'src/assets');
for (const d of [BRAND, PNG, PUB, ASSETS, path.join(BRAND, 'source')]) fs.mkdirSync(d, { recursive: true });

const load = (f) => opentype.parse(fs.readFileSync(path.join(FONTS, f)).buffer.slice(0));
const SG_BOLD = load('SpaceGrotesk-Bold.ttf');
const SG_REG = load('SpaceGrotesk-Regular.ttf');
const PLEX = load('IBMPlexMono-Medium.ttf');

const r2 = (n) => Math.round(n * 100) / 100;
const fmt = (n) => String(r2(n));

// ---- colour ------------------------------------------------------------
// Rings and type are black or white. The one accent is lapis, on the filled centre dot only:
// deep on light backgrounds (black artwork), bright on dark backgrounds (white artwork).
const LAPIS_DEEP = '#3c5a86';
const LAPIS_BRIGHT = '#6f8fc0';
// Dot colour for a given ring colour; anything else (e.g. the OG card's grey ghost mark) keeps one colour.
const accent = (color) => ({ '#000000': LAPIS_DEEP, '#ffffff': LAPIS_BRIGHT })[color] ?? color;

// ---- glyph -------------------------------------------------------------
// 64x64 viewBox; outer ink extent is radius 27.75 for all three optical sizes.
const GLYPH = {
  L: { outer: [32, 32, 26, 26, 3.5], inner: [32, 37, 13.5, 12.5, 2.6], dot: [32, 42, 4.2] },
  M: { outer: [32, 32, 25, 25, 5.5], inner: [32, 37.5, 12, 12, 4.2], dot: [32, 42, 4.6] },
  S: { outer: [32, 32, 24, 24, 7.5], inner: [32, 37, 10, 10, 6], dot: [32, 38.5, 4.4] },
};
const INK_R = 27.75; // outer ring radius + half stroke, in glyph units
function ring([cx, cy, rx, ry, sw]) {
  return rx === ry
    ? `<circle cx="${cx}" cy="${cy}" r="${rx}" stroke-width="${sw}"/>`
    : `<ellipse cx="${cx}" cy="${cy}" rx="${rx}" ry="${ry}" stroke-width="${sw}"/>`;
}
// Glyph elements in 64-unit space. `dot` is the centre dot fill (default: the lapis accent for `color`;
// pass `color` for a single-colour glyph). `cls` adds classes for the favicon colour-scheme switch.
function glyphEls(size, color, dot = accent(color), cls = false) {
  const g = GLYPH[size];
  const [dx, dy, dr] = g.dot;
  const gc = cls ? ' class="s"' : '';
  const dc = cls ? ' class="f"' : '';
  return `<g fill="none" stroke="${color}"${gc}>${ring(g.outer)}${ring(g.inner)}</g>` +
    `<circle cx="${dx}" cy="${dy}" r="${dr}" fill="${dot}"${dc}/>`;
}
// Glyph placed so its 64-box occupies (x, y, box, box).
function glyphAt(size, color, x, y, box, dot = accent(color)) {
  const s = box / 64;
  return `<g transform="translate(${fmt(x)} ${fmt(y)}) scale(${+s.toFixed(6)})">${glyphEls(size, color, dot)}</g>`;
}
// Glyph centred at (cx, cy) with visible ink diameter `ink`.
function glyphInk(size, color, cx, cy, ink, dot = accent(color)) {
  const box = ink * 64 / (2 * INK_R);
  return glyphAt(size, color, cx - box / 2, cy - box / 2, box, dot);
}

// ---- text layout ---------------------------------------------------------
// Lays out `text` with kerning (GPOS via opentype.js) and CSS-style letter-spacing
// (added after each character). Returns {d, x (pen after), bbox}.
function layout(font, text, x, y, size, ls = 0) {
  let d = '';
  const bb = { x1: Infinity, y1: Infinity, x2: -Infinity, y2: -Infinity };
  const glyphs = font.stringToGlyphs(text);
  const scale = size / font.unitsPerEm;
  glyphs.forEach((g, i) => {
    const p = g.getPath(x, y, size);
    d += pathData(p);
    const b = p.getBoundingBox();
    if (b.x1 < b.x2) {
      bb.x1 = Math.min(bb.x1, b.x1); bb.y1 = Math.min(bb.y1, b.y1);
      bb.x2 = Math.max(bb.x2, b.x2); bb.y2 = Math.max(bb.y2, b.y2);
    }
    x += g.advanceWidth * scale + ls;
    if (i < glyphs.length - 1) x += font.getKerningValue(g, glyphs[i + 1]) * scale;
  });
  return { d, x, bbox: bb };
}
// own serializer: opentype.js 1.3.5 toPathData(decimals) emits NaN for some values.
function pathData(p) {
  return p.commands.map((c) => {
    if (c.type === 'M' || c.type === 'L') return c.type + fmt(c.x) + ' ' + fmt(c.y);
    if (c.type === 'Q') return 'Q' + [c.x1, c.y1, c.x, c.y].map(fmt).join(' ');
    if (c.type === 'C') return 'C' + [c.x1, c.y1, c.x2, c.y2, c.x, c.y].map(fmt).join(' ');
    return 'Z';
  }).join('');
}
const union = (a, b) => ({ x1: Math.min(a.x1, b.x1), y1: Math.min(a.y1, b.y1), x2: Math.max(a.x2, b.x2), y2: Math.max(a.y2, b.y2) });
const glyphBBox = (x, y, box) => {
  const m = (32 - INK_R) / 64 * box;
  return { x1: x + m, y1: y + m, x2: x + box - m, y2: y + box - m };
};

// Wordmark: "tun" + glyph + "zip", Space Grotesk Bold, -0.05em tracking,
// glyph box 0.5em, bottom 0.02em under the baseline, gaps 0.04em / 0.03em.
function wordmark(em, size, x0 = 0, base = 0) {
  const a = layout(SG_BOLD, 'tun', x0, base, em, -0.05 * em);
  const gx = a.x + 0.04 * em, gbox = 0.5 * em, gy = base + 0.02 * em - gbox;
  const b = layout(SG_BOLD, 'zip', gx + gbox + 0.03 * em, base, em, -0.05 * em);
  const bbox = union(union(a.bbox, b.bbox), glyphBBox(gx, gy, gbox));
  return { d: a.d + b.d, glyph: { size, x: gx, y: gy, box: gbox }, bbox };
}
// Mono lockup: "TUN" + S glyph + "ZIP", IBM Plex Mono Medium, 0.14em tracking,
// glyph 0.78em, bottom 0.08em under the baseline, 0.14em tracking on both sides of it.
function monoLockup(em, x0 = 0, base = 0) {
  const ls = 0.14 * em;
  const a = layout(PLEX, 'TUN', x0, base, em, ls);
  const gbox = 0.78 * em, gx = a.x, gy = base + 0.08 * em - gbox;
  const b = layout(PLEX, 'ZIP', gx + gbox + ls, base, em, ls);
  const bbox = union(union(a.bbox, b.bbox), glyphBBox(gx, gy, gbox));
  return { d: a.d + b.d, glyph: { size: 'S', x: gx, y: gy, box: gbox }, bbox };
}
function lockupSvg(L, color, title, dot = accent(color)) {
  const { x1, y1, x2, y2 } = L.bbox;
  const w = x2 - x1, h = y2 - y1;
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="${fmt(x1)} ${fmt(y1)} ${fmt(w)} ${fmt(h)}" width="${fmt(w)}" height="${fmt(h)}" role="img" aria-label="${title}">` +
    `<title>${title}</title><path fill="${color}" d="${L.d}"/>` +
    glyphAt(L.glyph.size, color, L.glyph.x, L.glyph.y, L.glyph.box, dot) + `</svg>\n`;
}

// ---- writers ---------------------------------------------------------------
const written = [];
function w(file, data) { fs.writeFileSync(file, data); written.push(file); }
function png(svg, file, opts) {
  const r = new Resvg(svg, { fitTo: opts, background: 'rgba(0,0,0,0)' });
  const img = r.render();
  w(file, img.asPng());
  return file;
}
const COLORS = { black: '#000000', white: '#ffffff' };

// marks
for (const size of ['L', 'M', 'S']) for (const [name, c] of Object.entries(COLORS)) {
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64" role="img" aria-label="tun.zip">${glyphEls(size, c)}</svg>\n`;
  const base = `tunzip-mark-${size.toLowerCase()}-${name}`;
  w(path.join(BRAND, base + '.svg'), svg);
  png(svg, path.join(PNG, base + '-512.png'), { mode: 'width', value: 512 });
}

// wordmarks: L glyph master (display), plus M and S optical variants for smaller sizes.
const EM = 100;
for (const [name, c] of Object.entries(COLORS)) {
  for (const [suffix, size] of [['', 'L'], ['-m', 'M'], ['-s', 'S']]) {
    const svg = lockupSvg(wordmark(EM, size), c, 'tun.zip');
    w(path.join(BRAND, `tunzip-wordmark${suffix}-${name}.svg`), svg);
  }
  // PNG at ~64 px tall: glyph renders ~35 px -> M glyph (also for the 2x, same display size).
  const svgM = lockupSvg(wordmark(EM, 'M'), c, 'tun.zip');
  png(svgM, path.join(PNG, `tunzip-wordmark-${name}.png`), { mode: 'height', value: 64 });
  png(svgM, path.join(PNG, `tunzip-wordmark-${name}@2x.png`), { mode: 'height', value: 128 });
  const mono = lockupSvg(monoLockup(EM), c, 'TUN.ZIP');
  w(path.join(BRAND, `tunzip-wordmark-mono-${name}.svg`), mono);
  png(mono, path.join(PNG, `tunzip-wordmark-mono-${name}.png`), { mode: 'height', value: 64 });
  png(mono, path.join(PNG, `tunzip-wordmark-mono-${name}@2x.png`), { mode: 'height', value: 128 });
}

// one-colour set: the same marks and lockups with the dot in the ring colour, for single-colour
// reproduction (one-ink print, stamps, pinned-tab / mask icons).
const ONE = path.join(BRAND, 'one-colour');
fs.mkdirSync(ONE, { recursive: true });
for (const [name, c] of Object.entries(COLORS)) {
  for (const size of ['L', 'M', 'S']) {
    w(path.join(ONE, `tunzip-mark-${size.toLowerCase()}-${name}-1c.svg`),
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64" role="img" aria-label="tun.zip">${glyphEls(size, c, c)}</svg>\n`);
  }
  for (const [suffix, size] of [['', 'L'], ['-m', 'M'], ['-s', 'S']]) {
    w(path.join(ONE, `tunzip-wordmark${suffix}-${name}-1c.svg`), lockupSvg(wordmark(EM, size), c, 'tun.zip', c));
  }
  w(path.join(ONE, `tunzip-wordmark-mono-${name}-1c.svg`), lockupSvg(monoLockup(EM), c, 'TUN.ZIP', c));
}

// app icons (1024 master): rounded square r = 22.5%, M glyph ink = 65% of the side.
function appIcon(bg, fg, side = 1024, { radius = 0.225, ink = 0.65, size = 'M' } = {}) {
  const rect = radius > 0
    ? `<rect width="${side}" height="${side}" rx="${fmt(side * radius)}" fill="${bg}"/>`
    : `<rect width="${side}" height="${side}" fill="${bg}"/>`;
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${side} ${side}" width="${side}" height="${side}">${rect}${glyphInk(size, fg, side / 2, side / 2, side * ink)}</svg>\n`;
}
const iconDark = appIcon('#000000', '#ffffff');
w(path.join(BRAND, 'tunzip-appicon-dark.svg'), iconDark);
w(path.join(BRAND, 'tunzip-appicon-light.svg'), appIcon('#ffffff', '#000000'));
png(iconDark, path.join(PNG, 'tunzip-appicon-dark-512.png'), { mode: 'width', value: 512 });
png(appIcon('#ffffff', '#000000'), path.join(PNG, 'tunzip-appicon-light-512.png'), { mode: 'width', value: 512 });

// ---- web outputs -----------------------------------------------------------
// favicon.svg: S glyph, black on light chrome, white on dark chrome, transparent; lapis dot deep / bright.
w(path.join(PUB, 'favicon.svg'),
  `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64">` +
  `<style>.s{stroke:#000}.f{fill:${LAPIS_DEEP}}@media (prefers-color-scheme:dark){.s{stroke:#fff}.f{fill:${LAPIS_BRIGHT}}}</style>` +
  glyphEls('S', '#000000', LAPIS_DEEP, true) + `</svg>\n`);

// favicon.ico: white S glyph on a black rounded square, 16/32/48.
const tmp = fs.mkdtempSync('/tmp/tzico-');
// glyph box = full square (ink 86.7%): the outer ring lands on whole pixels at 16/32 px.
const icoSvg = appIcon('#000000', '#ffffff', 64, { ink: 2 * INK_R / 64, size: 'S' });
const frames = [16, 32, 48].map((s) => {
  const f = path.join(tmp, `ico-${s}.png`);
  fs.writeFileSync(f, new Resvg(icoSvg, { fitTo: { mode: 'width', value: s }, background: 'rgba(0,0,0,0)' }).render().asPng());
  return f;
});
execFileSync(process.env.MAGICK || 'magick', [...frames, path.join(PUB, 'favicon.ico')]);
written.push(path.join(PUB, 'favicon.ico'));
for (const f of frames) fs.copyFileSync(f, path.join(BRAND, 'png', path.basename(f).replace('ico-', 'favicon-')));

// apple-touch-icon source: square black (iOS rounds it), white M glyph ink ~62%.
const appleSvg = appIcon('#000000', '#ffffff', 180, { radius: 0, ink: 0.62 });
w(path.join(ASSETS, 'apple-touch-icon.svg'), appleSvg);
png(appleSvg, path.join(PUB, 'apple-touch-icon.png'), { mode: 'width', value: 180 });
// manifest icons
png(iconDark, path.join(PUB, 'icon-192.png'), { mode: 'width', value: 192 });
png(iconDark, path.join(PUB, 'icon-512.png'), { mode: 'width', value: 512 });
const maskSvg = appIcon('#000000', '#ffffff', 512, { radius: 0, ink: 0.56 });
png(maskSvg, path.join(PUB, 'icon-512-maskable.png'), { mode: 'width', value: 512 });
w(path.join(PUB, 'site.webmanifest'), JSON.stringify({
  name: 'tunzip', short_name: 'tunzip', start_url: '/', display: 'browser',
  background_color: '#000000', theme_color: '#000000',
  icons: [
    { src: '/icon-192.png', sizes: '192x192', type: 'image/png' },
    { src: '/icon-512.png', sizes: '512x512', type: 'image/png' },
    { src: '/icon-512-maskable.png', sizes: '512x512', type: 'image/png', purpose: 'maskable' },
  ],
}, null, 2) + '\n');

// ---- OG card 1200x630 ---------------------------------------------------------
{
  const W = 1200, H = 630, X = 84; // 7% of 1200
  const big = glyphInk('L', '#1d1d1d', 1110, H / 2, 520);
  const wmEm = 96; // cap height ~67 px; glyph box 48 px -> L
  const wm = wordmark(wmEm, 'L', 0, 0);
  const wmBase = 252;
  const wmX = X - wm.bbox.x1; // align ink to x = 84
  const wmSvg = `<g transform="translate(${fmt(wmX)} ${wmBase})"><path fill="#ffffff" d="${wm.d}"/>${glyphAt('L', '#ffffff', wm.glyph.x, wm.glyph.y, wm.glyph.box)}</g>`;
  // tagline wrap to ~52% of width
  const tag = 'Free HTTPS tunnels for people and agents. Encrypted all the way to your machine.';
  const tSize = 31, maxW = W * 0.535, lead = 43;
  const words = tag.split(' '); const lines = []; let cur = '';
  for (const word of words) {
    const t = cur ? cur + ' ' + word : word;
    if (SG_REG.getAdvanceWidth(t, tSize, { kerning: true }) > maxW && cur) { lines.push(cur); cur = word; } else cur = t;
  }
  lines.push(cur);
  let tagD = '';
  lines.forEach((ln, i) => { tagD += layout(SG_REG, ln, X, wmBase + 76 + i * lead, tSize).d; });
  const mSize = 19;
  // Real command, lowercase exactly as typed; light 0.02em tracking.
  const mono = layout(PLEX, 'curl -fsSL https://tun.zip/install.sh | sh', X, H - 64, mSize, 0.02 * mSize);
  const og = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}">` +
    `<rect width="${W}" height="${H}" fill="#000000"/>${big}${wmSvg}` +
    `<path fill="#b8b8b8" d="${tagD}"/><path fill="#7d7d7d" d="${mono.d}"/></svg>\n`;
  w(path.join(ASSETS, 'og.svg'), og);
  console.log('og tagline lines:', lines);
}

// ---- GitHub social preview 1280x640 -------------------------------------------------
// Black wordmark (L glyph, deep lapis dot) centred on white; ink 50% of the width.
{
  const W = 1280, H = 640;
  const wm = wordmark(EM, 'L');
  const k = (W * 0.5) / (wm.bbox.x2 - wm.bbox.x1);
  const tx = W / 2 - k * (wm.bbox.x1 + wm.bbox.x2) / 2, ty = H / 2 - k * (wm.bbox.y1 + wm.bbox.y2) / 2;
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}">` +
    `<rect width="${W}" height="${H}" fill="#ffffff"/>` +
    `<g transform="translate(${fmt(tx)} ${fmt(ty)}) scale(${+k.toFixed(6)})"><path fill="#000000" d="${wm.d}"/>` +
    glyphAt('L', '#000000', wm.glyph.x, wm.glyph.y, wm.glyph.box) + `</g></svg>\n`;
  png(svg, path.join(BRAND, 'social-preview.png'), { mode: 'width', value: W });
}

fs.copyFileSync(new URL(import.meta.url).pathname, path.join(BRAND, 'source', 'build-brand.mjs'));
console.log(written.map((f) => path.relative(SITE, f)).join('\n'));
