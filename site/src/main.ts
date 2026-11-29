import "./styles/main.css";

type DetectedOs = "macos" | "linux" | "windows";

interface GithubAsset {
  name: string;
  browser_download_url: string;
  size: number;
}

interface GithubRelease {
  tag_name: string;
  html_url: string;
  published_at?: string;
  assets?: GithubAsset[];
}

const REPO_URL = "https://github.com/BaseDatum/tunzip";
const RELEASES_PAGE = `${REPO_URL}/releases/latest`;
const RELEASES_API = "https://api.github.com/repos/BaseDatum/tunzip/releases/latest";

const TARGET_SPECS: ReadonlyArray<{
  match: string;
  platform: string;
  target: string;
  format: string;
  notes: string;
}> = [
  {
    match: "aarch64-apple-darwin",
    platform: "macOS (Apple Silicon)",
    target: "aarch64-apple-darwin",
    format: ".tar.gz",
    notes: "Signed & notarized binary",
  },
  {
    match: "x86_64-apple-darwin",
    platform: "macOS (Intel)",
    target: "x86_64-apple-darwin",
    format: ".tar.gz",
    notes: "Signed & notarized binary",
  },
  {
    match: "x86_64-unknown-linux-musl",
    platform: "Linux (x86_64)",
    target: "x86_64-unknown-linux-musl",
    format: ".tar.gz",
    notes: "Static musl binary",
  },
  {
    match: "aarch64-unknown-linux-musl",
    platform: "Linux (ARM64)",
    target: "aarch64-unknown-linux-musl",
    format: ".tar.gz",
    notes: "Static musl binary",
  },
  {
    match: "x86_64-pc-windows-msvc",
    platform: "Windows (x64)",
    target: "x86_64-pc-windows-msvc",
    format: ".zip",
    notes: "Standalone tunzip.exe",
  },
];

function detectOs(): DetectedOs {
  const nav = navigator as Navigator & { userAgentData?: { platform?: string } };
  const raw = (nav.userAgentData?.platform ?? navigator.userAgent ?? "").toLowerCase();
  if (raw.includes("win")) return "windows";
  if (raw.includes("linux") || raw.includes("x11")) return "linux";
  return "macos";
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "—";
  if (bytes < 1024) return `${bytes} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(1)} KB`;
  return `${(kb / 1024).toFixed(2)} MB`;
}

function setupMobileNav(): void {
  const toggle = document.querySelector<HTMLButtonElement>("[data-nav-toggle]");
  const drawer = document.querySelector<HTMLElement>("[data-mobile-drawer]");
  if (!toggle || !drawer) return;

  toggle.addEventListener("click", () => {
    const open = drawer.classList.toggle("is-open");
    toggle.setAttribute("aria-expanded", String(open));
    toggle.textContent = open ? "Close" : "Menu";
  });

  drawer.querySelectorAll("a").forEach((link) => {
    link.addEventListener("click", () => {
      drawer.classList.remove("is-open");
      toggle.setAttribute("aria-expanded", "false");
      toggle.textContent = "Menu";
    });
  });
}

function setupTabGroup(root: HTMLElement, defaultKey?: string): void {
  const tabs = Array.from(root.querySelectorAll<HTMLButtonElement>('[role="tab"]'));
  const panels = Array.from(root.querySelectorAll<HTMLElement>('[role="tabpanel"]'));
  if (tabs.length === 0) return;

  const activate = (key: string) => {
    for (const tab of tabs) {
      const active = tab.dataset.tab === key;
      tab.setAttribute("aria-selected", String(active));
      tab.tabIndex = active ? 0 : -1;
    }
    for (const panel of panels) {
      panel.hidden = panel.dataset.panel !== key;
    }
  };

  for (const tab of tabs) {
    tab.addEventListener("click", () => {
      if (tab.dataset.tab) activate(tab.dataset.tab);
    });
    tab.addEventListener("keydown", (event) => {
      const idx = tabs.indexOf(tab);
      if (event.key === "ArrowRight") {
        event.preventDefault();
        const next = tabs[(idx + 1) % tabs.length];
        next.focus();
        if (next.dataset.tab) activate(next.dataset.tab);
      } else if (event.key === "ArrowLeft") {
        event.preventDefault();
        const prev = tabs[(idx - 1 + tabs.length) % tabs.length];
        prev.focus();
        if (prev.dataset.tab) activate(prev.dataset.tab);
      }
    });
  }

  if (defaultKey && tabs.some((t) => t.dataset.tab === defaultKey)) {
    activate(defaultKey);
  }
}

function setupCopyButtons(): void {
  document.querySelectorAll<HTMLButtonElement>("[data-copy]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const targetId = btn.dataset.copyTarget;
      const text = targetId
        ? (document.getElementById(targetId)?.textContent?.trim() ?? "")
        : (btn.dataset.copy ?? "");
      if (!text) return;

      const original = btn.textContent ?? "Copy";
      try {
        await navigator.clipboard.writeText(text);
        btn.textContent = "Copied";
        btn.classList.add("is-copied");
      } catch {
        btn.textContent = "Select & Copy";
      }
      window.setTimeout(() => {
        btn.textContent = original;
        btn.classList.remove("is-copied");
      }, 1500);
    });
  });
}

function applyOsDefaults(os: DetectedOs): void {
  const heroCmd = document.getElementById("hero-install-cmd");
  const heroBadge = document.getElementById("hero-os-label");
  const osNote = document.getElementById("install-os-detected");

  const cmd =
    os === "windows"
      ? "irm https://tun.zip/install.ps1 | iex"
      : "curl -fsSL https://tun.zip/install.sh | sh";

  if (heroCmd) heroCmd.textContent = cmd;
  if (heroBadge) {
    heroBadge.textContent =
      os === "windows" ? "WINDOWS DETECTED" : os === "linux" ? "LINUX DETECTED" : "MACOS DETECTED";
  }
  if (osNote) {
    const label = os === "windows" ? "Windows" : os === "linux" ? "Linux" : "macOS";
    osNote.textContent = `Detected ${label} — showing recommended installer`;
  }

  const installTabs = document.getElementById("install-tabs");
  if (installTabs) {
    setupTabGroup(installTabs, os === "windows" ? "windows" : "shell");
  }
}

function renderFallbackDownloads(statusEl: HTMLElement, tbody: HTMLElement, reason: string): void {
  statusEl.innerHTML = `${reason} · <a class="inline-link" href="${RELEASES_PAGE}" target="_blank" rel="noopener noreferrer">Browse GitHub Releases</a>`;
  tbody.innerHTML = TARGET_SPECS.map(
    (spec) => `
      <tr>
        <td><strong>${spec.platform}</strong></td>
        <td><code>${spec.target}</code></td>
        <td>${spec.notes}</td>
        <td><a class="inline-link" href="${RELEASES_PAGE}" target="_blank" rel="noopener noreferrer">Releases (${spec.format})</a></td>
      </tr>
    `
  ).join("");
}

async function loadLatestRelease(): Promise<void> {
  const statusEl = document.getElementById("release-status");
  const tbody = document.getElementById("release-tbody");
  const verifyEl = document.getElementById("release-verify");
  if (!statusEl || !tbody) return;

  const controller = new AbortController();
  const timeout = window.setTimeout(() => controller.abort(), 5000);

  try {
    const res = await fetch(RELEASES_API, {
      headers: { Accept: "application/vnd.github+json" },
      signal: controller.signal,
    });
    window.clearTimeout(timeout);

    if (!res.ok) {
      renderFallbackDownloads(
        statusEl,
        tbody,
        res.status === 404 ? "First release pending" : `GitHub API (${res.status})`
      );
      return;
    }

    const release = (await res.json()) as GithubRelease;
    const assets = release.assets ?? [];
    const dateStr = release.published_at ? release.published_at.slice(0, 10) : "";
    const releaseUrl = release.html_url || RELEASES_PAGE;

    statusEl.innerHTML = `Latest: <a class="inline-link" href="${releaseUrl}" target="_blank" rel="noopener noreferrer"><code>${release.tag_name}</code></a>${dateStr ? ` (${dateStr})` : ""}`;

    const rows = TARGET_SPECS.map((spec) => {
      const asset = assets.find(
        (a) =>
          a.name.includes(spec.target) &&
          (a.name.endsWith(".tar.gz") || a.name.endsWith(".zip")) &&
          !a.name.endsWith(".minisig")
      );
      const linkHtml = asset
        ? `<a class="inline-link" href="${asset.browser_download_url}"><code>${asset.name}</code></a> <span class="t-dim">(${formatBytes(asset.size)})</span>`
        : `<a class="inline-link" href="${releaseUrl}" target="_blank" rel="noopener noreferrer">GitHub Release (${spec.format})</a>`;
      return `
        <tr>
          <td><strong>${spec.platform}</strong></td>
          <td><code>${spec.target}</code></td>
          <td>${spec.notes}</td>
          <td>${linkHtml}</td>
        </tr>
      `;
    });

    tbody.innerHTML = rows.join("");

    if (verifyEl) {
      const sums = assets.find((a) => a.name === "SHA256SUMS");
      const sig = assets.find((a) => a.name === "SHA256SUMS.minisig");
      const extras: string[] = [];
      if (sums) {
        extras.push(`<a class="inline-link" href="${sums.browser_download_url}">SHA256SUMS</a>`);
      }
      if (sig) {
        extras.push(`<a class="inline-link" href="${sig.browser_download_url}">SHA256SUMS.minisig</a>`);
      }
      if (extras.length > 0) {
        verifyEl.innerHTML = `Integrity artifacts: ${extras.join(" · ")} · Sigstore build-provenance attestation on GitHub.`;
      }
    }
  } catch {
    window.clearTimeout(timeout);
    renderFallbackDownloads(statusEl, tbody, "Offline / fallback links");
  }
}

function init(): void {
  setupMobileNav();
  const os = detectOs();
  applyOsDefaults(os);

  const mcpTabs = document.getElementById("mcp-tabs");
  if (mcpTabs) setupTabGroup(mcpTabs, "claude");

  setupCopyButtons();
  void loadLatestRelease();
}

init();
