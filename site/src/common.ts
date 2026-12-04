// Shared by every page: the nav menu toggle and copy buttons.
export function initCommon(): void {
  const toggle = document.querySelector<HTMLButtonElement>("[data-nav-toggle]");
  const links = document.getElementById("nav-links");
  if (toggle && links) {
    toggle.addEventListener("click", () => {
      const open = links.classList.toggle("open");
      toggle.setAttribute("aria-expanded", String(open));
      toggle.textContent = open ? "Close" : "Menu";
    });
    links.addEventListener("click", (e) => {
      if ((e.target as Element).closest("a") && links.classList.contains("open")) toggle.click();
    });
  }

  document.querySelectorAll<HTMLButtonElement>("[data-copy]").forEach((btn) => {
    const label = btn.textContent ?? "Copy";
    let timer = 0;
    btn.addEventListener("click", async () => {
      const text = btn.dataset.copy ?? "";
      let ok = true;
      try {
        await navigator.clipboard.writeText(text);
      } catch {
        ok = fallbackCopy(text);
      }
      btn.textContent = ok ? "Copied" : "Press ⌘C";
      btn.classList.toggle("done", ok);
      clearTimeout(timer);
      timer = window.setTimeout(() => {
        btn.textContent = label;
        btn.classList.remove("done");
      }, 1500);
    });
  });
}

function fallbackCopy(text: string): boolean {
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.setAttribute("readonly", "");
  ta.style.cssText = "position:fixed;opacity:0;top:0;left:0";
  document.body.appendChild(ta);
  ta.select();
  let ok = false;
  try {
    ok = document.execCommand("copy");
  } catch {
    ok = false;
  }
  ta.remove();
  return ok;
}
