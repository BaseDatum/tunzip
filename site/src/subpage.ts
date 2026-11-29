import "./styles/main.css";

const toggle = document.querySelector<HTMLButtonElement>("[data-nav-toggle]");
const drawer = document.querySelector<HTMLElement>("[data-mobile-drawer]");
if (toggle && drawer) {
  toggle.addEventListener("click", () => {
    const open = drawer.classList.toggle("is-open");
    toggle.setAttribute("aria-expanded", String(open));
    toggle.textContent = open ? "Close" : "Menu";
  });
}

document.querySelectorAll<HTMLButtonElement>("[data-copy]").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const text = btn.dataset.copy ?? "";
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
