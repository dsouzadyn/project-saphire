// Sapphire Static Site Script
// 1. Conditional Popover API polyfill (only loaded if native Popover is missing)
if (!Object.hasOwn(HTMLElement.prototype, "popover")) {
  import("https://unpkg.com/@oddbird/popover-polyfill@latest/dist/popover.min.js");
}

// 2. Dodo Payments Checkout URL configuration
// Replace the placeholder below with your live Dodo Payments Team/Pro checkout link once created.
const DODO_PRO_CHECKOUT_URL = "";

document.querySelectorAll("[data-dodo-pro]").forEach((el) => {
  if (DODO_PRO_CHECKOUT_URL) {
    el.setAttribute("href", DODO_PRO_CHECKOUT_URL);
    el.setAttribute("target", "_blank");
    el.setAttribute("rel", "noopener noreferrer");
  }
});

// 3. Responsive site navigation (measures natural inline width via ResizeObserver)
const header = document.querySelector(".site-header");
const inner = document.querySelector(".header-inner");
const menu = document.getElementById("site-menu");

if (header && inner && menu) {
  let lastCollapsedWidth = 0;

  const syncNav = () => {
    const currentlyWide = header.classList.contains("is-wide");
    if (!currentlyWide && inner.clientWidth <= lastCollapsedWidth) {
      return;
    }

    const wasOpen = !currentlyWide && menu.matches(":popover-open");
    header.classList.add("is-measuring", "is-wide");
    menu.removeAttribute("popover");

    const fits = inner.scrollWidth <= inner.clientWidth;

    if (!fits) {
      header.classList.remove("is-wide");
      menu.setAttribute("popover", "auto");
      lastCollapsedWidth = inner.clientWidth;
      if (wasOpen && typeof menu.showPopover === "function") {
        try {
          menu.showPopover();
        } catch {
          // ignore if polyfill not yet initialized
        }
      }
    } else {
      lastCollapsedWidth = 0;
    }

    requestAnimationFrame(() => header.classList.remove("is-measuring"));
  };

  const ro = new ResizeObserver(syncNav);
  ro.observe(header);
  ro.observe(menu);
  syncNav();

  // Close mobile popover when clicking an in-page anchor link
  menu.addEventListener("click", (e) => {
    if (
      !header.classList.contains("is-wide") &&
      e.target.closest("a") &&
      typeof menu.hidePopover === "function"
    ) {
      try {
        menu.hidePopover();
      } catch {
        // ignore
      }
    }
  });
}

// 4. Copy-to-clipboard button for install snippet
const copyBtn = document.querySelector("[data-copy-install]");
if (copyBtn) {
  copyBtn.addEventListener("click", async () => {
    const cmd = copyBtn.getAttribute("data-copy-install");
    try {
      await navigator.clipboard.writeText(cmd);
      const original = copyBtn.textContent;
      copyBtn.textContent = "Copied!";
      setTimeout(() => {
        copyBtn.textContent = original;
      }, 1800);
    } catch {
      copyBtn.textContent = "Copy manually";
    }
  });
}
