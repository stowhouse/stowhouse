"use strict";

// Global progressive enhancements for the stowhouse UI (ADR 0015).
// Makes zero network requests and works strictly within the page CSP.
(() => {
  // 1. Theme switcher (System / Light / Dark).
  const THEME_KEY = "stowhouse-theme";
  const THEME_ORDER = ["auto", "light", "dark"];
  const THEME_LABELS = {
    auto: ["Theme: Auto", "Theme: Auto (follows system). Switch to Light"],
    light: ["Theme: Light", "Theme: Light. Switch to Dark"],
    dark: ["Theme: Dark", "Theme: Dark. Switch to Auto"],
  };

  function readStorage(key) {
    try {
      return localStorage.getItem(key);
    } catch {
      return null;
    }
  }

  function writeStorage(key, value) {
    try {
      if (value === null) localStorage.removeItem(key);
      else localStorage.setItem(key, value);
    } catch {}
  }

  function applyTheme(mode) {
    if (mode === "light" || mode === "dark") {
      document.documentElement.dataset.theme = mode;
    } else {
      delete document.documentElement.dataset.theme;
    }
  }

  let theme = readStorage(THEME_KEY);
  if (theme !== "light" && theme !== "dark") theme = "auto";
  applyTheme(theme);

  const statusbar = document.querySelector(".statusbar");
  if (statusbar) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "theme-toggle quiet";
    const syncButton = () => {
      const [label, aria] = THEME_LABELS[theme];
      btn.textContent = label;
      btn.setAttribute("aria-label", aria);
    };
    syncButton();
    btn.addEventListener("click", () => {
      theme = THEME_ORDER[(THEME_ORDER.indexOf(theme) + 1) % THEME_ORDER.length];
      applyTheme(theme);
      writeStorage(THEME_KEY, theme === "auto" ? null : theme);
      syncButton();
    });
    statusbar.appendChild(btn);
  }

  // 2. Package search shortcut: Cmd/Ctrl+K or `/` focuses #jump-q; Escape blurs it.
  (() => {
    const input = document.getElementById("jump-q");
    if (!input) return;
    const form = input.closest("form");
    const hint = form?.querySelector(".jump-key");
    const platform = navigator.userAgentData?.platform || navigator.platform || "";
    const apple = /mac|iphone|ipad|ipod/i.test(platform);
    // Where focus was when the shortcut ran, innermost first: the focused
    // element and its ancestors. A page's own script may remove the element
    // once it loses focus, and then an ancestor still stands for the place.
    let before = [];

    input.setAttribute("aria-keyshortcuts", (apple ? "Meta+K" : "Control+K") + " /");
    if (hint) {
      hint.textContent = apple ? "\u2318K" : "Ctrl K";
      hint.hidden = false;
      form.classList.add("has-key");
    }

    function isEditable(el) {
      if (!el) return false;
      const tag = el.tagName;
      return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || el.isContentEditable;
    }

    function focusSearch() {
      if (document.activeElement !== input) {
        before = [];
        for (let el = document.activeElement; el && el !== document.body && el !== document.documentElement; el = el.parentElement) {
          before.push(el);
        }
      }
      input.focus();
      input.select();
    }

    document.addEventListener("keydown", event => {
      if (event.defaultPrevented || event.isComposing) return;
      // Ctrl+K on Apple platforms deletes to the end of the line in a text
      // field, so only the platform's own modifier counts.
      const modifier = apple
        ? event.metaKey && !event.ctrlKey
        : event.ctrlKey && !event.metaKey;
      const isModK = modifier && !event.altKey && !event.shiftKey && event.key.toLowerCase() === "k";
      const isSlash = event.key === "/" && !event.metaKey && !event.ctrlKey && !event.altKey && !isEditable(document.activeElement);
      if (!isModK && !isSlash) return;
      event.preventDefault();
      focusSearch();
    });

    input.addEventListener("keydown", event => {
      if (event.key !== "Escape" || event.isComposing) return;
      // Handled here: the same key press must not also dismiss a popover
      // that focus is about to return to.
      event.preventDefault();
      const places = before;
      input.blur();
      restore(places);
    });

    // Focus that leaves the box any other way (Tab, a click) forgets the
    // saved place, so a later Escape does not jump to it. The box also gets
    // a blur event when the window loses focus; it is still the active
    // element then, and the place is kept.
    input.addEventListener("blur", () => {
      if (document.activeElement !== input) before = [];
    });

    const focusable = "a[href], button, input, select, textarea, [tabindex]";

    function restore(places) {
      for (const el of places) {
        if (!el.isConnected) continue;
        if (focus(el)) return;
        // An ancestor of a removed element: its first control that takes
        // focus, such as the field whose results were cleared.
        for (const inner of el.querySelectorAll(focusable)) {
          if (inner !== input && focus(inner)) return;
        }
      }
    }

    function focus(el) {
      el.focus();
      return document.activeElement === el;
    }
  })();

  // 3. Sidebar <details> collapse persistence.
  (() => {
    const NAV_KEY = "stowhouse-nav-collapsed";
    const groups = document.querySelectorAll(".mainnav details");
    if (!groups.length) return;

    const collapsed = new Set();
    const raw = readStorage(NAV_KEY);
    if (raw) {
      try {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) {
          for (const id of parsed) {
            if (typeof id === "string") collapsed.add(id);
          }
        }
      } catch {}
    }

    for (const details of groups) {
      const heading = details.querySelector("summary h2[id]");
      if (!heading) continue;
      const id = heading.id;
      if (collapsed.has(id) && !details.querySelector('[aria-current="page"]')) {
        details.open = false;
      }
      details.addEventListener("toggle", () => {
        if (details.open) collapsed.delete(id);
        else collapsed.add(id);
        writeStorage(NAV_KEY, JSON.stringify([...collapsed]));
      });
    }
  })();

  // 4. Universal [data-copy] copy buttons.
  (() => {
    async function copyText(text) {
      if (navigator.clipboard?.writeText) {
        try {
          await navigator.clipboard.writeText(text);
          return true;
        } catch {}
      }
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.className = "visually-hidden";
      document.body.appendChild(ta);
      ta.select();
      let ok = false;
      try {
        ok = document.execCommand("copy");
      } catch {}
      ta.remove();
      return ok;
    }

    for (const btn of document.querySelectorAll("button[data-copy]")) {
      const targetId = btn.dataset.copy;
      if (!targetId) continue;
      const source = document.getElementById(targetId);
      if (!source) continue;
      btn.hidden = false;
      const originalText = btn.textContent;
      let timer = 0;
      btn.addEventListener("click", async () => {
        const text = source.tagName === "TEXTAREA" || source.tagName === "INPUT"
          ? source.value
          : source.textContent.trim();
        const ok = await copyText(text);
        const status = btn.parentElement?.querySelector(".copy-status");
        if (ok) {
          btn.textContent = "Copied";
          clearTimeout(timer);
          timer = setTimeout(() => {
            btn.textContent = originalText;
          }, 1800);
          if (status) status.textContent = "Copied";
        } else if (status) {
          status.textContent = "Not copied: select the text instead";
        }
      });
    }
  })();

  // 5. Dismissible .notice banners.
  for (const notice of document.querySelectorAll(".notice")) {
    if (notice.querySelector(".notice-close")) continue;
    const close = document.createElement("button");
    close.type = "button";
    close.className = "notice-close";
    close.setAttribute("aria-label", "Dismiss notice");
    close.textContent = "\u00d7";
    close.addEventListener("click", () => notice.remove());
    notice.appendChild(close);
  }
})();
