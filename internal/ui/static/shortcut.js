"use strict";

// The package search shortcut (ADR 0015): Cmd+K on Apple platforms, Ctrl+K
// elsewhere, moves focus to the top-bar search box from any page. Escape in
// the box gives focus back. The script makes no request and changes nothing
// about the form, which submits to /ui/search with or without it.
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

  input.setAttribute("aria-keyshortcuts", apple ? "Meta+K" : "Control+K");
  if (hint) {
    hint.textContent = apple ? "\u2318K" : "Ctrl K";
    hint.hidden = false;
    form.classList.add("has-key");
  }

  document.addEventListener("keydown", event => {
    if (event.defaultPrevented || event.isComposing) return;
    // Ctrl+K on Apple platforms deletes to the end of the line in a text
    // field, so only the platform's own modifier counts.
    const modifier = apple
      ? event.metaKey && !event.ctrlKey
      : event.ctrlKey && !event.metaKey;
    if (!modifier || event.altKey || event.shiftKey || event.key.toLowerCase() !== "k") return;
    event.preventDefault();
    if (document.activeElement !== input) {
      before = [];
      for (let el = document.activeElement; el && el !== document.body && el !== document.documentElement; el = el.parentElement) {
        before.push(el);
      }
    }
    input.focus();
    input.select();
  });

  input.addEventListener("keydown", event => {
    if (event.key !== "Escape" || event.isComposing || input.value !== "") return;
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
