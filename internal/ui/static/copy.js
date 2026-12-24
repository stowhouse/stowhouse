"use strict";

// Copy buttons of the CLI setup page. Each button names the element whose
// text it copies in data-copy. The buttons are hidden in the HTML and
// shown here, so without script (or without the clipboard API, which
// needs a secure context) the page has no dead buttons: the text is
// selectable.
if (navigator.clipboard?.writeText) {
  for (const button of document.querySelectorAll("button[data-copy]")) {
    const source = document.getElementById(button.dataset.copy);
    const status = button.parentElement.querySelector("[role=status]");
    if (!source) continue;
    button.hidden = false;
    button.addEventListener("click", async () => {
      let message = "Copied";
      try {
        await navigator.clipboard.writeText(source.textContent);
      } catch {
        message = "Not copied: select the text instead";
      }
      if (status) status.textContent = message;
    });
  }
}
