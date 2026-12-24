"use strict";

async function getJSON(url, signal) {
  const response = await fetch(url, { signal, headers: { Accept: "application/json" } });
  if (!response.ok) throw new Error("Lookup failed");
  return response.json();
}

let repositories;
async function findRepositories(query) {
  repositories ??= await getJSON("/api/v1/repositories");
  const names = repositories.repositories
    .filter(repo => (repo.config?.type ?? repo.type) === "hosted" && repo.name.toLowerCase().includes(query.toLowerCase()))
    .map(repo => repo.name);
  return { names };
}

async function findPackages(query, signal, offset) {
  const params = new URLSearchParams({ q: query, offset: String(offset) });
  const data = await getJSON("/api/v1/search?" + params, signal);
  return { names: data.results.map(result => result.name), next: data.next_offset };
}

function setupPicker(picker, lookup) {
  const input = picker.querySelector("input[type=search]");
  const results = picker.querySelector(".picker-results");
  const status = picker.querySelector("[role=status]");
  const seen = new Set();
  let pending;
  let timer;

  function close() {
    clearTimeout(timer);
    pending?.abort();
    results.hidden = true;
    results.replaceChildren();
    status.textContent = "";
    seen.clear();
  }

  async function search(offset = 0) {
    pending?.abort();
    const request = new AbortController();
    pending = request;
    status.textContent = "Searching…";
    try {
      const { names, next } = await lookup(input.value.trim(), request.signal, offset);
      if (request.signal.aborted) return;
      results.querySelector(".picker-more")?.remove();
      let firstNew;
      for (const name of names) {
        if (seen.has(name)) continue;
        seen.add(name);
        const option = document.createElement("button");
        option.type = "button";
        option.textContent = name;
        option.addEventListener("click", () => {
          input.value = name;
          input.focus();
          close();
        });
        results.append(option);
        firstNew ??= option;
      }
      if (next) {
        const more = document.createElement("button");
        more.type = "button";
        more.className = "picker-more";
        more.textContent = "More packages";
        more.addEventListener("click", () => search(next));
        results.append(more);
        firstNew ??= more;
      }
      results.hidden = !results.childElementCount;
      status.textContent = results.hidden ? "No matches found." : "";
      if (offset) (firstNew ?? input).focus();
    } catch {
      if (!request.signal.aborted) status.textContent = "Could not load options. Try searching again.";
    }
  }

  input.addEventListener("focus", () => {
    if (results.hidden && !input.value) search();
  });
  input.addEventListener("input", () => {
    close();
    timer = setTimeout(search, 200);
  });
  picker.addEventListener("focusout", event => {
    if (!picker.contains(event.relatedTarget)) close();
  });
  picker.addEventListener("keydown", event => {
    if (event.key === "Escape") {
      event.preventDefault();
      input.focus();
      close();
      return;
    }
    if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
    event.preventDefault();
    if (results.hidden) {
      clearTimeout(timer);
      search();
      return;
    }
    const options = Array.from(results.querySelectorAll("button"));
    const index = options.indexOf(event.target);
    const target = event.key === "ArrowDown" ? options[index + 1] : options[index - 1];
    (target ?? input).focus();
  });
}

const [repoPicker, packagePicker] = document.querySelectorAll("[data-picker]");
setupPicker(repoPicker, findRepositories);
setupPicker(packagePicker, findPackages);
