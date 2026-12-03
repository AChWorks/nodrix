"use strict";
try {
  const theme = localStorage.getItem("nodrix-theme");
  if (theme === "dark" || theme === "light") document.documentElement.dataset.theme = theme;
} catch (_) {}
document.getElementById("theme")?.addEventListener("click", () => {
  const root = document.documentElement;
  const dark = root.dataset.theme === "dark" || (!root.dataset.theme && matchMedia("(prefers-color-scheme: dark)").matches);
  root.dataset.theme = dark ? "light" : "dark";
  try { localStorage.setItem("nodrix-theme", root.dataset.theme); } catch (_) {}
});
document.getElementById("nav-toggle")?.addEventListener("click", event => {
  const nav = document.getElementById("navigation");
  const open = event.currentTarget.getAttribute("aria-expanded") !== "true";
  nav.dataset.open = String(open);
  event.currentTarget.setAttribute("aria-expanded", String(open));
});
for (const form of document.querySelectorAll(".busy-form")) {
  form.addEventListener("submit", event => {
    if (form.dataset.submitted === "true") { event.preventDefault(); return; }
    form.dataset.submitted = "true";
    const message = document.createElement("p");
    message.className = "working-msg"; message.setAttribute("role", "status");
    message.textContent = form.dataset.working || "";
    form.appendChild(message);
    for (const button of form.querySelectorAll("button[type=submit],button:not([type])")) button.disabled = true;
  });
}
addEventListener("pageshow", event => {
  if (!event.persisted) return;
  for (const form of document.querySelectorAll(".busy-form")) {
    delete form.dataset.submitted;
    for (const button of form.querySelectorAll("button[type=submit],button:not([type])")) button.disabled = false;
    form.querySelector(".working-msg")?.remove();
  }
});

for (const select of document.querySelectorAll("[data-selection-preview]")) {
  const preview = document.getElementById(select.dataset.selectionPreview);
  if (!preview) continue;
  const update = () => { preview.textContent = select.value ? (select.selectedOptions[0]?.textContent || "") : ""; };
  select.addEventListener("change", update);
  update();
}
(document.getElementById("panel-error") || document.getElementById("operation-notice") || document.getElementById("operation-preview"))?.focus({preventScroll:false});

// Optional composed dependencies use the same structured fields. No
// arbitrary count limit or hidden JSON representation in the form.
for (const button of document.querySelectorAll("[data-add-probe-dependency]")) {
  const fieldset = button.closest("fieldset");
  const list = fieldset.querySelector("[data-probe-dependency-list]");
  const template = fieldset.querySelector("[data-probe-dependency-template]");
  button.addEventListener("click", () => {
    const row = template.content.cloneNode(true);
    const first = row.querySelector("input");
    list.appendChild(row);
    first?.focus();
  });
  list.addEventListener("click", event => {
    const remove = event.target.closest("[data-remove-probe-dependency]");
    if (!remove) return;
    remove.closest("[data-probe-dependency-row]")?.remove();
    button.focus();
  });
}
