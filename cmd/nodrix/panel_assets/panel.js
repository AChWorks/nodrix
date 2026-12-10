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
function bindRepeatRows(add, listSelector, templateSelector, rowSelector, removeSelector) {
for (const button of document.querySelectorAll(add)) {
  const fieldset = button.closest("fieldset");
  const list = fieldset.querySelector(listSelector);
  const template = fieldset.querySelector(templateSelector);
  button.addEventListener("click", () => {
    const row = template.content.cloneNode(true);
    const first = row.querySelector("input");
    list.appendChild(row);
    first?.focus();
  });

}
for (const list of document.querySelectorAll(listSelector)) {
  list.addEventListener("click", event => {
    const remove = event.target.closest(removeSelector);
    if (!remove || remove.closest(listSelector) !== list) return;
    remove.closest(rowSelector)?.remove();
    const fieldset = list.closest("fieldset");
    (fieldset?.querySelector(add) || fieldset?.querySelector("a,button,input"))?.focus();
  });
}
}
bindRepeatRows("[data-add-probe-dependency]", "[data-probe-dependency-list]", "[data-probe-dependency-template]", "[data-probe-dependency-row]", "[data-remove-probe-dependency]");
bindRepeatRows("[data-repeat-add]", "[data-repeat-list]", "[data-repeat-template]", "[data-repeat-row]", "[data-repeat-remove]");

// Disable only fields belonging to the inactive role or link mode.
// Without JavaScript the server still validates the selected native intent.
for (const section of document.querySelectorAll("[data-operation-when]")) {
  const [name, value] = section.dataset.operationWhen.split(":");
  const select = section.closest("form")?.elements.namedItem(name);
  if (!select) continue;
  const update = () => {
    const active = select.value === value;
    section.hidden = !active;
    section.disabled = !active;
    for (const input of section.querySelectorAll("[data-required-when-active]")) input.required = active;
  };
  select.addEventListener("change", update);
  update();
}

// The two SSH peers have independent auth choices. Disable inactive
// secret fields rather than merely hiding them, so they are not sent.
for (const section of document.querySelectorAll("[data-auth-when]")) {
  const [name, values] = section.dataset.authWhen.split(":");
  const select = section.closest("form")?.elements.namedItem(name);
  if (!select) continue;
  const update = () => {
    const active = values.split(",").includes(select.value);
    section.hidden = !active;
    section.disabled = !active;
    for (const input of section.querySelectorAll("[data-required-when-active]")) input.required = active;
  };
  select.addEventListener("change", update);
  update();
}

// Presentation only: the server still receives and validates the same values.
// Hidden optional controls keep their values when a user switches back.
for (const section of document.querySelectorAll("[data-display-when]")) {
  const [name, values] = section.dataset.displayWhen.split(":");
  const control = section.closest("form")?.elements.namedItem(name);
  if (!control) continue;
  const update = () => {
    const active = values.split(",").includes(control.value);
    section.hidden = !active;
    // Probe-specific values that are invalid for the selected protocol must
    // not be submitted. Re-enabling restores the unsaved input.
    if (section.hasAttribute("data-omit-when-hidden"))
      for (const input of section.querySelectorAll("input,select,textarea")) input.disabled = !active;
  };
  control.addEventListener("change", update);
  addEventListener("pageshow", update);
  update();
}

// A configured draft belongs to the submitted endpoint/path selection.
for (const form of document.querySelectorAll("[data-connection-selection]")) {
  const configuration = document.querySelector("[data-connection-configuration]");
  const notice = document.querySelector("[data-selection-changed]");
  if (!configuration || !notice) continue;
  const key = values => {
    return JSON.stringify(["node_a", "node_b", "connectivity", "transfer",
      ...(values.get("connectivity") === "new" ? ["mode"] : [])].map(name => values.get(name)));
  };
  const draftForm = configuration.querySelector("form");
  if (!draftForm) continue;
  const initial = key(new FormData(draftForm));
  const update = () => {
    const changed = initial !== key(new FormData(form));
    configuration.hidden = changed;
    notice.hidden = !changed;
  };
  form.addEventListener("input", update);
  form.addEventListener("change", update);
  addEventListener("pageshow", update);
  update();
}
