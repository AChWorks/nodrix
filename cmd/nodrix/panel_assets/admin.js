// Enhance the existing forms in place. Closing a sheet restores its exact
// inputs, including custom selectors and validation. No draft is serialized.
window.nxAdmin = (scope, signal) => {
  for (const box of scope.querySelectorAll("[data-admin-list]")) {
    const search = box.querySelector(".admin-local-search");
    if (!search) continue;
    const input = search.querySelector("input");
    const badge = box.querySelector(".admin-count");
    const status = search.querySelector("[role=status]");
    // Only read catalog labels. Editors can contain private configuration.
    const rows = Array.from(box.querySelectorAll("[data-admin-row]"), row => ({
      row, text: (row.querySelector(":scope > summary") || row).textContent.toLowerCase()
    }));
    const filter = () => {
      const query = input.value.trim().toLowerCase();
      let visible = 0;
      for (const {row,text} of rows) {
        row.hidden = !text.includes(query);
        if (!row.hidden) visible++;
      }
      badge.textContent = query ? visible + " / " + rows.length : rows.length;
      status.textContent = visible ? "" : status.dataset.empty;
    };
    input.addEventListener("input", filter, {signal});
    search.hidden = false;
    filter();
  }
  if (!window.HTMLDialogElement?.prototype.showModal) return;
  for (const trigger of scope.querySelectorAll("[data-admin-open], [data-admin-editor] > summary")) {
    // A header shortcut replaces only its own closed duplicate. There
    // is still a native disclosure for no-script and inline corrections.
    const linked = trigger.hash && document.getElementById(trigger.hash.slice(1));
    if (linked instanceof HTMLDetailsElement) {
      linked.classList.add("admin-launched");
      const nested = linked.querySelector("#test-permissions");
      if (nested) {
        // The permission check uses this same draft, including edited rows.
        // Reveal the parent before the shared fragment handler scrolls.
        scope.querySelector('a[href="#test-permissions"]')?.addEventListener("click", e => {
          if (!e.button && !e.ctrlKey && !e.altKey && !e.metaKey && !e.shiftKey) linked.open = true;
        }, {signal});
        if (nested.open) linked.open = true;
        nested.addEventListener("toggle", () => {
          if (nested.open) linked.open = true;
        }, {signal});
      }
    }
    trigger.addEventListener("click", event => {
      if (event.defaultPrevented || event.button || event.ctrlKey || event.altKey || event.metaKey || event.shiftKey) return;
      const editor = trigger.hash ? document.getElementById(trigger.hash.slice(1)) : trigger.parentElement;
      if (!editor || editor.closest("dialog")) return;
      const details = editor instanceof HTMLDetailsElement;
      // Inline error correction and direct hash navigation remain native.
      if (details && editor.open) return;
      const dialog = document.createElement("dialog");
      const close = document.createElement("button");
      const head = document.createElement("header");
      const title = document.createElement("h2");
      const original = editor.querySelector(":scope > summary, :scope > h2");
      title.textContent = (original || trigger).textContent.trim();
      dialog.className = "admin-dialog";
      dialog.setAttribute("aria-label", title.textContent);
      close.type = "button";
      close.textContent = trigger.dataset.close || editor.dataset.close;
      close.addEventListener("click", () => dialog.close());
      head.append(title, close);
      dialog.append(head);
      editor.before(dialog);
      dialog.append(editor);
      if (details) editor.open = true;
      const restore = () => {
        if (details) editor.open = false;
        dialog.replaceWith(editor);
        if (trigger.isConnected) trigger.focus({preventScroll:true});
      };
      try { dialog.showModal(); }
      catch {
        restore();
        if (linked) {
          linked.classList.remove("admin-launched");
          if (details) editor.open = true;
        }
        return;
      }
      event.preventDefault();
      dialog.addEventListener("click", e => {
        if (e.target.closest("[data-admin-dismiss]")) {
          e.preventDefault();
          dialog.close();
        }
      });
      dialog.addEventListener("close", restore, {once:true});
    }, {signal});
  }
};
