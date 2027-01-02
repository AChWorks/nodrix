// The server owns the filtered, sorted result and 100-row pages. Expose the
// whole current page when scripts are disabled or progressive setup fails.
(() => {
  let opened;

  window.nxInventory = (scope, signal) => {
    const listen = (el, name, fn, options) =>
      el.addEventListener(name, fn, {...options, signal});
    const key = window.navigation?.currentEntry?.key;
    const source = location.href;

    // Restore the exact previous query on explicit detail -> list links.
    // Do not persist search strings, labels or identifiers in browser storage.
    for (const back of scope.querySelectorAll("[data-inventory-back]")) {
      const last = opened;
      if (!last || last.kind !== back.dataset.inventoryBack ||
          last.detail !== location.pathname + location.search ||
          new URL(back.href).pathname !== new URL(last.source).pathname) continue;
      back.href = last.source;
      listen(back, "click", e => {
        if (!last.key || !ordinaryClick(e)) return;
        const nav = window.navigation;
        const prior = nav?.entries().find(entry => entry.index === nav.currentEntry.index - 1);
        if (prior?.key !== last.key || prior.url !== last.source) return;
        e.preventDefault();
        history.back();
      });
    }
    function ordinaryClick(e) {
      return e.button === 0 && !e.defaultPrevented &&
        !e.ctrlKey && !e.metaKey && !e.altKey && !e.shiftKey;
    }

    for (const root of scope.querySelectorAll("[data-inventory]")) {
      const kind = root.dataset.inventory;
      const viewport = root.querySelector(".nx-window");
      if (!viewport) continue;
      const controls = root.querySelector("[data-inventory-step]");
      const select = controls?.querySelector("select");
      const footer = root.querySelector("[data-inventory-footer]");
      const rows = [...viewport.querySelectorAll("tr[data-inventory-row]")];
      const more = footer?.querySelector("[data-inventory-more]");
      const range = footer?.querySelector("[data-inventory-range]");
      const groups = viewport.querySelectorAll("tr[data-path-group]");
      const offset = Number(footer?.dataset.offset || 0);
      const saved = history.state?.nxInventory;
      const restored = saved?.kind === kind && saved.offset === offset ? saved :
        opened?.source === source && opened.position.offset === offset ? opened.position : null;
      let step = Number(select?.value || 10);
      let shown = 0;
      let previous = 0;

      const position = () => ({kind, offset, step, shown, top:viewport.scrollTop, left:viewport.scrollLeft});
      const remember = () => {
        if (signal.aborted || location.href !== source ||
            (key && window.navigation?.currentEntry?.key !== key)) return;
        try {
          history.replaceState({...history.state, nxInventory:position()}, "");
        } catch { /* Browser storage policy. Native links still work. */ }
      };
      listen(root, "click", e => {
        const link = e.target.closest("a[href]");
        if (!link || !ordinaryClick(e)) return;
        remember();
        if (!link.hasAttribute("data-inventory-open")) return;
        opened = {kind, key, source, detail:link.pathname + link.search, position:position()};
      }, {capture:true});
      listen(window, "pagehide", remember);
      if (restored) {
        requestAnimationFrame(() => {
          if (signal.aborted) return;
          viewport.scrollTo({top:restored.top, left:restored.left, behavior:"instant"});
          previous = viewport.scrollTop;
        });
      }
      if (!select || !range || !rows.length || !more) continue;
      if ([10,30,50,100].includes(restored?.step)) {
        step = restored.step;
        select.value = String(step);
      }

      const updateLinks = () => {
        // Keep the row choice when changing a facet above this inventory.
        const links = root.querySelectorAll("thead a[href], .nx-pagination a[href]");
        const facets = scope.querySelectorAll('[data-inventory-facets="' + kind + '"] a[href]');
        for (const a of [...links, ...facets]) {
          const url = new URL(a.href);
          url.searchParams.set("rows", String(step));
          a.href = url.href;
        }
      };
      const indicate = () => {
        const end = shown === rows.length;
        more.firstElementChild.hidden = end;
        more.children[1].hidden = !end;
        more.classList.toggle("nx-top", end);
        more.hidden = end && viewport.scrollHeight <= viewport.clientHeight + 1;
      };
      const reveal = count => {
        shown = Math.min(count, rows.length);
        rows.forEach((row, i) => { row.hidden = i >= shown; });
        for (const group of groups) {
          group.hidden = !group.parentElement.querySelector("tr[data-inventory-row]:not([hidden])");
        }
        range.textContent = (offset + 1) + "–" + (offset + shown);
        indicate();
      };
      controls.hidden = false;
      updateLinks();
      reveal(Math.max(step, restored?.shown || 0));
      listen(select, "change", () => {
        step = Number(select.value);
        previous = viewport.scrollTop = 0;
        reveal(step);
        updateLinks();
        remember();
      });
      listen(more, "click", () => {
        if (shown < rows.length) {
          const next = rows[shown];
          reveal(shown + step);
          viewport.scrollTop += next.getBoundingClientRect().top -
            viewport.getBoundingClientRect().top -
            (viewport.querySelector("thead")?.offsetHeight || 0);
          const target = next.querySelector("a,button:not([hidden]),summary");
          (target || viewport).focus({preventScroll:true});
        } else {
          viewport.scrollTop = 0;
          viewport.focus({preventScroll:true});
        }
      });
      listen(viewport, "scroll", () => {
        const down = viewport.scrollTop > previous;
        previous = viewport.scrollTop;
        if (shown < rows.length && down &&
            viewport.scrollHeight - viewport.scrollTop - viewport.clientHeight < 75) reveal(shown + step);
      }, {passive:true});
      listen(viewport, "keydown", e => {
        if (e.defaultPrevented || e.ctrlKey || e.metaKey || e.altKey ||
            e.target.closest("input,select,textarea,[contenteditable]")) return;
        if (e.key === "Tab" && !e.shiftKey && shown < rows.length &&
            e.target.closest("tr") === rows[shown-1]) reveal(shown + step);
        if (e.key !== "Home" && e.key !== "End") return;
        e.preventDefault();
        if (e.key === "End") reveal(rows.length);
        viewport.focus({preventScroll:true});
        viewport.scrollTop = e.key === "End" ? viewport.scrollHeight : 0;
      });
      listen(viewport, "toggle", indicate, {capture:true});
      listen(window, "resize", indicate);
    }
  };
})();
