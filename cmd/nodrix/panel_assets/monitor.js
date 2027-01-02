// All rows, disclosures and anchors work without script. The compact matrix
// is a local view of the same authorized SSR results, never a probe request.
window.nxMonitor = (scope, signal) => {
  // Search only the selected report. Keep totals, evidence and the signed
  // report controls independent from this local visibility filter.
  for (const filter of scope.querySelectorAll("[data-local-search]")) {
    const field = filter.querySelector("input");
    const output = filter.querySelector("output");
    const rows = [...filter.closest("section").querySelectorAll("[data-report-item]")];
    if (!rows.length) continue;
    const normalize = s => s.normalize("NFKC").toLowerCase().replace(/ي/g, "ی").replace(/ك/g, "ک").trim();
    const keys = rows.map(row => normalize((row.querySelector(":scope > summary") || row).textContent));
    const apply = () => {
      const query = normalize(field.value);
      let count = 0;
      rows.forEach((row, i) => {
        row.hidden = !keys[i].includes(query);
        if (!row.hidden) count++;
      });
      output.textContent = query ? count + " / " + rows.length : String(count);
    };
    filter.hidden = false;
    field.addEventListener("input", apply, {signal});
    apply();
  }

  const matrix = scope.querySelector("[data-monitor-matrix]");
  const paging = scope.querySelector("[data-target-paging]");
  if (matrix && paging) {
    const targets = [...matrix.querySelectorAll("[data-target-index]")];
    const batch = 12;
    const prev = paging.querySelector("[data-previous]");
    const next = paging.querySelector("[data-next]");
    const position = paging.querySelector("output");
    let start = 0;
    function show(first) {
      start = first;
      const end = Math.min(start + batch, targets.length);
      targets.forEach((item, i) => { item.hidden = i < start || i >= end; });
      prev.disabled = start === 0;
      next.disabled = end === targets.length;
      position.textContent = (start + 1) + "–" + end + " / " + targets.length;
    }
    if (targets.length > batch) {
      prev.addEventListener("click", () => {
        show(Math.max(0, start - batch));
        if (prev.disabled) next.focus();
      }, {signal});
      next.addEventListener("click", () => {
        show(start + batch);
        if (next.disabled) prev.focus();
      }, {signal});
      show(0);
      paging.hidden = false;
    }
  }

  // Let ordinary fragment navigation continue to own Back and Forward.
  // Opening first lets the browser resolve the final position of the link.
  if (!scope.querySelector("[data-monitor-details]")) return;
  const expand = (hash) => {
    const detail = document.getElementById(hash.slice(1));
    if (!detail?.matches("[data-monitor-details]")) return;
    detail.open = true;
  };
  scope.addEventListener("click", event => {
    const link = event.target.closest("[data-monitor-report],[data-target-index]");
    if (link && event.button === 0 && !event.metaKey && !event.ctrlKey && !event.altKey && !event.shiftKey) {
      expand(link.hash);
    }
  }, {signal});
  window.addEventListener("hashchange", () => expand(location.hash), {signal});
  expand(location.hash);
};
