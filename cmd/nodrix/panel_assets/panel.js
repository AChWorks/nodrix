"use strict";
try {
  const theme = localStorage.getItem("nodrix-theme");
  if (theme === "dark" || theme === "light") document.documentElement.dataset.theme = theme;
} catch (_) {}

// DOMParser treats scripting as disabled. Imported fallback fields would
// become successful form controls and fallback styles could hide live UI.
// Direct navigation without scripts still gets the untouched server HTML.
function parsePanelHTML(html) {
  const doc = new DOMParser().parseFromString(html, "text/html");
  for (const fallback of doc.querySelectorAll("noscript")) fallback.remove();
  return doc;
}

let viewBindings;
let fieldDescriptionID = 0;
// Repeated server-rendered rows cannot share a fixed description ID.
function bindFieldDescriptions(root) {
  for (const help of root.querySelectorAll("[data-field-help]")) {
    if (!help.id) {
      do { help.id = "field-help-" + (++fieldDescriptionID); }
      while (document.querySelectorAll("#" + help.id).length > 1);
    }
    const group = help.closest(".field,.field-group");
    for (const input of group?.querySelectorAll("input:not([type=hidden]),select,textarea") || []) {
      const ids = new Set((input.getAttribute("aria-describedby") || "").split(/\s+/).filter(Boolean));
      ids.add(help.id);
      input.setAttribute("aria-describedby", [...ids].join(" "));
    }
  }
}
// Observing a negotiated host key never selects/trusts it automatically.
// Keep the draft and operation-only credentials in the existing form;
// send only the exact fields needed by the owner-authorized action.
function bindSSHPeerSelection(form, listen, signal) {
  const value = name => form.elements.namedItem(name)?.value || "";
  const peerValues = (prefix, withPin) => ["host", "port", "user", ...(withPin ? ["host_key"] : [])].map(key => value(prefix + "_" + key));
  const observeKey = prefix => JSON.stringify([
    ...peerValues(prefix, false),
    ...(prefix === "target" ? [value("jump_enabled"), ...(value("jump_enabled") === "yes" ? peerValues("jump", true) : [])] : [])
  ]);
  const choicesKey = prefix => JSON.stringify(peerValues(prefix, true));
  function parameters(prefix, action) {
    const params = new URLSearchParams({csrf:value("csrf"), peer:prefix, action});
    const add = names => names.forEach(name => params.set(name, value(name)));
    add([prefix + "_host", prefix + "_port", prefix + "_user", prefix + "_host_key"]);
    if (action === "observe" && prefix === "target" && value("jump_enabled") === "yes") {
      add(["jump_enabled", "jump_host", "jump_port", "jump_user", "jump_host_key", "jump_mode"]);
      const names = {password:["jump_password"], key:["jump_key","jump_passphrase"], saved:["jump_saved"]};
      add(names[value("jump_mode")] || []);
    }
    return params;
  }
  for (const group of form.querySelectorAll("[data-ssh-peer]")) {
    const prefix = group.dataset.sshPeer;
    const status = group.querySelector("[data-ssh-result]");
    const observe = group.querySelector("[data-ssh-observe]");
    const use = group.querySelector("[data-ssh-use-key]");
    const saved = group.querySelector("[data-ssh-find-saved]");
    const pin = form.elements.namedItem(prefix + "_host_key");
    let observation = null, observedSelection = "", listedSelection = choicesKey(prefix), serial = 0;
    const lists = [form.elements.namedItem(prefix + "_saved"), form.elements.namedItem(prefix + "_replace")].filter(Boolean);
    function setChoices(items) {
      for (const list of lists) {
        const selected = list.value;
        while (list.options.length > 1) list.remove(1);
        for (const item of items) {
          const option = document.createElement("option");
          option.value = item.id + ":" + item.revision;
          option.textContent = item.id;
          list.appendChild(option);
        }
        if ([...list.options].some(option => option.value === selected)) list.value = selected;
      }
    }
    const invalidate = () => {
      if (observation && observedSelection !== observeKey(prefix)) {
        observation = null;
        use.hidden = true;
        status.textContent = "";
      }
      const current = choicesKey(prefix);
      if (listedSelection !== current) {
        setChoices([]);
        listedSelection = current;
        if (!observation) status.textContent = "";
      }
    };
    listen(form, "input", invalidate);
    listen(form, "change", invalidate);
    async function request(action) {
      const seq = ++serial;
      const key = action === "observe" ? observeKey(prefix) : choicesKey(prefix);
      if (action === "observe") {
        observation = null;
        use.hidden = true;
      }
      const payload = parameters(prefix, action);
      status.textContent = group.dataset.working;
      observe.disabled = true;
      if (saved) saved.disabled = true;
      try {
        const response = await fetch("/node-onboarding/ssh/peer", {
          method:"POST", credentials:"same-origin", cache:"no-store", body:payload, signal
        });
        const data = response.status === 413
          ? {error:parsePanelHTML(await response.text()).querySelector("#panel-error p")?.textContent}
          : await response.json();
        if (signal.aborted || seq !== serial) return;
        if (key !== (action === "observe" ? observeKey(prefix) : choicesKey(prefix))) {
          status.textContent = "";
          return;
        }
        if (!response.ok || data.error) {
          status.textContent = group.dataset.failed + (data.error ? " " + data.error : "");
          return;
        }
        if (action === "observe") {
          const result = data.observation;
          if (!result?.peer?.host_key_sha256) throw new Error("missing observation");
          observation = result;
          observedSelection = key;
          status.textContent = group.dataset.observed + " — " + result.algorithm + " · " + result.peer.host_key_sha256;
          use.hidden = false;
        } else {
          const choices = data.credentials || [];
          setChoices(choices);
          listedSelection = key;
          status.textContent = choices.length ? group.dataset.savedFound : group.dataset.savedEmpty;
        }
      } catch (_) {
        if (!signal.aborted && seq === serial) status.textContent = group.dataset.failed;
      } finally {
        if (!signal.aborted && seq === serial) {
          observe.disabled = false;
          if (saved) saved.disabled = false;
        }
      }
    }
    let autoTimer;
    const autoObserve = event => {
      if (!["host","port","user"].some(k=>event.target.name===prefix+"_"+k)) return;
      clearTimeout(autoTimer);
      const available = () => {
        const port = Number(value(prefix+"_port"));
        return value(prefix+"_host").trim() && value(prefix+"_user").trim() &&
          Number.isInteger(port) && port>0 && port<=65535 && !pin.value.trim() &&
          (prefix==="jump" ? value("jump_enabled")==="yes" : value("jump_enabled")!=="yes");
      };
      if (available()) autoTimer=setTimeout(()=>{if(available() && !observe.disabled) request("observe");},350);
    };
    listen(form, "change", autoObserve);
    signal.addEventListener("abort",()=>clearTimeout(autoTimer),{once:true});
    listen(observe, "click", () => { clearTimeout(autoTimer); request("observe"); });
    listen(saved, "click", () => request("credentials"));
    listen(use, "click", () => {
      if (!observation || observedSelection !== observeKey(prefix)) return;
      pin.value = observation.peer.host_key_sha256;
      observation = null;
      pin.dispatchEvent(new Event("input", {bubbles:true}));
      status.textContent = group.dataset.selected;
      use.hidden = true;
      pin.focus();
    });
  }
}

// Keep the exact submitted text and the script-free datalist fallback.
// Node pickers with their own paging have already bound their inputs.
function bindSuggestionPickers(listen, signal) {
  const template = document.getElementById("suggestion-picker");
  if (!template) return;
  const root = template.parentElement;
  const menu = template.content.querySelector("[data-grant-menu]").cloneNode(true);
  const results = menu.querySelector("[role=listbox]");
  const status = menu.querySelector("[role=status]");
  const more = menu.querySelector("button");
  const selector = "input[data-choices]";
  const actions = document.getElementById("access-actions");
  const operations = document.getElementById("access-operations");
  const grantGroup = input => input.closest("[data-repeat-row],#test-permissions");
  const remote = input => ["grant_node","grant_resource","test_node","test_resource"].includes(input.name);
  const actionField = input => input.name==="grant_action" || input.name==="test_action";
  function scope(input) {
    const operation = grantGroup(input).querySelector("[name=grant_operation],[name=test_operation]").value.trim();
    const option = Array.from(operations.options).find(o=>o.value===operation);
    return {operation, values:option ? option.dataset.actions.split(" ").filter(Boolean) : null, empty:option?.dataset.allowEmpty==="true"};
  }
  function updateAction(action, changed) {
    const {operation, values} = scope(action);
    // Never edit persisted grants on load. A changed operation must not
    // inherit a wildcard or a stale action from the previous selection.
    if (changed && (action.value==="*" || !operation || (values && !values.includes(action.value)))) action.value = "";
    const inactive = !operation || values?.length===0;
    action.placeholder = !operation ? actions.dataset.first : inactive ? actions.dataset.none : actions.dataset.choose;
    // Keep an empty entry in FormData for every row, including inactive ones.
    action.readOnly = inactive && !action.value;
    if (action.readOnly) action.removeAttribute("role");
    else action.setAttribute("role","combobox");
    action.dataset.operation = operation;
  }
  for (const container of [root, ...Array.from(root.querySelectorAll("template[data-repeat-template]"), t=>t.content)]) {
    for (const input of container.querySelectorAll("input[list]")) {
      const id = input.getAttribute("list");
      if (id==="connection-node-list") continue;
      input.removeAttribute("list");
      if (!document.getElementById(id)?.options.length) continue;
      if (!input.closest("[data-grant-picker]")) {
        const label = input.closest("label");
        const holder = document.createElement("div");
        holder.dataset.choicePicker = "";
        label.before(holder);
        holder.append(label);
        const icons = template.content.querySelector(".suggestion-control").cloneNode(true);
        input.before(icons);
        icons.prepend(input);
      }
      input.dataset.choices = id;
      input.autocomplete = "off";
      input.setAttribute("role","combobox");
      input.setAttribute("aria-controls",results.id);
      input.setAttribute("aria-autocomplete","list");
      input.setAttribute("aria-expanded","false");
      if (actionField(input)) updateAction(input,false);
    }
  }
  root.append(menu);
  let field, request, timer, next, active, committing = false;
  const seen = new Set();
  function reset() {
    clearTimeout(timer);
    request?.abort();
    active = null;
    next = "";
    field?.removeAttribute("aria-activedescendant");
    results.replaceChildren();
    seen.clear();
    status.textContent = "";
    more.hidden = true;
  }
  function close() {
    reset();
    field?.setAttribute("aria-expanded","false");
    field = null;
    menu.hidden = true;
    // Keep aria-controls valid even when the last edited row is removed.
    if (menu.parentElement !== root) root.append(menu);
  }
  function add(value, label) {
    if (seen.has(value)) return;
    seen.add(value);
    const option = document.createElement("button");
    option.type = "button";
    option.tabIndex = -1;
    option.id = results.id+"-"+seen.size;
    option.setAttribute("role","option");
    option.setAttribute("aria-selected","false");
    if (value === field.value) option.setAttribute("aria-current","true");
    option.dataset.value = value;
    option.dir = "auto";
    if (!value) option.textContent = label;
    else if (label && label !== value && value!=="*") {
      const identifier = document.createElement("small");
      identifier.dir = "ltr";
      identifier.textContent = value;
      option.append(label,identifier);
    } else option.textContent = value==="*" ? label+" — *" : value;
    results.append(option);
  }
  function highlight(option) {
    if (!option) return;
    active?.setAttribute("aria-selected","false");
    active = option;
    option.setAttribute("aria-selected","true");
    field.setAttribute("aria-activedescendant",option.id);
    option.scrollIntoView({block:"nearest"});
  }
  function choose(option) {
    const input = field;
    input.value = option.dataset.value;
    input.focus({preventScroll:true});
    close();
    committing = true;
    input.dispatchEvent(new Event("input",{bubbles:true}));
    committing = false;
    input.dispatchEvent(new Event("change",{bubbles:true}));
  }
  async function read(query, cursor = "") {
    const controls = grantGroup(field);
    const resources = field.name==="grant_resource" || field.name==="test_resource";
    const choices = document.getElementById(field.dataset.choices).options;
    const action = actionField(field) ? scope(field) : null;
    const matches = option => !query || (option.value+" "+option.label).toLowerCase().includes(query.toLowerCase());
    const wildcard = field.name!=="test_operation" && field.name!=="test_action" && Array.from(choices).find(o=>o.value==="*" && matches(o));
    const previous = seen.size;
    if (action?.empty && !query) add("",actions.dataset.none);
    if (action?.values) {
      for (const value of action.values) if (value.includes(query.toLowerCase())) add(value);
    } else if (!cursor) for (const option of choices) {
      if (option.value!=="*" && matches(option)) add(option.value,option.label);
    }
    let failed = false;
    if (remote(field) && query !== "*") {
      const url = new URL(resources ? "/connectivity/services/binding-options" : "/connectivity/connections/node-options", location.origin);
      const node = controls.querySelector('[name=grant_node],[name=test_node]').value.trim();
      if (resources && node && node !== "*") url.searchParams.set("node",node);
      if (query) url.searchParams.set("q",query);
      if (cursor) url.searchParams.set("cursor",cursor);
      const current = request = new AbortController();
      status.textContent = menu.dataset.loading;
      more.disabled = true;
      try {
        const response = await fetch(url,{signal:current.signal,cache:"no-store",redirect:"error"});
        if (!response.ok) throw new Error();
        const page = await response.json();
        if (current.signal.aborted) return;
        for (const item of page.items) {
          if (resources) add(item.resource,item.node);
          else add(item,page.names && Object.hasOwn(page.names,item) ? page.names[item] : "");
        }
        next = page.next_cursor || "";
      } catch {
        if (current.signal.aborted) return;
        failed = true;
      }
    }
    if (wildcard && !next && (!action || (action.operation && action.values?.length!==0))) add("*",wildcard.textContent);
    more.disabled = false;
    more.hidden = !next;
    status.textContent = failed ? menu.dataset.failed : seen.size || next ? "" : menu.dataset.empty;
    if (cursor) {
      field.focus({preventScroll:true});
      highlight(results.children[previous]);
    }
  }
  function open(input, filter) {
    close();
    if (input.readOnly) return;
    field = input;
    const holder = input.closest("[data-grant-picker],[data-choice-picker]");
    holder.append(menu);
    const bounds = input.getBoundingClientRect();
    const box = holder.getBoundingClientRect();
    const above = innerHeight-bounds.bottom < Math.min(350,innerHeight/2) && bounds.top>innerHeight-bounds.bottom;
    menu.style.top = above ? "auto" : (bounds.bottom-box.top)+"px";
    menu.style.bottom = above ? (box.bottom-bounds.top+8)+"px" : "auto";
    results.setAttribute("aria-label",input.labels[0].textContent.trim());
    field.setAttribute("aria-expanded","true");
    menu.hidden = false;
    const query = filter ? input.value.trim() : "";
    if (!filter || !remote(input)) read(query);
    else {
      status.textContent = menu.dataset.loading;
      timer = setTimeout(()=>read(query),180);
    }
    menu.dataset.query = query;
  }
  listen(root,"click",event=>{
    const input = event.target;
    if (input.matches(selector)) {
      if (input === field && !menu.dataset.query) close();
      else open(input,false);
    }
  });
  listen(root,"input",event=>{
    if (!committing && event.target.matches(selector)) open(event.target,true);
  });
  listen(root,"change",event=>{
    if (event.target.name!=="grant_operation" && event.target.name!=="test_operation") return;
    const action = grantGroup(event.target).querySelector("[name=grant_action],[name=test_action]");
    updateAction(action,action.dataset.operation!==event.target.value.trim());
  });
  listen(root,"keydown",event=>{
    if (event.isComposing || event.defaultPrevented) return;
    const input = event.target;
    if (event.key==="Escape" && field) {
      event.preventDefault();
      field.focus({preventScroll:true});
      close();
    } else if (input.matches(selector) && !input.readOnly && ["ArrowDown","ArrowUp"].includes(event.key)) {
      event.preventDefault();
      if (field!==input) open(input,false);
      if (event.key==="ArrowDown") highlight(active ? active.nextElementSibling : results.firstElementChild);
      else if (active) highlight(active.previousElementSibling);
    } else if (event.key==="Enter" && input===field) {
      event.preventDefault();
      if (active) choose(active);
      else close();
    }
  });
  listen(results,"mousedown",event=>event.preventDefault());
  listen(results,"click",event=>{
    const option = event.target.closest("[role=option]");
    if (option && field) choose(option);
  });
  listen(more,"click",()=>{ if (next) read(menu.dataset.query,next); });
  const outside = event=>{
    if (field && event.target!==field && !menu.contains(event.target)) close();
  };
  listen(document,"pointerdown",outside);
  listen(document,"focusin",outside);
  listen(root,"submit",close);
  signal.addEventListener("abort",close,{once:true});
}

// Node comboboxes and credential disclosures share scoped, cancellable reads.
// The read endpoint uses current session scope and the existing browse cursor.
function bindNodePickers(listen, signal) {
  let closeCurrent;
  // Keyboard activation has no outside pointerdown. Retain any draft text
  // while giving the modal sole ownership of Escape.
  listen(document.getElementById("nav-drawer"),"focusin",()=>closeCurrent?.(false));
  for (const field of document.querySelectorAll("[data-node-picker]")) {
    const value = field.querySelector("input[name]");
    const disclosure = field.querySelector("[data-node-disclosure]");
    const panel = field.querySelector(".node-picker-panel");
    const search = field.querySelector("[data-node-search]");
    const status = field.querySelector("[data-node-status]");
    const results = field.querySelector("[data-node-results]");
    const more = field.querySelector("[data-node-more]");
    const single = field.hasAttribute("data-single-node-picker");
    const manual = field.querySelector("[data-node-manual]");
    const isOpen = () => single ? !panel.hidden : disclosure.open;
    const pending = () => search.value !== value.value;
    let next = "", serial = 0, timer, request, active = -1;
    value.removeAttribute("list");
    if (single) {
      // Keep search text out of the request. A named input still provides
      // exact-ID submission and the native fallback before enhancement.
      search.defaultValue = value.defaultValue;
      search.value = value.value;
      search.required = value.required;
      value.hidden = true;
      value.required = false;
      search.hidden = false;
      listen(field.querySelector("label"), "click", event => {
        event.preventDefault();
        search.focus();
        open();
      });
      listen(search,"focus", () => {
        if (!pending()) search.select();
        open();
      });
      listen(search,"click", open);
      listen(search,"invalid", open);
      listen(value.form, "submit", event => {
        // Also protect formnovalidate edit actions and programmatic changes.
        if (event.defaultPrevented || !pending()) return;
        event.preventDefault();
        search.setCustomValidity(field.dataset.pending);
        search.focus();
        open();
        search.reportValidity();
      });
      listen(document,"pointerdown",event => {
        if (isOpen() && !field.contains(event.target)) close(false);
      });
      listen(document,"keydown",event => {
        if (event.defaultPrevented || event.key !== "Escape" || event.isComposing || !isOpen()) return;
        event.preventDefault();
        close(true);
      });
    } else {
      disclosure.hidden = false;
    }
    function reveal() {
      closeCurrent?.(false);
      closeCurrent = close;
      panel.hidden = false;
      search.setAttribute("aria-expanded","true");
    }
    function open() {
      if (isOpen()) return;
      reveal();
      manual.hidden = !pending() || !search.value.trim();
      read();
    }
    function close(restore) {
      if (restore) {
        search.value = value.value;
        search.setCustomValidity("");
        search.dispatchEvent(new Event("change",{bubbles:true}));
        search.focus();
      }
      reset();
      if (closeCurrent === close) closeCurrent = undefined;
      panel.hidden = true;
      search.setAttribute("aria-expanded","false");
    }
    function cancel() {
      ++serial;
      clearTimeout(timer);
      request?.abort();
      next = "";
      more.hidden = true;
    }
    function reset() {
      cancel();
      active = -1;
      search.removeAttribute("aria-activedescendant");
      results.replaceChildren();
      status.textContent = "";
    }
    function select(id) {
      value.value = id;
      if (single) close(true);
      else {
        search.value = "";
        disclosure.open = false;
        value.focus();
      }
      value.dispatchEvent(new Event("input", {bubbles:true}));
      value.dispatchEvent(new Event("change", {bubbles:true}));
    }
    async function read(cursor = "") {
      if (!isOpen() || signal.aborted) return;
      const current = ++serial;
      request?.abort();
      request = new AbortController();
      more.hidden = true;
      if (!cursor) results.replaceChildren();
      status.textContent = field.dataset.loading;
      const url = new URL(field.dataset.nodeOptions, window.location.href);
      url.searchParams.set("q", single && !pending() ? "" : search.value.trim());
      if (cursor) url.searchParams.set("cursor",cursor);
      try {
        const response = await fetch(url, {
          credentials:"same-origin", cache:"no-store", signal:request.signal
        });
        if (!response.ok || response.redirected) throw new Error("read unavailable");
        const page = await response.json();
        if (signal.aborted || current !== serial || !isOpen()) return;
        if (!cursor) results.replaceChildren();
        for (const item of page.items) {
          const id = typeof item === "string" ? item : item.reference;
          const button = document.createElement("button");
          button.type = "button";
          button.dataset.nodeChoice = id;
          button.textContent = typeof item === "string"
            ? (page.labels && Object.hasOwn(page.labels,id) ? page.labels[id] : id)
            : id+" — "+item.resource;
          button.dir = "auto";
          if (id === value.value) button.setAttribute("aria-current","true");
          if (single) {
            button.id = results.id+"-"+results.childElementCount;
            button.setAttribute("role","option");
            button.setAttribute("aria-selected","false");
            button.tabIndex = -1;
          }
          results.appendChild(button);
        }
        next = page.next_cursor || "";
        more.hidden = !next;
        status.textContent = results.childElementCount ? "" : field.dataset.empty;
        if (cursor && page.items.length && (document.activeElement === more || document.activeElement === document.body)) {
          const first = results.childElementCount-page.items.length;
          if (single) {
            search.focus();
            highlight(first);
          } else results.children[first].focus();
        }
      } catch (_) {
        if (signal.aborted || current !== serial || !isOpen()) return;
        reset();
        status.textContent = field.dataset.failed;
        if (!single) search.focus();
      }
    }
    if (!single) listen(disclosure,"toggle", () => {
      reset();
      if (!disclosure.open) {
        search.value = "";
        if (manual) manual.hidden = true;
        return;
      }
      for (const other of document.querySelectorAll("[data-node-disclosure][open]"))
        if (other !== disclosure) other.open = false;
      // An input can arrive before the asynchronous native toggle
      // event. Never clear a query the operator just typed.
      search.focus();
      read();
    });
    listen(search,"input", () => {
      reset();
      if (single) {
        if (!isOpen()) reveal();
        search.setCustomValidity(pending() && search.value ? field.dataset.pending : "");
        manual.hidden = !search.value.trim();
      }
      status.textContent = field.dataset.loading;
      timer = setTimeout(() => read(), 180);
    });
    listen(results,"click", event => {
      const button = event.target.closest("[data-node-choice]");
      if (button && results.contains(button)) select(button.dataset.nodeChoice);
    });
    listen(more,"click", () => { if (next) read(next); });
    if (manual) listen(manual, "click", () => {
      if (search.value.trim()) select(search.value.trim());
    });
    function highlight(index) {
      const items = results.children;
      items[active]?.setAttribute("aria-selected","false");
      active = index;
      items[active].setAttribute("aria-selected","true");
      search.setAttribute("aria-activedescendant",items[active].id);
      items[active].scrollIntoView({block:"nearest"});
    }
    listen(field,"keydown", event => {
      if (event.defaultPrevented || event.isComposing) return;
      if (single) {
        if (event.target !== search) return;
        if (event.key === "Escape" && (isOpen() || pending())) {
          event.preventDefault();
          close(true);
        } else if (event.key === "ArrowDown" || event.key === "ArrowUp") {
          event.preventDefault();
          open();
          const items = results.children;
          if (!items.length) return;
          highlight(Math.max(0, Math.min(items.length-1, active+(event.key === "ArrowDown" ? 1 : -1))));
        } else if (event.key === "Enter") {
          event.preventDefault();
          if (active >= 0) select(results.children[active].dataset.nodeChoice);
          else if (!isOpen()) open();
          else {
            reset();
            read();
          }
        }
        return;
      }
      if (event.key === "Escape" && disclosure.open) {
        event.preventDefault();
        disclosure.open = false;
        disclosure.querySelector("summary").focus();
      } else if (event.target === search && event.key === "Enter") {
        event.preventDefault();
        clearTimeout(timer);
        read();
      }
    });
    signal.addEventListener("abort", cancel, {once:true});
  }
}

// Render the fragment of the current resource only. The shared read
// navigator owns history and request cancellation when enabled.
let syncDetailViews = () => {};
let readNavigationOwnsFragments = false;
function fragmentTarget(hash) {
  try { return document.getElementById(decodeURIComponent(hash.slice(1))); }
  catch (_) { return null; }
}
// Keep the native links and fragment navigation intact. On a narrow row
// the last control opens the full list in place, including offscreen links.
function bindTabOverflow(main, listen, signal) {
  const prototype=main.querySelector("#tabs-toggle");
  if (!prototype) return;
  for (const nav of main.querySelectorAll("nav.tabs")) {
    const links=[...nav.querySelectorAll(":scope > a")];
    if (links.length < 2) continue;
    const toggle=nav.querySelector(".tabs-toggle") || prototype.content.firstElementChild.cloneNode(true);
    if (!toggle.isConnected) nav.append(toggle);
    const expand=open=>{
      nav.classList.toggle("tabs-expanded",open);
      toggle.setAttribute("aria-expanded",String(open));
      toggle.title=open ? toggle.dataset.collapse : toggle.dataset.expand;
      toggle.setAttribute("aria-label",toggle.title);
      const current=nav.querySelector("a[aria-current]");
      if (!open && current) revealCurrentTab(current);
    };
    const measure=()=>{
      const visible=links.filter(a=>a.offsetWidth);
      const gap=parseFloat(getComputedStyle(nav).columnGap)||0;
      const width=visible.reduce((w,a)=>w+a.getBoundingClientRect().width,0)+gap*(visible.length-1);
      toggle.hidden=width<=nav.clientWidth+0.5;
      expand(!toggle.hidden && nav.classList.contains("tabs-expanded"));
    };
    listen(toggle,"click",()=>expand(!nav.classList.contains("tabs-expanded")));
    listen(nav,"keydown",e=>{
      if (e.key==="Escape" && nav.classList.contains("tabs-expanded")) {
        expand(false);
        toggle.focus({preventScroll:true});
      }
    });
    measure();
    const resize=new ResizeObserver(measure);
    for(const el of [nav,...links]) resize.observe(el);
    signal.addEventListener("abort",()=>resize.disconnect(),{once:true});
  }
}
function revealCurrentTab(active) {
  const tablist = active.closest("nav.tabs");
  if (!tablist || tablist.scrollWidth<=tablist.clientWidth) return;
  const end=tablist.querySelector(".tabs-toggle")?.offsetWidth || 0;
  const offset=getComputedStyle(tablist).direction==="rtl" ? end : 0;
  tablist.scrollLeft += active.getBoundingClientRect().left - tablist.getBoundingClientRect().left
    - offset - (tablist.clientWidth-end-active.offsetWidth)/2;
}
function bindDetailViews(listen) {
  const views=[];
  for (const root of document.querySelectorAll("[data-detail-views]")) {
    const nav=root.querySelector(":scope > [data-detail-navigation]");
    const panels=[...root.querySelectorAll(":scope > [data-detail-panel]")];
    if(!nav || !panels.length) continue;
    const links=[...nav.querySelectorAll("a[href^='#']")];
    const panelFor=hash=>{
      const target=fragmentTarget(hash);
      return panels.find(panel=>target && (panel===target || panel.contains(target))) || null;
    };
    const activate=panel=>{
      for(const p of panels) p.hidden=!!panel && p!==panel;
      for(const a of links) {
        if(panel && panelFor(a.hash)===panel) {
          a.setAttribute("aria-current","location");
          revealCurrentTab(a);
        }
        else a.removeAttribute("aria-current");
      }
    };
    views.push(hash=>activate(panelFor(hash) ||
      (root.dataset.detailInitial==="all" ? null :
        panels.find(p=>p.id===root.dataset.detailInitial) || panels[0])));
    // Without enhanced read navigation, retain ordinary anchor behavior.
    // Reveal hidden targets before the browser performs its native jump.
    listen(root,"click",event=>{
      if(readNavigationOwnsFragments || event.defaultPrevented || event.button!==0 ||
        event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      const a=event.target.closest("a[href^='#']");
      const panel=a && panelFor(a.hash);
      if(!panel) return;
      activate(panel);
      if(nav.contains(a) && history.replaceState) {
        try {
          history.replaceState(history.state,"",a.href);
          event.preventDefault();
        } catch (_) { /* Native anchor fallback. */ }
      }
    });
  }
  syncDetailViews=hash=>{
    views.forEach(sync=>sync(hash));
    const target=fragmentTarget(hash);
    // A pushState fragment does not necessarily update CSS :target.
    const createBackup = document.getElementById("create-backup");
    if (createBackup) createBackup.dataset.selected = String(target === createBackup);
    if(target instanceof HTMLDetailsElement) target.open=true;
  };
  syncDetailViews(location.hash);
  listen(window,"hashchange",()=>{
    if(!readNavigationOwnsFragments) syncDetailViews(location.hash);
  });
}

// Only resolved selector values cross the native Configure/Review boundary.
// The server can reconstruct the exact type from that pair on Back or retry.
function bindConnectionIntent(form, listen) {
  const goals = form.querySelector("[data-link-goals]");
  const path = form.elements.namedItem("connectivity");
  const transfer = form.elements.namedItem("transfer");
  if (!goals || !path || !transfer) return;
  const buttons = [...goals.querySelectorAll("[data-link-goal]")];
  const conflict = form.querySelector("[data-link-conflict]");
  const change = conflict.querySelector("[data-link-change]");
  const revert = conflict.querySelector("[data-link-revert]");
  const required = form.querySelector("[data-link-engine-required]");
  const preview = form.querySelector("[data-intent-preview]");
  const previewPath = () => {
    if (!preview) return;
    const selected = key => {
      const value = form.elements.namedItem(key);
      // Staged paths share a read-only destination without a picker.
      if (value.readOnly) return value.value;
      const search = value.closest("[data-node-picker]").querySelector("[data-node-search]");
      return search.hidden || search.value===value.value ? value.value : "";
    };
    const a=selected("node_a"), b=selected("node_b");
    preview.hidden=false;
    for (const [side, value] of [["a", a], ["b", b]]) {
      const node = preview.querySelector("[data-intent-" + side + "]");
      node.textContent = value || node.dataset.placeholder;
    }
    form.querySelector("[data-intent-same]").hidden=!a || a!==b;
    preview.querySelector("[data-intent-kind]").textContent=conflict.hidden ?
      buttons.find(btn=>btn.dataset.linkGoal===goal).querySelector("strong").textContent : "—";
    preview.querySelector("[data-intent-path]").textContent=path.selectedOptions[0]?.textContent || "—";
    preview.querySelector("[data-intent-transfer]").textContent=transfer.selectedOptions[0]?.textContent || "—";
  };
  listen(form,"input",previewPath);
  listen(form,"change",previewPath);
  const candidate = () => {
    if (path.value === "existing") return "existing";
    const forward = transfer.value !== "none";
    return path.value === "new" ? (forward ? "composed" : "private") :
      (forward ? "direct" : "logical");
  };
  let goal = candidate(), acceptedPath = path.value, acceptedTransfer = transfer.value;
  let lastEngine = "";
  const refresh = () => {
    const next = candidate();
    conflict.hidden = next === goal;
    required.hidden = transfer.value !== "" || next === "existing";
    if (required.hidden) transfer.removeAttribute("aria-describedby");
    else transfer.setAttribute("aria-describedby", required.id);
    for (const button of buttons) {
      button.setAttribute("aria-pressed", String(button.dataset.linkGoal === goal));
      if (button.dataset.linkGoal === next)
        change.querySelector("span").textContent = button.querySelector("strong").textContent;
    }
    if (conflict.hidden) {
      acceptedPath = path.value;
      acceptedTransfer = transfer.value;
      if (acceptedTransfer && acceptedTransfer !== "none") lastEngine = acceptedTransfer;
    }
    previewPath();
    return conflict.hidden && required.hidden;
  };
  const apply = (intent, route, engine) => {
    goal = intent;
    path.value = route;
    transfer.value = engine;
    // Notify the existing draft, mode and navigation bindings as one resolved pair.
    path.dispatchEvent(new Event("change", {bubbles:true}));
    transfer.dispatchEvent(new Event("change", {bubbles:true}));
  };
  listen(goals, "click", event => {
    const next = event.target.closest("[data-link-goal]")?.dataset.linkGoal;
    if (!next) return;
    if (next === "logical" || next === "private")
      apply(next, next === "logical" ? "direct" : "new", "none");
    else if (next === "existing")
      apply(next, "existing", transfer.value || "none");
    else
      apply(next, next === "direct" ? "direct" : "new", transfer.value === "none" ? lastEngine : transfer.value);
  });
  listen(change, "click", () => {
    apply(candidate(), path.value, path.value === "existing" ? transfer.value || "none" : transfer.value);
    (required.hidden ? goals.querySelector('[aria-pressed="true"]') : transfer).focus();
  });
  listen(revert, "click", () => {
    const field = acceptedPath !== path.value ? path : transfer;
    apply(goal, acceptedPath, acceptedTransfer);
    field.focus();
  });
  listen(path, "change", refresh);
  listen(transfer, "change", refresh);
  listen(window, "pageshow", refresh);
  // Editing or discarding staged rows must work with an incomplete
  // current selection. Add and Review still require a resolved intent.
  listen(form, "submit", event => {
    if (event.submitter?.name === "path_action" && event.submitter.formNoValidate) return;
    if (refresh()) return;
    event.preventDefault();
    (conflict.hidden ? transfer : change).focus();
  });
  refresh();
  goals.hidden = false;
}

// Keep the original input as the only submitted value, including without JS.
function bindDurationChoices(listen) {
  for (const field of document.querySelectorAll("[data-duration-options]")) {
    const input = field.querySelector("input");
    const select = field.querySelector("select");
    const preset = field.querySelector("[data-presets]");
    const manual = input.closest("label");
    // Go renders whole minutes/hours as 15m0s and 1h0m0s.
    const duration = input.value.replace(/^(\d+h)0m0s$/, "$1").replace(/^(\d+m)0s$/, "$1");
    const matching = [...select.options].some(option => option.value === duration);
    select.value = matching ? duration : "custom";
    let custom = select.value === "custom" ? input.value : "";
    const render = () => {
      manual.hidden = select.value !== "custom";
      input.required = select.required && !manual.hidden;
      input.value = manual.hidden ? select.value : custom;
    };
    listen(input, "input", () => { custom = input.value; });
    listen(select, "change", () => {
      render();
      input.dispatchEvent(new Event("change", {bubbles:true}));
    });
    select.disabled = false;
    preset.hidden = false;
    render();
  }
}

function bindSectionDirectory(listen) {
  const dialog = document.getElementById("nx-directory");
  if (!dialog || typeof dialog.showModal !== "function") return;
  const query = dialog.querySelector("input");
  const heading = dialog.querySelector("h2");
  const results = dialog.querySelector(".nx-results");
  const sections = [...dialog.querySelectorAll("section")];
  const scopes = [...dialog.querySelectorAll("[data-search-scope]")];
  const fold = text => text.normalize("NFKC").toLowerCase().replaceAll("ي","ی").replaceAll("ك","ک").replace(/[\s\u200c]+/g," ");
  function filter() {
    const term = query.value.trim(), pattern = fold(term);
    for (const section of sections) {
      const parent = section.querySelector("h3 a");
      const all = fold(parent.textContent).includes(pattern);
      // Keep a matching child's group heading, but skip its unrelated link.
      parent.toggleAttribute("data-group-only", !all);
      for (const a of section.querySelectorAll(":scope > a"))
        a.hidden = !all && !fold(a.textContent).includes(pattern);
      section.hidden = !all && !section.querySelector(":scope > a:not([hidden])");
    }
    dialog.querySelector(".empty").hidden = sections.some(s=>!s.hidden);
    // Submit only to the chosen authorized inventory. Do not broadcast
    // keystrokes or put an unsubmitted search term in persistent storage.
    results.replaceChildren();
    if (term) for (const link of scopes) {
      const url = new URL(link.href);
      url.searchParams.set("q",term);
      const choice = document.createElement("a");
      choice.href = url.href;
      const value = document.createElement("bdi");
      value.textContent = term;
      choice.append(link.textContent.trim()+" · ",value);
      results.append(choice);
    }
  }
  function open(mode) {
    if (dialog.open || document.querySelector("dialog[open]")) return;
    query.value="";
    heading.textContent=heading.dataset[mode];
    filter();
    dialog.showModal();
    dialog.scrollTop=0;
    query.focus({preventScroll:true});
  }
  for (const b of document.querySelectorAll("[data-directory]")) {
    b.hidden=false;
    listen(b,"click",()=>open(b.dataset.directory));
  }
  listen(document,"keydown",event=>{
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase()==="k" && !event.isComposing) {
      event.preventDefault();
      open("search");
    }
  });
  listen(dialog,"click",event=>{
    if (event.target.closest("a,[data-close-directory]")) dialog.close();
    if (event.target!==dialog) return;
    const box=dialog.getBoundingClientRect();
    if (event.clientX<box.left || event.clientX>box.right || event.clientY<box.top || event.clientY>box.bottom) dialog.close();
  });
  listen(dialog,"close",()=>{ query.value=""; results.replaceChildren(); });
  listen(query,"input",filter);
  listen(query,"keydown",event=>{
    if (event.key==="Escape" && !event.isComposing) {
      event.preventDefault();
      dialog.close();
      return;
    }
    if (event.isComposing) return;
    if (event.key==="ArrowDown" || event.key==="Enter") {
      const first=dialog.querySelector("section:not([hidden]) a:not([hidden],[data-group-only])") || results.firstChild;
      if (first) {
        event.preventDefault();
        if (event.key==="Enter") first.click();
        else first.focus();
      }
    }
  });
}


function bindPanelView() {
  viewBindings?.abort();
  viewBindings = new AbortController();
  const listen = (element, event, handler) => element?.addEventListener(event, handler, {signal:viewBindings.signal});
  bindSectionDirectory(listen);
  const main = document.getElementById("main");
  window.nxInventory?.(main, viewBindings.signal);
  window.nxAdmin?.(main, viewBindings.signal);
  window.nxMonitor?.(main, viewBindings.signal);
  bindTabOverflow(main,listen,viewBindings.signal);
  bindDurationChoices(listen);
  bindFieldDescriptions(document);
  bindConnectionUpdates(viewBindings.signal);
  waitForMonitorTargets(viewBindings.signal);
  for (const card of document.querySelectorAll("[data-fleet-traffic],[data-fleet-metric]"))
    bindRateChart(card, viewBindings.signal)();
  bindOverview(document.querySelector("[data-network-overview]"), viewBindings.signal);
  bindNodePickers(listen, viewBindings.signal);
  bindDetailViews(listen);
  bindNodeInventory(listen);
  bindGuidedUpdates(listen, viewBindings.signal);
  for(const filters of document.querySelectorAll(".node-filters")) {
    const group=filters.querySelector("[name=group]");
    const role=filters.querySelector("[name=role]");
    const refresh=()=>{
      const values=[group.value,role.value && role.selectedOptions[0].textContent].filter(Boolean);
      filters.querySelector("[data-filter-values]").textContent=values.map(v=>" · "+v).join("");
    };
    listen(filters,"input",refresh);
    listen(window,"pageshow",refresh);
    refresh();
  }
  const options=document.querySelector("[data-install-options]");
  if(options) {
    const mirror=options.querySelector("[name=mirror_url]");
    const mode=options.querySelector("[name=certificate_expiry_mode]");
    const expiry=options.querySelector("[name=certificate_expiry]");
    const update=()=>{
      options.querySelector("[data-install-values]").textContent=[
        mirror.value ? mirror.labels[0].textContent : "",
        mode.value==="date" && expiry.value ? expiry.value+" UTC" : mode.selectedOptions[0].textContent
      ].filter(Boolean).join(" · ");
    };
    listen(options,"input",update);
    update();
  }
  const changeTheme = () => {
    const root = document.documentElement;
    const dark = root.dataset.theme === "dark" || (!root.dataset.theme && matchMedia("(prefers-color-scheme: dark)").matches);
    root.dataset.theme = dark ? "light" : "dark";
    try { localStorage.setItem("nodrix-theme", root.dataset.theme); } catch (_) {}
  };
  const theme = document.getElementById("theme");
  if (theme) theme.hidden = false;
  listen(theme, "click", changeTheme);
  const localTheme = document.querySelector("[data-settings-theme]");
  if (localTheme) {
    localTheme.hidden = false;
    listen(localTheme, "click", changeTheme);
  }
  const toggle = document.getElementById("nav-toggle");
  const nav = document.getElementById("navigation");
  const drawer = document.getElementById("nav-drawer");
  // Move the same authorized links into the modal. With no dialog support
  // (or no script) the ordinary inline navigation stays available.
  if (nav && toggle && drawer && typeof drawer.showModal === "function") {
    const mobile = matchMedia("(max-width: 1080px)");
    const menuLabel = drawer.getAttribute("aria-label");
    let compact = false;
    try { compact = localStorage.getItem("nodrix-compact") === "true"; } catch (_) {}
    function syncMenu() {
      document.documentElement.dataset.compact=String(compact);
      toggle.setAttribute("aria-expanded",String(mobile.matches ? drawer.open : !compact));
      toggle.setAttribute("aria-controls",mobile.matches?"nav-drawer":"navigation");
      toggle.setAttribute("aria-label",mobile.matches?menuLabel:compact?toggle.dataset.expand:toggle.dataset.collapse);
      if (mobile.matches) toggle.setAttribute("aria-haspopup","dialog");
      else toggle.removeAttribute("aria-haspopup");
    }
    function dismiss() {
      if (drawer.open) drawer.close();
      if (nav.parentElement === drawer) drawer.after(nav);
      nav.dataset.open = "false";
      syncMenu();
    }
    listen(toggle,"click", () => {
      if (!mobile.matches) {
        compact = !compact;
        try { localStorage.setItem("nodrix-compact",String(compact)); } catch (_) {}
        syncMenu();
        return;
      }
      if (drawer.open) return;
      drawer.append(nav);
      nav.dataset.open = "true";
      toggle.setAttribute("aria-expanded","true");
      drawer.showModal();
    });
    listen(drawer,"close", () => { if (!drawer.open) dismiss(); });
    listen(drawer,"click", event => {
      if (event.target.closest("[data-close-nav],a[href]")) dismiss();
      if (event.target !== drawer) return;
      const rect = drawer.getBoundingClientRect();
      if (event.clientX < rect.left || event.clientX > rect.right) dismiss();
    });
    listen(mobile,"change",dismiss);
    viewBindings.signal.addEventListener("abort",dismiss,{once:true});
    syncMenu();
    toggle.hidden = false;
    nav.dataset.navEnhanced = "true";
  }
  for (const form of document.querySelectorAll("[data-connection-selection]")) bindConnectionIntent(form, listen);
  for (const form of document.querySelectorAll(".busy-form")) {
    listen(form,"submit", event => {
      if (event.defaultPrevented) return;
      if (form.dataset.submitted === "true") { event.preventDefault(); return; }
      form.dataset.submitted = "true";
      const message = document.createElement("p");
      message.className = "working-msg"; message.setAttribute("role", "status");
      message.textContent = form.dataset.working || "";
      form.appendChild(message);
      for (const button of form.querySelectorAll("button[type=submit],button:not([type])")) {
        // A disabled submitter loses its name/value before native form
        // serialization (e.g. retirement mode). The form guards repeats.
        if (button === event.submitter || button.disabled) continue;
        button.dataset.busyDisabled = "true";
        button.disabled = true;
      }
    });
  }
  listen(window,"pageshow", event => {
    if (!event.persisted) return;
    for (const form of document.querySelectorAll(".busy-form")) {
      if (form.hasAttribute("data-install-outcome-unknown")) continue;
      delete form.dataset.submitted;
      for (const button of form.querySelectorAll("button[data-busy-disabled]")) {
        button.disabled = false;
        delete button.dataset.busyDisabled;
      }
      form.querySelector(".working-msg")?.remove();
    }
  });

  for (const select of document.querySelectorAll("[data-selection-preview]")) {
    const preview = document.getElementById(select.dataset.selectionPreview);
    if (!preview) continue;
    const update = () => { preview.textContent = select.value ? (select.selectedOptions[0]?.textContent || "") : ""; };
    listen(select,"change", update);
    listen(window,"pageshow",update);
    update();
  }


  // Optional composed dependencies use the same structured fields. No
  // arbitrary count limit or hidden JSON representation in the form.
  function bindRepeatRows(add, listSelector, templateSelector, rowSelector, removeSelector) {
    for (const button of document.querySelectorAll(add)) {
      const fieldset = button.closest("fieldset");
      const list = fieldset.querySelector(listSelector);
      const template = fieldset.querySelector(templateSelector);
      listen(button,"click", () => {
        const row = template.content.cloneNode(true);
        const first = row.querySelector("input");
        list.appendChild(row);
        bindFieldDescriptions(list);
        first?.focus();
      });

    }
    for (const list of document.querySelectorAll(listSelector)) {
      listen(list,"click", event => {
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

  bindSuggestionPickers(listen, viewBindings.signal);

  // Keep the precise RFC3339 value as the sole submitted field. The picker
  // edits UTC directly, independent of the browser's timezone or DST rules.
  for (const label of document.querySelectorAll("[data-expiry-picker]")) {
    const picker = label.querySelector("input");
    const exact = picker.form.elements.namedItem("expires_at");
    if (!exact || picker.type !== "datetime-local") continue;
    picker.disabled = false;
    label.hidden = false;
    const display = () => {
      const ms = Date.parse(exact.value);
      picker.value = Number.isFinite(ms) ? new Date(ms).toISOString().slice(0,19) : "";
    };
    display();
    picker.defaultValue = picker.value;
    listen(exact,"input",display);
    listen(picker,"change",() => {
      if (!picker.validity.valid) return;
      exact.value = picker.value ? new Date(picker.valueAsNumber).toISOString().replace(".000Z","Z") : "";
      exact.dispatchEvent(new Event("input",{bubbles:true}));
    });
  }

  // Inventory browsing is independently authorized; the service save still
  // validates every exact retained reference and its full dependency scope.
  for (const picker of document.querySelectorAll("[data-service-binding-picker]")) {
    const form = picker.closest("form"), list = form.querySelector("[data-service-binding-list]");
    const results = picker.querySelector("[data-binding-results]"), more = picker.querySelector("[data-binding-more]");
    const search = picker.querySelector("[data-binding-search]");
    const node = picker.querySelector("[data-binding-node]");
    let cursor = "", query = "", selectedNode = "", generation = 0;
    picker.hidden = false;
    const sameSelection = (a, b) =>
      ["id", "node", "resource", "source", "operation_id", "epoch", "writer_generation"].every(key => (a[key] || "") === (b[key] || "")) &&
      (a.fence || 0) === (b.fence || 0) && (a.lifecycle || false) === (b.lifecycle || false);
    const matching = selection => [...list.querySelectorAll('[name="binding_selection"]')].find(input => {
      try { const value = JSON.parse(input.value); return value.node === selection.node && value.resource === selection.resource; }
      catch (_) { return false; }
    });
    const state = selection => {
      const input = matching(selection);
      return !input ? "add" : sameSelection(JSON.parse(input.value), selection) ? "selected" : "replace";
    };
    const refreshButtons = () => {
      for (const button of results.querySelectorAll("button[data-binding-option]")) {
        try {
          const status = state(JSON.parse(button.dataset.bindingOption));
          button.disabled = status === "selected";
          button.textContent = picker.dataset[status];
        } catch (_) { button.disabled = true; }
      }
    };
    const add = selection => {
      const existing = matching(selection);
      if (existing) {
        if (sameSelection(JSON.parse(existing.value), selection)) return;
        existing.value = JSON.stringify(selection);
        existing.closest("[data-repeat-row]").querySelector("[data-binding-identity]").textContent =
          [selection.node, selection.resource, selection.source, selection.operation_id].join(" · ");
        form.dispatchEvent(new Event("input", {bubbles: true}));
        return;
      }
      const row = document.createElement("div"), name = document.createElement("p"), identity = document.createElement("bdi");
      const reference = document.createElement("input"), label = document.createElement("label"), endpoints = document.createElement("input"), remove = document.createElement("button");
      row.className = "record"; row.dataset.repeatRow = "";
      identity.dataset.bindingIdentity = "";
      identity.textContent = [selection.node, selection.resource, selection.source, selection.operation_id].join(" · ");
      name.appendChild(identity);
      reference.type = "hidden"; reference.name = "binding_selection"; reference.value = JSON.stringify(selection);
      label.textContent = picker.dataset.endpoints;
      endpoints.name = "binding_endpoints"; endpoints.dir = "ltr"; label.appendChild(endpoints);
      remove.type = "button"; remove.dataset.repeatRemove = ""; remove.textContent = picker.dataset.remove;
      row.append(name, reference, label, remove); list.appendChild(row);
      form.dispatchEvent(new Event("input", {bubbles: true}));
    };
    const load = async (next) => {
      const current = ++generation;
      if (!next) { query = search.value.trim(); selectedNode = node.value.trim(); cursor = ""; results.replaceChildren(); }
      more.hidden = true;
      const url = new URL(picker.dataset.url, location.href);
      if (query) url.searchParams.set("q", query);
      if (selectedNode) url.searchParams.set("node", selectedNode);
      if (cursor) url.searchParams.set("cursor", cursor);
      try {
        const response = await fetch(url, {credentials: "same-origin", cache: "no-store", headers: {Accept: "application/json"}});
        if (!response.ok) throw new Error("resource browse failed");
        const page = await response.json();
        if (current !== generation) return;
        if (!page.items.length) {
          const message = document.createElement("p"); message.textContent = picker.dataset.empty; results.appendChild(message);
        }
        for (const selection of page.items) {
          const row = document.createElement("div"), text = document.createElement("bdi"), button = document.createElement("button");
          row.className = "record";
          text.textContent = [selection.node, selection.resource, selection.source, selection.operation_id].join(" · ");
          button.type = "button";
          button.dataset.bindingOption = JSON.stringify(selection);
          const status = state(selection);
          button.disabled = status === "selected";
          button.textContent = picker.dataset[status];
          listen(button, "click", () => { add(selection); refreshButtons(); });
          row.append(text, button); results.appendChild(row);
        }
        cursor = page.next_cursor || ""; more.hidden = !cursor;
      } catch (_) {
        if (current !== generation) return;
        const message = document.createElement("p"); message.textContent = picker.dataset.error; results.appendChild(message);
      }
    };
    listen(picker.querySelector("[data-binding-find]"), "click", () => load(false));
    for (const input of [search, node]) listen(input, "keydown", event => {
      if (event.key === "Enter" && !event.isComposing) {
        event.preventDefault();
        load(false);
      }
    });
    listen(more, "click", () => load(true));
    listen(list, "click", event => {
      if (!event.target.closest("[data-repeat-remove]")) return;
      // The repeat-list handler removes the row first.
      refreshButtons();
    });
  }

  // Draft summary only. The signed server review controls actual traffic.
  for (const form of document.querySelectorAll("[data-nt-form]")) {
    const summary = form.closest(".nt-editor").querySelector("[data-nt-summary]");
    const value = name => form.elements.namedItem(name)?.value.trim() || "";
    const update = () => {
      for (const side of summary.querySelectorAll("[data-nt-side]")) {
        const prefix = side.dataset.ntSide + "_";
        const reverse = prefix === "r_";
        side.hidden = value("mode") === (reverse ? "forward" : "reverse");
        const nodes = [value("node_a"),value("node_b")];
        if (reverse) nodes.reverse();
        side.querySelector("[data-nt-endpoints]").textContent = nodes.map(n => n || "—").join(" → ");
        const path = value(prefix + "service_entry") ? summary.dataset.service : summary.dataset.direct;
        const rate = value(prefix + "rate");
        const offered = !rate ? summary.dataset.native : /^0+$/.test(rate) ? summary.dataset.unlimited : rate + " bit/s";
        side.querySelector("[data-nt-work]").textContent = [path, value(prefix + "protocol").toUpperCase(),
          (value(prefix + "duration") || "—") + " " + summary.dataset.seconds,
          (value(prefix + "streams") || "—") + " × " + offered].join(" · ");
      }
      summary.hidden = false;
    };
    listen(form, "change", update);
    listen(form, "input", update);
    listen(form, "click", () => queueMicrotask(update));
    update();
  }

  // This is an unvalidated rendering of the operator's draft, not a
  // Controller preview or a claim that a native path exists.
  for (const form of document.querySelectorAll("[data-service-draft]")) {
    listen(form, "keydown", event => {
      if (event.key === "Enter" && !event.isComposing && event.target instanceof HTMLInputElement &&
          !event.target.matches('input[data-choices][aria-expanded="true"]') &&
          !["button", "submit", "checkbox", "radio"].includes(event.target.type)) event.preventDefault();
    });
    const preview = form.querySelector("[data-service-preview]");
    if (!preview) continue;
    const show = (selector, values) => {
      const target = preview.querySelector(selector);
      target.replaceChildren();
      for (const value of values.length ? values : [preview.dataset.empty]) {
        const row = document.createElement("div"), text = document.createElement("bdi");
        text.textContent = value;
        row.appendChild(text);
        target.appendChild(row);
      }
    };
    const update = () => {
      const rows = [...form.querySelectorAll("[data-repeat-row]")];
      const field = (row, name) => row.querySelector(`[name="${name}"]`)?.value.trim() || "";
      const endpoints = rows.filter(row => row.querySelector('[name="endpoint_id"]'));
      const bindings = rows.filter(row => row.querySelector('[name="binding_selection"]'));
      const socket = row => {
        const address = field(row, "endpoint_address"), port = field(row, "endpoint_port");
        if (!port) return address;
        const ipv6 = address.includes(":") && !address.startsWith("[");
        return (ipv6 ? "[" + address + "]" : address) + ":" + port;
      };
      for (const role of ["ingress", "destination"]) {
        show("[data-preview-" + role + "]", endpoints.filter(row => field(row, "endpoint_role") === role)
          .map(row => field(row, "endpoint_id")).filter(Boolean));
      }
      show("[data-preview-endpoints]", endpoints.map(row => {
        const id = field(row, "endpoint_id"), address = socket(row), protocol = field(row, "endpoint_protocol");
        if (!id && !address && !protocol && !field(row, "endpoint_role")) return "";
        const role = row.querySelector('[name="endpoint_role"]').selectedOptions[0]?.textContent;
        return [role, id, address, protocol].filter(Boolean).join(" · ");
      }).filter(Boolean));
      const nodes = [];
      show("[data-preview-bindings]", bindings.map(row => {
        try {
          const s = JSON.parse(field(row, "binding_selection"));
          nodes.push(s.node);
          return [s.node, s.resource, field(row, "binding_endpoints")].filter(Boolean).join(" · ");
        } catch (_) { return ""; }
      }).filter(Boolean));
      const dependencies = preview.querySelector("[data-preview-dependencies]");
      dependencies.replaceChildren();
      show("[data-preview-nodes]", nodes);
      const appendText = (parent, text, node = false) => {
        const line = document.createElement("div"), value = document.createElement("bdi");
        if (node) {
          line.className = "service-dependency-node";
          line.setAttribute("role", "listitem");
        }
        value.textContent = text;
        line.appendChild(value); parent.appendChild(line);
      };
      for (const row of bindings) {
        let selection;
        try { selection = JSON.parse(field(row, "binding_selection")); } catch (_) { continue; }
        const item = document.createElement("div");
        item.className = "service-dependency-group";
        item.setAttribute("role", "listitem");
        appendText(item, [selection.node, selection.resource, selection.source, selection.operation_id].filter(Boolean).join(" · "));
        item.firstElementChild.className = "service-dependency-node";
        const links = document.createElement("div");
        links.className = "service-dependency-links";
        links.setAttribute("role", "list");
        const ids = field(row, "binding_endpoints").split(/\s+/).filter(Boolean);
        if (!ids.length) appendText(links, preview.dataset.serviceWide, true);
        for (const id of ids) {
          const matching = endpoints.filter(endpoint => endpoint.querySelector('[name="endpoint_id"]').value === id);
          if (!matching.length) appendText(links, id + " · " + preview.dataset.missing, true);
          for (const endpoint of matching) {
            appendText(links, [id, socket(endpoint), field(endpoint, "endpoint_protocol")].join(" · "), true);
          }
        }
        item.appendChild(links);
        dependencies.appendChild(item);
      }
      if (!dependencies.childElementCount) {
        appendText(dependencies, preview.dataset.empty);
        dependencies.firstElementChild.setAttribute("role", "listitem");
      }
      show("[data-preview-paths]", rows.map(row => field(row, "path_run_id")).filter(Boolean));
    };
    listen(form, "input", update);
    listen(form, "change", update);
    listen(form, "click", event => {
      if (event.target.closest("[data-repeat-add],[data-repeat-remove]")) update();
    });
    update();
  }

  // On a deliberate change, suspend incompatible routing inputs while
  // submitting a blank placeholder in the same row. Restore the draft
  // if the operator switches back. Initial errors stay editable.
  const suspendedRoutes = new WeakMap();
  // Keep each proxy column aligned across rows. Hide only empty options
  // so existing settings stay visible and editable after a selection change.
  for (const form of new Set([...document.querySelectorAll("[data-frp-when]")].map(el => el.closest("form")))) {
    const update = event => {
      for (const field of form.querySelectorAll("[data-frp-when]")) {
        const [key, values] = field.dataset.frpWhen.split(":");
        const scope = field.closest("[data-repeat-row]") || form;
        const value = scope.querySelector('[name="' + key + '"]')?.value || "";
        const active = values === "*" ? !!value : values.split(",").includes(value);
        const input = field.querySelector("input,select");
        if (input && event?.type === "change" && event.target.name === key &&
            scope.contains(event.target) && (key === "proxy_protocol" || key === "frp_proxy_protocol")) {
          if (!active && input.value) {
            suspendedRoutes.set(input, input.value);
            input.value = "";
          } else if (active && suspendedRoutes.has(input)) {
            input.value = suspendedRoutes.get(input);
            suspendedRoutes.delete(input);
          }
        }
        field.hidden = !active && !input?.value;
      }
    };
    listen(form,"change",update);
    listen(form,"click",event => { if (event.target.closest("[data-repeat-add]")) update(); });
    listen(window,"pageshow",update);
    update();
  }

  // Applicability comes from the native form profile. Keep inactive
  // draft values in the UI, but exclude their controls from submission.
  for (const section of document.querySelectorAll("[data-operation-when]")) {
    const conditionsFor = expression => expression.split(";").map(condition => {
      const [name, values] = condition.split(":");
      return {control: section.closest("form")?.elements.namedItem(name), values: values.split(",")};
    });
    const conditions = conditionsFor(section.dataset.operationWhen);
    const required = section.dataset.operationRequired ? conditionsFor(section.dataset.operationRequired) : [];
    if ([...conditions, ...required].some(({control}) => !control)) continue;
    const matches = list => list.every(({control, values}) => values.includes(control.value));
    const update = () => {
      const active = matches(conditions);
      section.hidden = !active;
      if (section.tagName === "FIELDSET") section.disabled = !active;
      else for (const input of section.querySelectorAll("input,select,textarea")) input.disabled = !active;
      for (const input of section.querySelectorAll("[data-required-when-active]")) input.required = active && matches(required);
    };
    for (const control of new Set([...conditions, ...required].map(item => item.control))) listen(control,"change", update);
    listen(window,"pageshow", update);
    update();
  }

  // The two SSH peers have independent auth choices. Disable inactive
  // secret fields rather than merely hiding them, so they are not sent.
  // The Controller pins preset instants. Show the same UTC value even
  // when the workstation uses another time zone or has a skewed clock.
  for (const select of document.querySelectorAll("select")) {
    if (!select.querySelector("option[data-utc]")) continue;
    const hint=document.createElement("small");
    hint.className="field-help";
    hint.dir="ltr";
    hint.setAttribute("aria-live","polite");
    select.closest("label").append(hint);
    const refresh=()=>{
      hint.textContent=select.selectedOptions[0]?.dataset.utc || "";
      hint.hidden=!hint.textContent;
    };
    listen(select,"change",refresh);
    listen(window,"pageshow",refresh);
    refresh();
  }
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
    listen(select,"change", update);
    listen(window,"pageshow",update);
    update();
  }

  for (const form of document.querySelectorAll("[data-ssh-selection]")) {
    bindSSHPeerSelection(form, listen, viewBindings.signal);
  }

  // Copy exact textarea bytes on explicit user action. Never persist a
  // command/invitation in browser storage or send it to another endpoint.
  for (const button of document.querySelectorAll("[data-copy-target]")) {
    const field = document.getElementById(button.dataset.copyTarget);
    const status = button.closest("[data-copy-field]")?.querySelector("[data-copy-status]");
    if (!field || !status) continue;
    button.hidden = false;
    listen(button, "click", async () => {
      try {
        await navigator.clipboard.writeText(field.value ?? field.textContent);
        status.textContent = button.dataset.copySuccess;
      } catch (_) {
        field.focus();
        if (typeof field.select === "function") field.select();
        else {
          const selection = window.getSelection();
          const range = document.createRange();
          range.selectNodeContents(field);
          selection.removeAllRanges();
          selection.addRange(range);
        }
        status.textContent = button.dataset.copyManual;
      }
    });
  }

  // Presentation only: the server still receives and validates the same values.
  // Hidden optional controls keep their values when a user switches back.
  for (const review of document.querySelectorAll(".bk-review")) {
    const form = review.closest("form"), output = review.querySelector("output");
    const consent = review.querySelector("[data-active-consent]");
    if (consent) {
      const confirm = consent.querySelector("input");
      const refresh = event => {
        if (event?.target === confirm) return;
        confirm.checked = false;
        consent.hidden = form.elements.paused.checked;
        confirm.required = !consent.hidden;
      };
      refresh();
      listen(form, "input", refresh);
      listen(form, "change", refresh);
    }
    const describe = () => {
      if (!review.open) return;
      const fields = [...form.elements].filter(el => el.name && !el.disabled &&
        el.type !== "hidden" && el.type !== "submit" && el.labels?.length);
      output.textContent = fields.map(el => {
        if (el.type === "checkbox") return el.checked ? el.labels[0].textContent.trim() : "";
        const value = el.selectedOptions?.[0]?.textContent || el.value;
        return value ? el.labels[0].firstChild.textContent.trim() + " · " + value : "";
      }).filter(Boolean).join("\n");
    };
    listen(review, "toggle", describe);
    listen(form, "change", describe);
    listen(form, "input", describe);
  }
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
    listen(control,"change", update);
    listen(window,"pageshow", update);
    update();
  }

  // A configured draft belongs to the submitted endpoint/path selection.
  // Both selection and settings now live in the same native POST form:
  // reconfigure carries user values without browser storage or GET URLs.
  for (const form of document.querySelectorAll("[data-connection-selection]")) {
    const configuration = form.querySelector("[data-connection-configuration]");
    const notice = form.querySelector("[data-selection-changed]");
    if (!configuration || !notice) continue;
    const fields = ["node_a", "node_b", "connectivity", "transfer", "mode"];
    const key = values => JSON.stringify(fields.filter(name =>
      name !== "mode" || values.get("connectivity") === "new").map(name=>values.get(name)));
    const starting = new FormData(form);
    const initial = key(new URLSearchParams(fields.map(name=>[name,starting.get("configured_"+name)||""])));
    const composition = form.querySelector("[data-connection-composition]");
    // A display-only projection of the draft; exact typed address parsing
    // and native validation remain on the server. Invalid/nonempty inputs
    // are never represented as an observed or validated connection.
    const prefixHost = raw => {
      const match = /^([^/]+)\/(\d+)$/.exec(raw);
      if (!match) return "";
      const [,host,bits] = match;
      if (host.includes(":")) {
        if (Number(bits)>128 || host.includes("%")) return "";
        try { new URL("http://["+host+"]/"); } catch (_) { return ""; }
      } else {
        const parts=host.split(".");
        if (Number(bits)>32 || parts.length!==4 ||
            parts.some(p=>!/^(0|[1-9]\d{0,2})$/.test(p)||Number(p)>255)) return "";
      }
      return host;
    };
    const update = () => {
      const values = new FormData(form), get = name => String(values.get(name)||"");
      const changed = initial !== key(values);
      configuration.hidden = changed;
      notice.hidden = !changed;
      for (const origin of configuration.querySelectorAll("[data-connection-origin]")) {
        const field=origin.dataset.connectionOrigin, value=get(field);
        origin.textContent=!value ? origin.dataset.empty :
          value===get("suggested_"+field) ? origin.dataset.automatic : origin.dataset.custom;
      }
      if (!composition || changed) return;
      for (const value of composition.querySelectorAll("[data-connection-value]"))
        value.textContent=get(value.dataset.connectionValue)||"—";
      const server = get("server_side")==="b" ? "b" : "a";
      for (const label of configuration.querySelectorAll("[data-map-node]")) {
        const side = label.dataset.mapNode === "server" ? server : (server === "a" ? "b" : "a");
        label.textContent = get("node_"+side);
      }
      for (const role of composition.querySelectorAll("[data-connection-role]"))
        role.textContent=role.dataset.connectionRole===server ? composition.dataset.roleServer : composition.dataset.roleClient;
      let host=get("server_host");
      if (!host) {
        if (get("connectivity")==="new") host=prefixHost(get("prefix_"+server));
        else if (get("connectivity")==="direct") host=get("underlay_"+server);
      }
      const tcp=get("control_port"), transport=get("frp_client_protocol");
      let dial=tcp;
      if (get("transfer")==="frp" && ["kcp","quic"].includes(transport)) {
        dial=get("frp_server_"+transport+"_bind_port") || get("control_bind").match(/:(\d+)$/)?.[1] || tcp;
      }
      for (const endpoint of composition.querySelectorAll("[data-connection-effective]")) {
        const kind=endpoint.dataset.connectionEffective, manual=get("control_"+kind);
        const port=kind==="dial"?dial:tcp;
        const automatic=host&&port ? (host.includes(":")?"["+host+"]":host)+":"+port : "";
        endpoint.textContent=manual||automatic||composition.dataset.empty;
        const source=composition.querySelector('[data-connection-endpoint-source="'+kind+'"]');
        if (source) source.textContent=manual?composition.dataset.sourceCustom:composition.dataset.sourceDerived;
      }
      const credential=composition.querySelector("[data-connection-credentials]");
      if (credential) credential.textContent=get("credential_a")||get("credential_b") ?
        composition.dataset.credentialsExisting:composition.dataset.credentialsAuto;
    };
    listen(form,"input", update);
    listen(form,"change", update);
    listen(form, "click", event => {
      if (event.target.closest("[data-repeat-add]")) update();
    });
    listen(window,"pageshow", update);
    // Preserve the exact server-rendered initial effective values,
    // including native IP canonicalization. Live changes are advisory.
    configuration.hidden=initial!==key(starting);
    notice.hidden=!configuration.hidden;
  }
}
// A newly configured draft starts below the path picker. Keep errors,
// explicit fragments and history restoration in control of their own focus.
function focusConnectionSettings() {
  const heading = document.getElementById("connection-settings");
  if (!heading || location.hash || heading.closest("[hidden]") ||
      document.querySelector("#panel-error, #operation-notice, #operation-preview")) return false;
  heading.focus({preventScroll:true});
  heading.scrollIntoView({block:"start"});
  return true;
}
function focusPanelView() {
  const status = document.getElementById("panel-error") || document.getElementById("operation-notice") || document.getElementById("operation-preview");
  if (status) {
    status.focus({preventScroll:false});
    return;
  }
  const heading = document.querySelector("main h1");
  if (heading) {
    heading.tabIndex = -1;
    heading.focus({preventScroll:true});
  }
}
bindPanelView();
if (performance.getEntriesByType("navigation")[0]?.type === "navigate") focusConnectionSettings();
(document.getElementById("panel-error") || document.getElementById("operation-notice") || document.getElementById("operation-preview"))?.focus({preventScroll:false});

// Progressive enhancement of authenticated, canonical read pages only.
// The server remains the sole source of markup, access and form semantics.
// No HTML/data snapshots, prefetch, synthetic POST or client-side routing table.
function enableReadNavigation() {
  if (!document.body.dataset.panelView || !window.fetch || !window.AbortController ||
      !history.pushState || !window.DOMParser) return;

  // Only the browser knows the identity and position of native/foreign
  // history entries. Without that capability keep normal document GET/POST
  // navigation, local fragments and the native unsaved-change guard.
  const browserHistory=window.navigation;
  const managed=!!browserHistory?.currentEntry?.key &&
    typeof browserHistory.traverseTo==="function" && typeof browserHistory.entries==="function";
  let activeURL=location.href;
  let activeKey=managed ? browserHistory.currentEntry.key : null;
  const group=Math.random().toString(36).slice(2);
  const scrollPositions = new Map();
  const dirty = new Set();
  let originalSelections = new WeakMap(), originalRows = new WeakMap();
  const draftForms = () => document.querySelectorAll("main form[method=post],main form[data-connection-selection]");
  // Retain only structural metadata for the live document. Native input
  // defaults already describe the initial values; never store form values.
  const captureDraftStructure = () => {
    originalSelections = new WeakMap();
    originalRows = new WeakMap();
    for (const form of draftForms()) {
      for (const select of form.querySelectorAll("select"))
        originalSelections.set(select,[...select.options].map(o=>o.selected));
      for (const list of form.querySelectorAll("[data-repeat-list],[data-probe-dependency-list]"))
        originalRows.set(list,[...list.children]);
    }
  };
  const changed = form => {
    for (const el of form.elements) {
      if (el.name==="confirm" || el.type==="hidden" || el.hasAttribute("data-node-search")) continue;
      if (el instanceof HTMLSelectElement) {
        const initial=originalSelections.get(el);
        if(initial && (el.options.length!==initial.length || [...el.options].some((o,i)=>o.selected!==initial[i]))) return true;
      } else if (el instanceof HTMLTextAreaElement) {
        if(el.value!==el.defaultValue) return true;
      } else if (el instanceof HTMLInputElement && !["button","submit","reset","image"].includes(el.type)) {
        if(el.type==="checkbox" || el.type==="radio") {
          if(el.checked!==el.defaultChecked) return true;
        } else if(el.type==="file" ? el.files?.length : el.value!==el.defaultValue) return true;
      }
    }
    for (const list of form.querySelectorAll("[data-repeat-list],[data-probe-dependency-list]")) {
      const initial=originalRows.get(list);
      if(initial && (list.children.length!==initial.length || [...list.children].some((row,i)=>row!==initial[i]))) return true;
    }
    return false;
  };
  captureDraftStructure();
  let pending = null, installation = null, leaving = false, replaying = null, detached = false;
  const currentMain = () => document.getElementById("main");
  const ownsEntry=()=>history.state?.nodrixView===group;
  const state=index=>({nodrixView:group,index});
  if(managed) {
    history.replaceState({...history.state,...state(browserHistory.currentEntry.index)},"",activeURL);
    activeKey=browserHistory.currentEntry.key;
    readNavigationOwnsFragments=true;
    if("scrollRestoration" in history) history.scrollRestoration="manual";
  }

  const feedback = document.createElement("div");
  feedback.className = "navigation-feedback";
  feedback.setAttribute("role","status");
  feedback.hidden = true;
  document.querySelector(".topbar").after(feedback);

  const beforeUnload = event => {
    if (leaving || (!installation && ![...dirty].some(form=>form.isConnected&&changed(form)))) return;
    event.preventDefault();
    event.returnValue = "";
  };
  const clearDirty = () => {
    dirty.clear();
    removeEventListener("beforeunload",beforeUnload);
  };
  const canLeave = except => {
    if (installation && installation.form !== except && !window.confirm(installation.region.dataset.leave)) return false;
    return ![...draftForms()].some(form => form !== except && changed(form)) ||
      window.confirm(document.body.dataset.navDiscard);
  };
  const samePage = (a,b) => {
    const x=new URL(a,location.href),y=new URL(b,location.href);
    x.hash=y.hash="";
    return x.href===y.href;
  };
  function hideFeedback() {
    currentMain()?.removeAttribute("aria-busy");
    feedback.hidden=true;
    feedback.replaceChildren();
  }
  function cancelPending() {
    pending?.controller.abort();
    pending=null;
    hideFeedback();
  }
  function rememberPosition() {
    scrollPositions.set(activeKey,{left:scrollX,top:scrollY});
  }
  function commitEntry(url,replace) {
    const index=browserHistory.currentEntry.index;
    if(replace) history.replaceState({...history.state,...state(index)},"",url);
    else history.pushState(state(index+1),"",url);
    activeKey=browserHistory.currentEntry.key;
    activeURL=location.href;
    detached=false;
    // Browser-owned keys, not a guessed ordinal or URL, identify scroll
    // positions. Drop positions for entries actually removed by the browser.
    const keys=new Set(browserHistory.entries().map(entry=>entry.key));
    for(const key of scrollPositions.keys()) if(!keys.has(key)) scrollPositions.delete(key);
  }
  function nativeNavigate(url,replace) {
    // A non-panel document, authorization failure, login, download or
    // incompatible response must use the normal browser path.
    leaving=true;
    if (replace && samePage(location.href,url)) {
      // During popstate the address bar may already show the target while
      // the old adopted document is still visible. A fragment-only replace
      // is not a document load. Explicitly reload the selected resource.
      if(location.href!==url) history.replaceState(history.state,"",url);
      location.reload();
    } else if (replace) location.replace(url);
    else location.assign(url);
  }
  const atActiveEntry=()=>browserHistory.currentEntry.key===activeKey && samePage(activeURL,location.href);
  function endReplay(replay) {
    if(replaying!==replay) return;
    clearTimeout(replay.timer);
    replaying=null;
  }
  function finishReplay(replay) {
    if(replaying!==replay || replay.key!==activeKey || !atActiveEntry()) return false;
    endReplay(replay);
    activeURL=location.href;
    detached=false;
    hideFeedback();
    syncDetailViews(location.hash);
    applyRestorationIntent(replay.intent,true);
    return true;
  }
  function reportDetached() {
    if(atActiveEntry() || pending || replaying) return;
    // Restoration is not a successful cancellation unless the actual
    // browser entry matches. Keep the live draft and distinguish this
    // retained view from the address bar without rewriting another entry.
    detached=true;
    feedback.className="navigation-feedback error";
    feedback.setAttribute("role","alert");
    const exists=browserHistory.entries().some(entry=>entry.key===activeKey && samePage(entry.url,activeURL));
    feedback.textContent=document.body.dataset[exists?"navRestoreError":"navRestoreMissing"]+" ";
    if(exists) {
      const retry=document.createElement("button");
      retry.type="button";
      retry.textContent=document.body.dataset.navRetry;
      // Recovery restores the retained entry only. A failed replay
      // cannot carry an earlier authorization to leave into this Retry.
      retry.addEventListener("click",()=>restoreActiveEntry());
      feedback.append(retry);
    }
    feedback.hidden=false;
  }
  function failReplay(replay) {
    if(replaying!==replay || finishReplay(replay)) return;
    endReplay(replay);
    reportDetached();
    // A local section is useful even when its history entry is gone.
    // Never execute a deferred departure after unsuccessful recovery.
    if(detached) applyRestorationIntent(replay.intent,false);
  }
  function fallbackReplay(replay) {
    if(replaying!==replay || finishReplay(replay) || replay.fallback) return;
    // The Navigation API can reject before committing. Use the native
    // History API only when both live browser entries and their actual
    // same-document indices are still known. Never guess an offset,
    // change a destination URL/state, or retry over a newer traversal.
    const entries=browserHistory.entries(), current=browserHistory.currentEntry;
    const target=entries.find(entry=>entry.key===replay.key);
    if(current.key!==replay.from || !target || !target.sameDocument ||
      !current.sameDocument || entries[current.index]?.key!==current.key ||
      entries[target.index]?.key!==target.key || !samePage(target.url,activeURL)) {
      failReplay(replay);
      return;
    }
    replay.fallback=true;
    // history.go has no completion promise (and can be ignored by the
    // browser). A timeout only reports the unconfirmed restoration; the
    // popstate handler still checks the actual key if it arrives later.
    replay.timer=setTimeout(()=>failReplay(replay),3000);
    try { history.go(target.index-current.index); }
    catch (_) { failReplay(replay); }
  }
  function restoreActiveEntry(intent=null) {
    // A detached view stays visibly detached until recovery is confirmed.
    if(pending || !detached) cancelPending();
    if(replaying) { replaying.intent=intent; return; }
    if(atActiveEntry()) {
      if(detached) {
        detached=false;
        activeURL=location.href;
        hideFeedback();
        syncDetailViews(location.hash);
      }
      applyRestorationIntent(intent,true);
      return;
    }
    const replay={key:activeKey,from:browserHistory.currentEntry.key,intent,fallback:false,timer:null};
    replaying=replay;
    if(!browserHistory.entries().some(entry=>entry.key===replay.key && samePage(entry.url,activeURL))) {
      failReplay(replay);
      return;
    }
    const failed=()=>fallbackReplay(replay);
    try {
      const traversal=browserHistory.traverseTo(replay.key);
      traversal.committed.catch(failed);
      traversal.finished.catch(failed);
    } catch (_) { failed(); }
  }
  function scrollFragment(hash) {
    const target=fragmentTarget(hash);
    if(!target) return false;
    if(!target.hasAttribute("tabindex") && target.tabIndex<0) target.tabIndex=-1;
    target.focus({preventScroll:true});
    target.scrollIntoView({block:"start"});
    return true;
  }
  function applyRestorationIntent(intent,restored) {
    if(!intent) return;
    if(!intent.local) {
      if(restored) intent.depart();
      return;
    }
    const {url,replace}=intent;
    if(!samePage(activeURL,url.href)) return;
    if(restored) {
      rememberPosition();
      // Only the restored resource owns a history entry we may change.
      // Tabs replace it; nested anchors keep normal Back/Forward behavior.
      commitEntry(url.href,replace || url.href===activeURL);
    } else if(!fragmentTarget(url.hash)) return;
    // Detached local presentation uses the already authorized live DOM.
    // Leave the actual URL, keys and recovery feedback untouched.
    syncDetailViews(url.hash);
    if(!replace) scrollFragment(url.hash);
  }
  function selectFragment(url,replace) {
    const intent={local:true,url,replace};
    if(detached && !atActiveEntry()) {
      if(replaying) replaying.intent=intent;
      applyRestorationIntent(intent,false);
      return;
    }
    restoreActiveEntry(intent);
  }
  function invalidateDeferredIntent() {
    if(replaying) replaying.intent=null;
  }
  function requestRead(url,except) {
    // A new explicit choice supersedes a deferred departure even when
    // the operator declines its discard prompt.
    invalidateDeferredIntent();
    if(!canLeave(except)) {
      if(pending) restoreActiveEntry();
      return;
    }
    if(detached && !replaying) nativeNavigate(url,samePage(location.href,url));
    else restoreActiveEntry({depart:()=>navigate(url)});
  }
  function restoreFragmentEntry() {
    cancelPending();
    const key=browserHistory.currentEntry.key;
    if(key!==activeKey) rememberPosition();
    // A native same-resource fragment is already committed by the browser.
    // Adopt this entry, preserving every other entry and its actual key.
    commitEntry(location.href,true);
    syncDetailViews(location.hash);
    const position=scrollPositions.get(activeKey);
    if(position) scrollTo(position);
    else scrollFragment(location.hash);
  }
  function markEdited(form) {
    if (!form?.closest("main")) return;
    if (formMethod(form)==="post" || form.matches("[data-connection-selection]")) {
      if (changed(form)) {
        if (!dirty.size) addEventListener("beforeunload",beforeUnload);
        dirty.add(form);
      } else {
        dirty.delete(form);
        if (!dirty.size) removeEventListener("beforeunload",beforeUnload);
      }
    }
    // An earlier discard decision cannot authorize leaving after a
    // newer input/structural edit, including while restoration is pending.
    invalidateDeferredIntent();
    if (pending) restoreActiveEntry();
  }
  for (const name of ["input","change"]) document.addEventListener(name,event=>{
    if (event.target.matches?.("input:not([type=hidden]):not([name=confirm]):not([data-node-search]),select,textarea")) markEdited(event.target.form);
  });
  document.addEventListener("click",event=>{
    // A row-removal handler can detach its button before this bubble
    // listener runs. The original event path still identifies the form.
    const path=event.composedPath();
    if(path.some(el=>el.matches?.("[data-repeat-add],[data-repeat-remove],[data-add-probe-dependency],[data-remove-probe-dependency]")))
      markEdited(path.find(el=>el instanceof HTMLFormElement));
  });

  function eligibleURL(raw) {
    const url=new URL(raw,activeURL);
    return url.origin===location.origin && (url.protocol==="http:" || url.protocol==="https:") &&
      !url.username && !url.password &&
      !url.pathname.startsWith("/assets/") && url.pathname!=="/login" &&
      url.pathname!=="/logout" && !url.pathname.endsWith("/download") ? url : null;
  }
  // Named controls (e.g. the SSH retry's hidden action) can shadow
  // form.action. Resolve the actual native destination attributes instead.
  // method and target are also valid control names (the public-check
  // filter is named "method"). Read attributes consistently for drafts
  // and submissions so native and enhanced navigation agree.
  function formMethod(form, submitter) {
    return (submitter?.getAttribute("formmethod") ?? form.getAttribute("method") ?? "get").toLowerCase();
  }
  function formDestination(form, submitter) {
    return eligibleURL((submitter?.getAttribute("formaction") ?? form.getAttribute("action")) || activeURL);
  }
  function adoptView(next) {
    // Retain the shell roots. Refresh permission-sensitive and locale
    // dependent children only when the server's markup differs.
    viewBindings?.abort();
    const sync = selector => {
      const live=document.querySelector(selector),incoming=next.querySelector(selector);
      if (live.innerHTML!==incoming.innerHTML)
        live.replaceChildren(...[...incoming.childNodes].map(node=>document.importNode(node,true)));
    };
    for (const selector of [".topbar","#navigation","#nav-toggle","#nav-drawer",".skip"]) sync(selector);
    document.getElementById("nav-drawer").setAttribute("aria-label",next.getElementById("nav-drawer").getAttribute("aria-label"));
    document.getElementById("navigation").dataset.open="false";
    document.getElementById("nav-toggle").setAttribute("aria-expanded","false");
    currentMain().replaceWith(document.importNode(next.getElementById("main"),true));
    document.documentElement.lang=next.documentElement.lang;
    document.documentElement.dir=next.documentElement.dir;
    document.title=next.title;
    for (const name of ["navLoading","navError","navRetry","navDiscard","navRestoreError","navRestoreMissing"])
      if (next.body.dataset[name] !== undefined) document.body.dataset[name]=next.body.dataset[name];
    clearDirty();
    bindPanelView();
    captureDraftStructure();
  }
  // Only the already approved ordinary SSH installation form uses a
  // live POST observation. The same server action, CSRF, selection lock,
  // response markup and native no-JS POST remain authoritative. Never
  // retry a mutation on a lost response or convert it to a second job.
  function stopInstallation(interrupted=false) {
    if (!installation) return;
    const job=installation;
    installation=null;
    clearTimeout(job.timer);
    job.poll?.abort();
    job.controller.abort();
    if (interrupted) {
      job.form.setAttribute("data-install-outcome-unknown","");
      job.region.querySelector("[data-progress-status]").textContent=job.region.dataset.unknown;
      job.region.querySelector("[data-progress-receipt]").hidden=false;
      for (const el of job.form.elements) {
        if (el.type==="password"||el.name==="target_key"||el.name==="jump_key") el.value="";
      }
      clearDirty();
    }
    removeEventListener("beforeunload",beforeUnload);
    if (dirty.size) addEventListener("beforeunload",beforeUnload);
  }
  async function submitSSHInstallation(form, submitter) {
    const region=form.querySelector("[data-ssh-live]");
    if (!region || installation) return;
    if (!canLeave(form)) return;
    const url=formDestination(form,submitter), statusURL=eligibleURL(region.dataset.statusUrl);
    if (!url || !statusURL) return;
    let values;
    try { values=new URLSearchParams(new FormData(form,submitter || undefined)); }
    catch (_) { return; }
    url.searchParams.set("lang",document.documentElement.lang);
    statusURL.searchParams.set("lang",document.documentElement.lang);
    cancelPending();
    rememberPosition();
    const job={form,region,controller:new AbortController(),poll:null,timer:null};
    installation=job;
    addEventListener("beforeunload",beforeUnload);
    form.dataset.submitted="true";
    for(const el of form.elements) el.disabled=true;
    region.hidden=false;
    const status=region.querySelector("[data-progress-status]");
    const details=region.querySelector("[data-progress-details]");
    const value=(selector,v)=>{region.querySelector(selector).textContent=v || "—";};
    const fmt=n=>Number.isSafeInteger(n)&&n>=0?new Intl.NumberFormat("en-US").format(n)+" B":"—";
    const file=(n,total)=>n==null?"—":fmt(n)+" / "+fmt(total);
    let lastAttempt=Number(region.dataset.priorAttempt||0);
    let lastObservation="";
    async function poll() {
      if (installation!==job) return;
      job.poll=new AbortController();
      try {
        const response=await fetch(statusURL,{credentials:"same-origin",cache:"no-store",signal:job.poll.signal,headers:{Accept:"application/json"}});
        if (installation!==job) return;
        if (response.ok && (response.headers.get("Content-Type")||"").includes("application/json")) {
          const result=await response.json();
          if (installation!==job) return;
          if (result.Attempt>lastAttempt && result.Progress) {
            details.hidden=false;
            const v=result.Progress;
            if (result.ObservedAt!==lastObservation || status.textContent===region.dataset.unavailable) {
              lastObservation=result.ObservedAt;
              status.textContent=result.Stage || result.State;
            }
            value("[data-progress-source]",result.Source);
            value("[data-progress-unavailable-source]",result.UnavailableSource);
            value("[data-progress-stage]",result.Stage);
            value("[data-progress-launcher]",file(v.LauncherBytes,v.ExpectedLauncherBytes));
            value("[data-progress-artifact]",file(v.ArtifactBytes,v.ExpectedArtifactBytes));
            value("[data-progress-read]",fmt(v.SSHReadBytes));
            value("[data-progress-written]",fmt(v.SSHWrittenBytes));
            value("[data-progress-elapsed]",result.Elapsed);
            value("[data-progress-observed]",result.ObservedAt);
          }
        } else if (response.status!==404 || lastObservation) status.textContent=region.dataset.unavailable;
      } catch (_) {
        if (installation===job) status.textContent=region.dataset.unavailable;
      } finally {
        if (installation===job) job.timer=setTimeout(poll,1000);
      }
    }
    try {
      const result=fetch(url,{method:"POST",body:values,credentials:"same-origin",cache:"no-store",signal:job.controller.signal,headers:{Accept:"text/html"}});
      poll();
      const response=await result;
      if (installation!==job) return;
      const finalURL=new URL(response.url);
      const type=response.headers.get("Content-Type")||"";
      if (finalURL.origin!==location.origin || !type.includes("text/html") || ![200,413,422].includes(response.status)) throw Error("unconfirmed");
      const next=parsePanelHTML(await response.text());
      if (installation!==job) return;
      if (response.status===413 && !next.querySelector("#panel-error")) throw Error("unconfirmed");
      const required=[".topbar","#navigation","#nav-toggle","#nav-drawer",".skip","#main"];
      if (required.some(selector=>!next.querySelector(selector)) ||
        next.querySelector(".owner-label bdi")?.textContent!==document.querySelector(".owner-label bdi")?.textContent ||
        next.documentElement.lang!==document.documentElement.lang) throw Error("unconfirmed");
      // Only the exact selected receipt may become the canonical detail
      // URL. The POST response may contain the one-time invitation after
      // a failure, so do not discard it by issuing an extra GET.
      const detail=next.querySelector("[data-ssh-receipt-url]")?.dataset.sshReceiptUrl;
      const canonical=detail===region.dataset.receiptUrl ? eligibleURL(detail) : finalURL;
      if (!canonical) throw Error("unconfirmed");
      canonical.searchParams.set("lang",document.documentElement.lang);
      stopInstallation();
      commitEntry(canonical.href,samePage(activeURL,canonical.href));
      try { adoptView(next); } catch (_) { nativeNavigate(canonical.href,true); return; }
      hideFeedback();
      focusPanelView();
      if(!document.getElementById("panel-error"))scrollTo({top:0,left:0});
    } catch (_) {
      if (installation!==job) return;
      // Preserve the last observation and offer only an explicit receipt
      // lookup. No automatic replay and no browser persistence of secrets.
      stopInstallation(true);
    }
  }
  async function navigate(url, popKey=null) {
    const pop=popKey!==null;
    stopInstallation(true);
    cancelPending();
    rememberPosition();
    const job={controller:new AbortController()};
    pending=job;
    feedback.className="navigation-feedback";
    feedback.setAttribute("role","status");
    feedback.textContent=document.body.dataset.navLoading;
    feedback.hidden=false;
    currentMain().setAttribute("aria-busy","true");
    try {
      const response=await fetch(url,{signal:job.controller.signal,credentials:"same-origin",cache:"no-store",headers:{Accept:"text/html"}});
      if(pending!==job) return;
      const finalURL=new URL(response.url);
      const requestedURL=new URL(url,location.href);
      if(!response.redirected && requestedURL.hash && samePage(requestedURL,finalURL))
        finalURL.hash=requestedURL.hash;
      const type=response.headers.get("Content-Type") || "";
      // Do not buffer binary responses or replace auth/error documents
      // with an old authenticated shell.
      if (!response.ok || finalURL.origin!==location.origin || !type.toLowerCase().includes("text/html")) {
        nativeNavigate(response.redirected ? finalURL.href : url,pop);
        return;
      }
      const next=parsePanelHTML(await response.text());
      if(pending!==job) return;
      const required=[".topbar","#navigation","#nav-toggle","#nav-drawer",".skip","#main"];
      if(next.body.dataset.panelView!==document.body.dataset.panelView ||
        required.some(selector=>!next.querySelector(selector)) ||
        next.querySelector(".owner-label bdi")?.textContent!==document.querySelector(".owner-label bdi")?.textContent) {
        nativeNavigate(finalURL.href,pop);
        return;
      }
      // Commit URL and view together after a usable response has arrived.
      // A traversal can have moved again before its response is adopted.
      if(browserHistory.currentEntry.key!==(pop ? popKey : activeKey)) return;
      commitEntry(finalURL.href,pop || samePage(activeURL,finalURL.href));
      try { adoptView(next); } catch (_) { nativeNavigate(finalURL.href,true); return; }
      hideFeedback();
      focusPanelView();
      if (!document.getElementById("panel-error") && !document.getElementById("operation-notice") && !document.getElementById("operation-preview")) {
        const position=pop && scrollPositions.get(activeKey);
        if(position) scrollTo(position);
        else if(!scrollFragment(finalURL.hash) && (pop || !focusConnectionSettings())) scrollTo({top:0,left:0});
      }
    } catch(error) {
      if(pending!==job || error.name==="AbortError") return;
      if(pop || !samePage(activeURL,location.href)) {
        nativeNavigate(location.href,true);
        return;
      }
      currentMain()?.removeAttribute("aria-busy");
      feedback.className="navigation-feedback error";
      feedback.setAttribute("role","alert");
      feedback.textContent=document.body.dataset.navError+" ";
      const retry=document.createElement("button");
      retry.type="button";
      retry.textContent=document.body.dataset.navRetry;
      retry.addEventListener("click",()=>requestRead(url));
      feedback.append(retry);
    } finally {
      if(pending===job) pending=null;
    }
  }
  document.addEventListener("click",event=>{
    if(!managed || event.defaultPrevented || event.button!==0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    const a=event.target.closest?.("a[href]");
    if(!a || (!a.closest("[data-panel-navigation]") && !a.matches(".skip")) ||
      a.hasAttribute("data-native-navigation") || a.hasAttribute("download") ||
      (a.target && a.target!=="_self")) return;
    const url=eligibleURL(a.getAttribute("href"));
    if(!url) return;
    event.preventDefault();
    if(a.hasAttribute("data-refresh-members")) {
      url.hash="connection-view-members";
      requestRead(url.href);
      return;
    }
    if(url.hash && samePage(activeURL,url.href)) {
      selectFragment(url,!!a.closest("[data-detail-navigation]"));
      return;
    }
    // The active menu/tab with the same effective URL is already loaded.
    // Explicit refresh actions are not navigation tabs and still read fresh data.
    const selected=a.matches("[aria-current=page]") && a.closest("#navigation nav,.tabs");
    const current=new URL(activeURL);
    const target=new URL(url);
    for(const u of [current,target])
      if(u.searchParams.get("lang")===document.documentElement.lang) u.searchParams.delete("lang");
    if(selected && current.href===target.href && !pending && !detached) {
      invalidateDeferredIntent();
      return;
    }
    requestRead(url.href);
  });
  document.addEventListener("submit",event=>{
    const form=event.target, submitter=event.submitter;
    if(!(form instanceof HTMLFormElement) || event.defaultPrevented) return;
    const method=formMethod(form,submitter);
    const target=submitter?.getAttribute("formtarget") ?? form.getAttribute("target");
    if(target && target!=="_self") return;
    if(managed && method==="get" && form.closest("[data-panel-navigation]") && !form.hasAttribute("data-native-navigation")) {
      const url=formDestination(form,submitter);
      if(url) {
        let data;
        try { data=new FormData(form,submitter || undefined); } catch (_) { return; }
        if([...data.values()].every(value=>typeof value==="string")) {
          event.preventDefault();
          url.search=new URLSearchParams(data).toString();
          requestRead(url.href,form);
          return;
        }
      }
    }
    if(managed && !detached && method==="post" && form.hasAttribute("data-ssh-install-progress") && form.querySelector("[data-ssh-live]")) {
      event.preventDefault(); event.stopImmediatePropagation();
      if (!installation && form.dataset.submitted!=="true") restoreActiveEntry({depart:()=>submitSSHInstallation(form,submitter)});
      return;
    }
    // Preserve the native POST/redirect, signed review and download behavior.
    invalidateDeferredIntent();
    if(!canLeave(form)) {
      if(pending) restoreActiveEntry();
      event.preventDefault();
      event.stopImmediatePropagation();
      return;
    }
    if(replaying) endReplay(replaying);
    stopInstallation(true);
    if(pending || !detached) cancelPending();
    leaving=true;
    queueMicrotask(()=>{if(event.defaultPrevented) leaving=false;});
  },true);
  if(managed) {
    browserHistory.addEventListener("navigate",event=>{
      const replay=replaying;
      if(!replay) return;
      if(event.navigationType==="traverse" && event.destination.key===replay.key) {
        if(replay.fallback) event.signal.addEventListener("abort",()=>failReplay(replay),{once:true});
        return;
      }
      // A different native navigation supersedes the old continuation
      // before its rejected promise can schedule another traversal.
      endReplay(replay);
      const reconcile=()=>reportDetached();
      event.signal.addEventListener("abort",reconcile,{once:true});
      if(event.navigationType!=="traverse") queueMicrotask(reconcile);
    });
    addEventListener("popstate",()=>{
      const key=browserHistory.currentEntry.key;
      if(replaying) {
        const replay=replaying;
        if(finishReplay(replay)) return;
        endReplay(replay);
      }
      if(samePage(activeURL,location.href)) {
        restoreFragmentEntry();
        return;
      }
      if(!canLeave()) {
        restoreActiveEntry();
        return;
      }
      if(!ownsEntry()) {
        cancelPending();
        nativeNavigate(location.href,true);
        return;
      }
      navigate(location.href,key);
    });
    addEventListener("hashchange",()=>{
      // Some native fragment changes need reconciliation without a popstate.
      // Never apply a destination fragment to a different retained resource.
      if(!replaying && browserHistory.currentEntry.key!==activeKey &&
        samePage(activeURL,location.href)) restoreFragmentEntry();
    });
  }
  addEventListener("pagehide",()=>{if(replaying) endReplay(replaying);stopInstallation(true);cancelPending();});
  addEventListener("pageshow",()=>{
    leaving=false;
    if(!managed) return;
    // A restored document can retain the live draft after pagehide
    // cleared its feedback. Do not present a detached view as restored.
    if(!atActiveEntry()) reportDetached();
    else if(detached) {
      detached=false;
      hideFeedback();
      syncDetailViews(location.hash);
    }
  });
}
enableReadNavigation();

// Raw traffic uses bytes per second. Show an explicit axis unit whenever
// current and historical rates have different scales or coverage.
function overviewLegend(card, peak) {
  const labels=[...card.querySelectorAll("[data-rate]")];
  const rate=el=>Number(el.dataset.rate)*8;
  const units=["bps","Kbps","Mbps","Gbps","Tbps"];
  const powerFor=value=>Math.max(0,Math.min(units.length-1,Math.floor(Math.log10(value||1)/3)));
  const power=powerFor(peak || Math.max(0,...labels.map(el=>rate(el)||0)));
  const scale=1000**power, unit=units[power];
  let showUnit=false;
  for(const el of labels) {
    const bits=rate(el);
    if(!Number.isFinite(bits) || !el.dataset.rate) {
      showUnit=true;
      continue;
    }
    const index=bits/scale>=1000 || (bits && bits/scale<.01) ? powerFor(bits) : power;
    if(index!==power) showUnit=true;
    const v=bits/(1000**index), suffix=document.createElement("small");
    suffix.textContent=units[index];
    el.replaceChildren(v>0 && v<.1?String(Number(v.toPrecision(2))):v.toFixed(1)," ",suffix);
  }
  const step=10**Math.floor(Math.log10((peak||scale)/4));
  const max=4*step*Math.ceil((peak||scale)/(4*step));
  const digits=[.25,.5,.75,1].map(f=>String(Number((max*f/scale).toPrecision(3))).length);
  return {max,scale,unit,showUnit,left:Math.max(showUnit?48:33,9+6*Math.max(...digits))};
}

function overviewFills(add,top,bottom) {
  const defs=add("defs",{});
  const gap=add("pattern",{id:"ov-gap",width:5,height:5,patternUnits:"userSpaceOnUse"},defs);
  add("line",{x1:0,y1:5,x2:5,y2:0,stroke:"var(--muted)",opacity:.18},gap);
  for (const [idx,color] of ["var(--series-ingress)","var(--series-egress)"].entries()) {
    const gradient=add("linearGradient",{id:"ov-fill-"+(idx+1),x1:0,x2:0,y1:top,y2:bottom,gradientUnits:"userSpaceOnUse"},defs);
    add("stop",{offset:0,"stop-color":color,"stop-opacity":.23},gradient);
    add("stop",{offset:1,"stop-color":color,"stop-opacity":.015},gradient);
  }
}

function overviewInspector(plot,{output,select,cursor,rows,byMinute,start,end,x,time,scale,unit}) {
  const main=plot.closest("main"), labels=[...plot.closest("[data-overview-traffic]").querySelectorAll(".ov-rates strong span")];
  plot.setAttribute("role","slider");
  plot.setAttribute("aria-valuemin",0);
  plot.setAttribute("aria-valuemax",end-start);
  let minute=end;
  const inspect=(at,visible=true)=>{
    minute=Math.max(start,Math.min(end,at));
    const row=rows[byMinute.get(minute)], cx=x(minute);
    select(minute,row);
    cursor.setAttribute("visibility",visible?"visible":"hidden");
    const parts=[time(minute)+" UTC"];
    if(row) {
      labels.forEach((label,i)=>{
        const rate=row[i+1]*8/scale;
        parts.push(label.textContent.trim()+" "+(rate>0 && rate<.01?Number(rate.toPrecision(2)):rate.toFixed(2))+" "+unit);
      });
      const count=row.at(-1);
      parts.push(count+" "+(count===1?main.dataset.chartOne:main.dataset.chartMany));
    } else parts.push(plot.dataset.noSamples);
    output.textContent=parts.join("\n");
    plot.setAttribute("aria-valuenow",minute-start);
    plot.setAttribute("aria-valuetext",parts.join(" · "));
    output.hidden=!visible;
    if (visible) {
      const width=output.offsetWidth;
      output.style.left=Math.max(0,cx+width+14>plot.clientWidth?cx-width-10:cx+10)+"px";
    }
  };
  const hide=()=>inspect(end,false);
  plot.tabIndex=0;
  plot.onkeydown=e=>{
    if (!["ArrowLeft","ArrowRight","Home","End","Escape"].includes(e.key)) return;
    e.preventDefault();
    if(e.key==="Escape") return hide();
    inspect(e.key==="Home"?start:e.key==="End"?end:minute+(e.key==="ArrowLeft"?-1:1));
  };
  plot.onfocus=()=>{if(plot.matches(":focus-visible")) inspect(end);};
  plot.onblur=hide;
  const svg=plot.querySelector("svg");
  svg.onpointerleave=e=>{if(e.pointerType==="mouse") hide();};
  svg.onpointerdown=svg.onpointermove=e=>{
    if (e.type==="pointermove" && e.pointerType!=="mouse") return;
    const pos=e.clientX-svg.getBoundingClientRect().left;
    inspect(start+Math.round((pos-x(start))*(end-start)/(x(end)-x(start))));
  };
  hide();
}

function overviewPlot(plot, period) {
  const card = plot.closest("[data-overview-traffic]");
  plot.onfocus = plot.onkeydown = null;
  if (card) {
    plot.onblur = null;
    for (const name of ["role","aria-valuemin","aria-valuemax","aria-valuenow","aria-valuetext"]) plot.removeAttribute(name);
    card.querySelector("[data-rate-gap]").hidden = true;
  }
  plot.removeAttribute("tabindex");
  const end = Math.floor(Number(plot.dataset.end)/60);
  const start = end - period + 1;
  const rows = plot.dataset.points.split(";").filter(Boolean)
    .map(row => row.split(",").map(Number)).filter(row => row[0]>=start && row[0]<=end);
  const peak = card && Math.max(0,...rows.flatMap(r=>[r[1],r[2]]))*8;
  const chartScale = card && overviewLegend(card, peak);
  if (!plot.dataset.points) return;
  const output = document.createElement("output");
  plot.replaceChildren(output);
  if (!rows.length) {
    output.textContent = plot.dataset.noSamples;
    return;
  }
  const svg = document.createElementNS("http://www.w3.org/2000/svg","svg");
  svg.setAttribute("aria-hidden","true");
  plot.prepend(svg);
  function add(tag, attrs, parent=svg) {
    const el = document.createElementNS(svg.namespaceURI,tag);
    for (const [k,v] of Object.entries(attrs)) el.setAttribute(k,v);
    parent.append(el);
    return el;
  }
  const percent = plot.hasAttribute("data-percent");
  const max = card ? chartScale.max : percent ? 100 : Math.max(1,...rows.flatMap(r=>[r[1],r[2]]))*8;
  const scale = card ? chartScale.scale : max>=1e9 ? 1e9 : max>=1e6 ? 1e6 : max>=1e3 ? 1e3 : 1;
  const unit = card ? chartScale.unit : percent ? "%" : ({1:"bps",1000:"Kbps",1000000:"Mbps",1000000000:"Gbps"})[scale];
  const height=Math.max(100,svg.clientHeight || 121), top=card?9:21, bottom=height-(card?24:25);
  const left=card?chartScale.left:48;
  const span = Math.max(1, plot.clientWidth - left - (card?17:6));
  const x = t => left+span*(t-start)/(period-1);
  const time = t => new Date(t*60000).toLocaleTimeString("en-GB",{timeZone:"UTC",hour:"2-digit",minute:"2-digit"});
  function label(x,y,value,anchor="start") {
    add("text",{x,y,"text-anchor":anchor}).textContent=value;
  }
  if (!card) label(0,10,unit);
  else if (chartScale.showUnit) label(0,height-4,unit);
  for (const f of (card?[0,.25,.5,.75,1]:[0,.5,1])) {
    const y = bottom-(bottom-top)*f;
    add("line",{x1:card?left:46,x2:x(end),y1:y,y2:y,stroke:card?"var(--line)":"currentColor",
      opacity:card?1:.18,"stroke-dasharray":card?(f?"3 4":"none"):"3 3"});
    label(card?left-7:0,y+3,Number((max*f/scale).toPrecision(3)),card?"end":"start");
  }
  const ticks = card ? (period===15?3:span<400?4:6) : Math.min(6, Math.max(1, Math.floor(span / 60)));
  for(let i=span<54?ticks:0;i<=ticks;i++) {
    const t = start + Math.round((period-1)*i/ticks);
    label(x(t),height-(card?4:6),time(t),!card && i===ticks?"end":"middle");
  }
  const byMinute = new Map(rows.map((row,i)=>[row[0],i]));
  if (card) {
    overviewFills(add,top,bottom);
    // A missing receipt minute is not a zero or a membership change.
    for (let t=start;t<=end;t++) {
      if (byMinute.has(t)) continue;
      const from=t;
      while (t<end && !byMinute.has(t+1)) t++;
      const a=x(Math.max(start,from-.5)), b=x(Math.min(end,t+.5));
      add("rect",{x:a,y:top,width:b-a,height:bottom-top,fill:"url(#ov-gap)"});
      card.querySelector("[data-rate-gap]").hidden=false;
    }
  }
  // Close the shaded area separately for each uninterrupted sequence.
  // Missing minutes and changes in reporting coverage are actual gaps.
  const contiguous = (a,b) => a && b && b[0]===a[0]+1 && a.at(-1)===b.at(-1);
  const cursor=add("line",{y1:top,y2:bottom,stroke:"currentColor",opacity:.38,"stroke-dasharray":"3 3"});
  const markers=[];
  for(const col of (percent ? [1] : [1,2])) {
    const color = percent ? "var(--metric-color,var(--series-ingress))" :
      col===1 ? "var(--series-ingress)" : "var(--series-egress)";
    const y = r=>bottom-(bottom-top)*r[col]*(percent ? 100 : 8)/max;
    let d="", segment=[];
    rows.forEach((r,i)=>{
      const cx=x(r[0]), cy=y(r);
      d+=(segment.length?"L":"M")+cx+" "+cy;
      segment.push(cx+","+cy);
      if (contiguous(r,rows[i+1])) return;
      if (segment.length===1) add("circle",{cx,cy,r:2,fill:color});
      else {
        const left=x(rows[i+1-segment.length][0]);
        add("polygon",{points:[left+","+bottom,...segment,cx+","+bottom].join(" "),fill:card?"url(#ov-fill-"+col+")":color,"fill-opacity":card?1:.1});
      }
      segment=[];
    });
    add("path",{d,fill:"none",stroke:color,"stroke-width":card?(period>60?1.25:2.35):1.9,"stroke-linejoin":"round","stroke-linecap":card?"round":"butt"});
    markers.push({dot:add("circle",{r:3.4,fill:color,stroke:"var(--surface)","stroke-width":1.5}),y});
  }
  const main=plot.closest("main");
  const select=(minute,row)=>{
    const cx=x(minute);
    cursor.setAttribute("x1",cx);
    cursor.setAttribute("x2",cx);
    for (const {dot,y} of markers) {
      dot.setAttribute("visibility",row?"visible":"hidden");
      if (row) {
        dot.setAttribute("cx",cx);
        dot.setAttribute("cy",y(row));
      }
    }
  };
  if (card) {
    overviewInspector(plot,{output,select,cursor,rows,byMinute,start,end,x,time,scale,unit});
    return;
  }
  const show = r => {
    select(r[0],r);
    const count=r.at(-1);
    const nodes=count+" "+(count===1?main.dataset.chartOne:main.dataset.chartMany);
    const reading=percent ? (r[1]*100).toFixed(1)+"%" :
      "↓ "+(r[1]*8/scale).toFixed(2)+" ↑ "+(r[2]*8/scale).toFixed(2)+" "+unit;
    output.textContent=time(r[0])+" UTC · "+reading+" · "+nodes;
  };
  let index=rows.length-1;
  plot.tabIndex=0;
  plot.onkeydown=e=>{
    if(!["ArrowLeft","ArrowRight"].includes(e.key)) return;
    e.preventDefault();
    index=Math.max(0,Math.min(rows.length-1,index+(e.key==="ArrowLeft"?-1:1)));
    show(rows[index]);
  };
  plot.onfocus=()=>show(rows[index]);
  svg.onpointerleave=()=>{ if (!plot.matches(":focus")) show(rows[rows.length-1]); };
  svg.onpointerdown=svg.onpointermove=e=>{
    const rect=svg.getBoundingClientRect(), pos=e.clientX-rect.left;
    const minute=start+Math.round((pos-48)*(period-1)/span);
    if (minute<start || minute>end) return show(rows[index]);
    if (!byMinute.has(minute)) {
      select(minute,null);
      output.textContent=time(minute)+" UTC · "+plot.dataset.noSamples;
      return;
    }
    index=byMinute.get(minute);
    show(rows[index]);
  };
  show(rows[index]);
}

function bindRateChart(root, signal) {
  let period = 60;
  let plotWidth = 0, plotHeight = 0;
  const overview = root.hasAttribute("data-network-overview");
  const resize = new ResizeObserver(([entry])=>{
    const plot = entry.target;
    if (!plot.isConnected || (plotWidth===plot.clientWidth && (!overview || plotHeight===plot.clientHeight))) return;
    plotHeight = plot.clientHeight;
    plotWidth = plot.clientWidth;
    overviewPlot(plot, period);
  });
  signal.addEventListener("abort",()=>resize.disconnect(),{once:true});
  return () => {
    resize.disconnect();
    const plot = root.querySelector(".ov-plot");
    if (!plot || (!plot.dataset.points && !overview)) return;
    plotHeight = plot.clientHeight;
    plotWidth = plot.clientWidth;
    resize.observe(plot);
    const interval = root.querySelector("[data-period]");
    if (interval) {
      interval.value = String(period);
      const group=interval.closest("[data-overview-traffic]")?.querySelector(".nx-period");
      interval.hidden=!!group;
      if(group){
        group.hidden=false;
        for(const button of group.querySelectorAll("button")){
          button.setAttribute("aria-pressed",String(button.value===interval.value));
          button.onclick=()=>{
            interval.value=button.value;
            interval.dispatchEvent(new Event("change"));
          };
        }
      }
      interval.onchange = () => {
        period = Number(interval.value);
        if(group) for(const button of group.querySelectorAll("button"))
          button.setAttribute("aria-pressed",String(button.value===interval.value));
        overviewPlot(plot, period);
      };
    }
    overviewPlot(plot, period);
  };
}

// Enhance the native disclosure in place. Without script the same links and
// evidence remain accessible, including on error responses.
function bindOverviewSheet(menu) {
  const sheet = menu.querySelector(":scope > .ov-sheet");
  if (!sheet || !window.HTMLDialogElement) return;
  const trigger = menu.querySelector("summary");
  const dialog = document.createElement("dialog");
  dialog.className = "ov-modal";
  dialog.setAttribute("aria-label",sheet.querySelector("h2").textContent);
  sheet.querySelectorAll("[data-ov-close]").forEach(b => b.hidden = false);
  sheet.replaceWith(dialog);
  dialog.append(sheet);
  trigger.setAttribute("aria-haspopup","dialog");
  trigger.onclick = event => {
    event.preventDefault();
    menu.open = true;
    dialog.showModal();
  };
  dialog.onclick = event => {
    if (event.target === dialog || event.target.closest("[data-ov-close],a[href]")) dialog.close();
  };
  dialog.onclose = () => { menu.open = false; };
  if (menu.open) dialog.showModal();
}

function bindOverviewLayout(root,signal) {
  const list = root.querySelector("[data-ov-order]");
  const selectors = {charts:".nx-widgets",board:".ov-board",recent:".ov-bottom"};
  const defaults = Object.keys(selectors);
  const widgets = new Map([...list.children].map(row => [row.querySelector("input").dataset.widget,row]));
  const key = "nodrix-overview-layout";
  const inputs = () => [...list.querySelectorAll("[data-widget]")];
  const transient = new Set();
  function reveal(id) {
    const panel = root.querySelector(selectors[id]);
    if (panel?.hidden) {
      transient.add(id);
      panel.hidden = false;
    }
  }
  root.addEventListener("overview:filter",()=>reveal("board"),{signal});
  const apply = () => {
    const anchor = root.querySelector("#ov-evidence");
    if (!anchor) return;
    const enabled = [];
    for (const input of inputs()) {
      const panel = root.querySelector(selectors[input.dataset.widget]);
      const row = widgets.get(input.dataset.widget);
      row.hidden = !panel;
      if (!panel) continue;
      enabled.push(row);
      panel.hidden = !input.checked && !transient.has(input.dataset.widget);
      root.insertBefore(panel,anchor);
    }
    enabled.forEach((row,i) => {
      row.querySelector("[data-move=up]").hidden = i === 0;
      row.querySelector("[data-move=down]").hidden = i === enabled.length-1;
    });
  };
  const save = () => {
    transient.clear();
    apply();
    const rows = inputs().map(input => [input.dataset.widget,input.checked]);
    try { localStorage.setItem(key,JSON.stringify(rows)); } catch { /* Keep the current page usable. */ }
  };
  try {
    const saved = JSON.parse(localStorage.getItem(key));
    if (Array.isArray(saved)) {
      for (const [id,shown] of saved) {
        const row = widgets.get(id);
        if (row && typeof shown === "boolean") {
          list.append(row);
          row.querySelector("input").checked = shown;
        }
      }
    }
  } catch { /* Storage is optional. */ }
  if (document.getElementById("panel-error") || location.hash === "#automatic-checks")
    widgets.get("charts").querySelector("input").checked = true;
  list.hidden = false;
  root.querySelectorAll("[data-layout-only]").forEach(el => el.hidden = false);
  list.onchange = save;
  list.onclick = event => {
    const button = event.target.closest("[data-move]");
    if (!button) return;
    const row = button.closest(".ov-widget");
    const up = button.dataset.move === "up";
    const other = up ? row.previousElementSibling : row.nextElementSibling;
    if (!other) return;
    if (up) other.before(row); else other.after(row);
    save();
    (button.hidden ? row.querySelector("button:not([hidden])") : button)?.focus();
  };
  root.querySelector("[data-reset-layout]").onclick = () => {
    for (const id of defaults) {
      const row = widgets.get(id);
      row.querySelector("input").checked = true;
      list.append(row);
    }
    save();
  };
  // Reveal hidden destinations for this visit without overwriting preferences.
  root.addEventListener("click",event => {
    const link = event.target.closest("a");
    if (!link || event.defaultPrevented || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    const stat = link.dataset.overviewStat;
    if (link.getAttribute("href") === "#automatic-checks") {
      widgets.get("charts").querySelector("input").checked = true;
      apply();
      return;
    }
    if (stat === "delivery" || stat === "ping") {
      reveal(stat === "ping" ? "charts" : "recent");
      const to = root.querySelector(stat === "ping" ? "[data-automatic-checks]" : ".ov-ring");
      if (!to || to.closest("[hidden]")) return;
      event.preventDefault();
      if (stat === "ping") to.dispatchEvent(new Event("focusiran"));
      else {
        to.scrollIntoView({block:"center"});
        to.focus({preventScroll:true});
      }
    } else if (stat || link.hasAttribute("data-state-jump") || link.hasAttribute("data-engine-jump")) {
      const view = stat === "nodes" ? "fleet" : "connections";
      if (!root.querySelector(".ov-board")) return;
      const detail = {view,state:link.dataset.stateJump,engine:link.dataset.engineJump};
      if (!root.dispatchEvent(new CustomEvent("overview:filter",{detail,cancelable:true}))) event.preventDefault();
    }
  },{signal});
  if (location.hash === "#customize-overview") root.querySelector("#customize-overview").open = true;
  return () => {
    apply();
    root.querySelectorAll(".nx-menu").forEach(bindOverviewSheet);
    const time = root.querySelector("[data-ov-time]");
    if (time) {
      const date = new Date(time.dateTime);
      const fmt = new Intl.DateTimeFormat(document.documentElement.lang === "fa" ? "fa-IR-u-nu-latn" : "en-US",
        {timeZone:"UTC",year:"numeric",month:"short",day:"numeric"});
      const hours = document.createElement("bdi");
      hours.textContent = time.dateTime.slice(11,16)+" UTC";
      time.replaceChildren(fmt.format(date)+" · ",hours);
    }
  };
}

function bindNetworkPanels(root, signal) {
  let kind="fleet", area="iran", page=0, widgetBindings;
  signal.addEventListener("abort",()=>widgetBindings?.abort(),{once:true});
  return () => {
    const widgets=root.querySelector(".nx-widgets");
    // On snapshot replacement the dialogs have new, unbound triggers.
    widgetBindings?.abort();
    widgetBindings=new AbortController();
    if(widgets && !widgets.querySelector("#ov-traffic-help.admin-launched"))
      window.nxAdmin?.(widgets,widgetBindings.signal);
    const card=widgets?.querySelector("[data-automatic-checks]");
    if(!card) return;
    const sets=[...card.querySelectorAll("[data-check-set]")];
    const views=[...card.querySelectorAll("[data-check-view]")];
    const matrix=card.querySelector(".oc-matrix"), summary=card.querySelector(".oc-summary");
    const step=card.querySelector(".ov-step");
    const pageSize=12;
    function render() {
      for(const button of views) {
        button.closest(".nx-choice").hidden=false;
        button.setAttribute("aria-pressed",String(button.dataset.checkView===kind));
      }
      for(const el of card.querySelectorAll("[data-check-meta]")) el.hidden=el.dataset.checkMeta!==kind;
      if(!matrix) return;
      matrix.hidden=false;
      for(const set of sets) set.hidden=set.dataset.checkSet!==kind;
      const active=sets.find(set=>!set.hidden);
      const count=active.querySelectorAll("[data-target]").length;
      // Two six-target bands per page. CSS puts the bands on one row
      // only where the entire twelve-column matrix fits.
      page=Math.max(0,Math.min(page,Math.ceil(count/pageSize)-1));
      active.querySelectorAll(".oc-band").forEach((band,i)=>band.hidden=Math.floor(i/2)!==page);
      step.hidden=count<=pageSize;
      step.querySelector("output").textContent=(page*pageSize+1)+"–"+Math.min((page+1)*pageSize,count)+" / "+count;
      step.querySelector("[data-previous]").disabled=page===0;
      step.querySelector("[data-next]").disabled=(page+1)*pageSize>=count;
      summary.hidden=!count;
      for(const el of summary.querySelectorAll("[data-check-area]"))
        el.hidden=el.dataset.checkArea!==area || !!el.dataset.checkKeys && el.dataset.checkKeys!==kind;
    }
    card.addEventListener("focusiran",()=>{
      kind="fleet";
      area="iran";
      page=0;
      render();
      card.scrollIntoView({block:"center"});
      const first=card.querySelector("[data-check-set=fleet] [data-target]");
      (first || views[0] || card.querySelector(".oc-heading a"))?.focus({preventScroll:true});
    },{signal:widgetBindings.signal});
    function inspect(button,indices) {
      const details=card.querySelector("[data-automatic-targets]");
      if(!details || !indices.length) return;
      const rows=[...details.querySelectorAll("[data-check-row]")];
      const selected=new Set(indices);
      const row=rows.find(el=>selected.has(el.dataset.checkRow));
      if(!row) return;
      if(details.classList.contains("admin-launched")) card.querySelector(".oc-latest").click();
      const dialog=details.closest("dialog");
      if(dialog) {
        const reports=[...details.querySelectorAll("[data-check-report]")];
        const totals=details.querySelector(".auto-regions");
        totals.hidden=true;
        for(const el of rows) el.hidden=!selected.has(el.dataset.checkRow);
        for(const el of reports) {
          el.hidden=!selected.has(el.dataset.checkReport);
          el.open=!el.hidden && selected.size===1;
        }
        dialog.addEventListener("close",()=>{
          totals.hidden=false;
          for(const el of rows) el.hidden=false;
          for(const el of reports) el.hidden=el.open=false;
          button.focus({preventScroll:true});
        },{once:true});
      } else details.open=true;
      row.focus({preventScroll:true});
      row.scrollIntoView({block:"nearest"});
    }
    card.onclick=event=>{
      const button=event.target.closest("button");
      if(!button || button.closest("dialog")) return;
      const data=button.dataset;
      if(data.checkView) {
        kind=data.checkView;
        page=0;
      } else if("checkRegion" in data) area=area==="iran"?"other":"iran";
      else if("previous" in data) page--;
      else if("next" in data) page++;
      else if("target" in data) return inspect(button,[data.target]);
      else if(data.checkFilter) {
        const detail={view:kind,region:data.checkFilter};
        if(!root.dispatchEvent(new CustomEvent("overview:filter",{cancelable:true,detail}))) return;
        const active=sets.find(set=>!set.hidden);
        const index=area==="iran"?0:1;
        const matches=[...active.querySelectorAll("[data-target]")].filter(el=>
          el.querySelectorAll("[data-signal]")[index].dataset.signal===data.checkFilter.split("-")[1]);
        return inspect(button,matches.map(el=>el.dataset.target));
      } else return;
      render();
      if(button.disabled) step.querySelector("button:enabled")?.focus({preventScroll:true});
    };
    render();
  };
}


function bindOverview(root, signal) {
  if (!root) return;
  let current = "fleet", paused = false, loading = false;
  const layout=bindOverviewLayout(root,signal);
  const setupPanels=bindNetworkPanels(root,signal);

  const setupChart = bindRateChart(root, signal);
  const saved = history.state?.overview;
  if (["fleet","services","connections"].includes(saved?.current)) current=saved.current;
  const exceptions = new Set(saved?.exceptions);
  let jumpToBoard;
  root.addEventListener("overview:filter",event=>jumpToBoard?.(event),{signal});
  const filters = new Map(saved?.filters);
  const sizes=new Map(saved?.sizes),sortBy=new Map(saved?.sortBy);
  const shown=new Map(saved?.shown),pageBy=new Map(saved?.pageBy),positions=new Map(saved?.positions);
  function remember() {
    if (!root.isConnected || signal.aborted) return;
    try {
      history.replaceState({...history.state,overview:{current,exceptions:[...exceptions],filters:[...filters],sizes:[...sizes],sortBy:[...sortBy],shown:[...shown],pageBy:[...pageBy],positions:[...positions]}},"");
    } catch { /* Native navigation and local filtering still work. */ }
  }
  root.addEventListener("click",event=>{if(event.target.closest("a[href]")) remember();},{capture:true,signal});
  const setup = () => {
    layout();
    setupPanels();
    setupChart();
    jumpToBoard=undefined;
    const tools = root.querySelector(".ov-tools");
    if (!tools) return;
    tools.hidden = false;
    const except = tools.querySelector("[data-exceptions]");
    except.onclick = () => { if (exceptions.has(current)) exceptions.delete(current); else exceptions.add(current); filter(); };
    tools.querySelector("[data-clear]").onclick = () => {
      exceptions.delete(current);
      filters.delete(current);
      search.value = states.value = "";
      if (order.value.includes(":")) sort(null);
      filter();
    };
    const search = tools.querySelector("input");
    const states = tools.querySelector("select");
    const size=tools.querySelector("[data-window]");
    const collator=new Intl.Collator(document.documentElement.lang,{numeric:true,sensitivity:"base"});
    const step=root.querySelector("[data-board-step]");
    const previous=step.querySelector("[data-ov-prev]");
    const next=step.querySelector("[data-ov-next]");
    const more=step.querySelector("[data-ov-more]");
    const toTop=step.querySelector("[data-ov-top]");
    const pages=step.querySelector(".ob-pages");
    const numbers=step.querySelector("[data-ov-pages]");
    const jump=step.querySelector("[data-ov-jump]");
    const pageSize=()=>current==="services"?6:100;
    const windowSize=()=>current==="services"?pageSize():Math.min(pageSize(),shown.get(current)||Number(size.value));

    function renderPages(page,last) {
      pages.hidden=last<=0;
      if (pages.hidden) return;
      previous.disabled=page===0;
      next.disabled=page===last;
      if (jump.length!==last+1) {
        jump.replaceChildren(...Array.from({length:last+1},(_,i)=>new Option(i+1,i)));
      }
      jump.value=page;
      numbers.replaceChildren();
      let prior=-1;
      for (const index of new Set([0,page-1,page,page+1,last])) {
        if (index<0 || index>last) continue;
        if (index>prior+1) numbers.append("…");
        const button=document.createElement("button");
        button.type="button";
        button.textContent=index+1;
        if (index===page) button.setAttribute("aria-current","page");
        button.onclick=()=>move(index);
        numbers.append(button);
        prior=index;
      }
    }
    function updateTop(viewport) {
      toTop.hidden=current==="services" || !more.hidden || !viewport || viewport.scrollHeight<=viewport.clientHeight+1;
    }
    let rows=[], activeBoard, matches=[];
    const status = row => row.querySelector("[data-status]")?.textContent.trim() || "";
    const normalize=text=>text.normalize("NFKC").toLowerCase().replaceAll("ي","ی").replaceAll("ك","ک")
      .replace(/[۰-۹٠-٩]/g,ch=>String(ch.charCodeAt(0) & 15)).replace(/[\u200c\s-]+/g,"");
    function renderWindow(resetScroll=false) {
      const limit=pageSize();
      const lastPage=Math.max(0,Math.ceil(matches.length/limit)-1);
      const page=Math.max(0,Math.min(pageBy.get(current)||0,lastPage));
      pageBy.set(current,page);
      const start=page*limit, end=Math.min(matches.length,start+limit);
      const visible=new Set(matches.slice(start,start+windowSize()));
      for (const row of rows) row.hidden=!visible.has(row);
      const last=start+visible.size;
      step.hidden=!matches.length;
      renderPages(page,lastPage);
      more.hidden=last===end;
      step.querySelector("[data-ov-range]").textContent=(start+1)+"–"+last;
      step.querySelector("[data-ov-total]").textContent=matches.length;
      const wrap=activeBoard.querySelector(".table-wrap");
      if(resetScroll) {
        positions.set(current,0);
        if (wrap) wrap.scrollTop=0;
      }
      updateTop(wrap);
      remember();
    }
    function reveal() {
      const unit=Number(size.value);
      shown.set(current,Math.min(100,(shown.get(current)||unit)+unit));
      renderWindow();
    }
    previous.onclick=()=>move(pageBy.get(current)-1);
    next.onclick=()=>move(pageBy.get(current)+1);
    jump.onchange=()=>move(Number(jump.value));
    function focusRow(index) {
      // Expanded rows can exceed the window. Keep the focused link in view.
      const link=matches[index]?.querySelector("td:first-child a");
      if (!link) return;
      link.focus({preventScroll:true});
      link.scrollIntoView({block:"nearest"});
    }
    more.onclick=()=>{
      const first=pageBy.get(current)*pageSize()+windowSize();
      reveal();
      const wrap=activeBoard.querySelector(".table-wrap");
      const top=wrap.getBoundingClientRect().top+wrap.querySelector("thead").getBoundingClientRect().height;
      wrap.scrollTop+=matches[first].getBoundingClientRect().top-top;
      focusRow(first);
    };
    toTop.onclick=()=>{
      const wrap=activeBoard.querySelector(".table-wrap");
      wrap.scrollTop=0;
      wrap.focus({preventScroll:true});
    };
    function move(page) {
      pageBy.set(current,page);
      shown.delete(current);
      renderWindow(true);
      focusRow(pageBy.get(current)*pageSize());
    }
    // History stores stable names, even when regional columns or metadata
    // appear or disappear between two snapshots. Secondary keys live in the
    // sort menu so the short rows can keep both directions together.
    const original=new WeakMap(),terms=new WeakMap();
    const order=tools.querySelector("[data-board-sort]");
    let columns;
    function sortValue(row,column) {
      const {key,header}=column;
      if (!header) {
        if (key==="status") return status(row);
        if (key==="ipv4") return row.dataset.ipv4;
        return row.dataset[key]===undefined ? undefined : Number(row.dataset[key]);
      }
      const cell=row.cells[header.cellIndex];
      if (cell.dataset.sortNumber!==undefined) {
        const value=Number(cell.dataset.sortNumber);
        // Smaller ages mean more recent timestamps.
        return key==="status" || key==="checked" ? -value : value;
      }
      if (["cpu","ram","disk"].includes(key)) return cell.querySelector("meter")?.value;
      if (["rx","ping","ping-other","measured","checks","port","checked","status"].includes(key)) return;
      return cell.dataset.sortText ?? cell.textContent.trim();
    }
    function sort(column,asc) {
      for (const header of activeBoard.querySelectorAll("th[aria-sort]")) header.removeAttribute("aria-sort");
      if (!column) {
        sortBy.delete(current);
        order.selectedIndex=0;
        rows=[...original.get(activeBoard)];
      } else {
        sortBy.set(current,[column.key,asc]);
        order.value=asc?column.up:column.down;
        column.header?.setAttribute("aria-sort",asc?"ascending":"descending");
        const values=new Map(rows.map(row=>[row,sortValue(row,column)]));
        rows.sort((a,b)=>{
          const x=values.get(a),y=values.get(b);
          // Missing evidence stays after measured values (including zero).
          if (x===undefined || y===undefined) return Number(x===undefined)-Number(y===undefined);
          return (typeof x==="number"?x-y:collator.compare(x,y))*(asc?1:-1);
        });
      }
      activeBoard.querySelector("tbody")?.append(...rows);
    }
    function prepareSort(board) {
      columns=[];
      order.length=1;
      order.selectedIndex=0;
      const headers=board.querySelectorAll("thead th[data-sort-key]");
      function add(key,name,header) {
        const n=header ? header.cellIndex+1 : 0;
        const column={key,header,up:header?String(n):key+":asc",down:header?String(-n):key+":desc"};
        columns.push(column);
        for (const [value,direction] of [[column.up,"asc"],[column.down,"desc"]]) {
          const option=new Option(name+" · "+order.dataset[direction],value);
          option.dataset.sortKey=key;
          order.add(option);
        }
      }
      headers.forEach(h=>{
        const name=h.textContent.trim(),key=h.dataset.sortKey;
        add(key,h.title && key==="rx" ? h.title : name,h);
        if (h.querySelector("button")) return;
        h.setAttribute("aria-label",name);
        const button=document.createElement("button");
        button.type="button";
        button.textContent=name;
        button.onclick=()=>{sort(columns.find(c=>c.header===h),h.getAttribute("aria-sort")!=="ascending");filter();};
        h.replaceChildren(button);
      });
      const extra=board.querySelector("template[data-extra-sort]");
      if (extra) for (const option of extra.content.querySelectorAll("option")) add(option.value,option.textContent);
      order.onchange=()=>{
        const column=columns.find(c=>c.up===order.value || c.down===order.value);
        sort(column,column?.up===order.value);
        filter();
      };
      const previousOrder=sortBy.get(current);
      if (previousOrder) sort(columns.find(c=>c.key===previousOrder[0]),previousOrder[1]);
    }
    const engines=row=>row.dataset.engine?.split(" + ").filter(Boolean) || [];
    function matchesStatus(row,value,targetsOnly=false) {
      if (!value) return true;
      if (value.startsWith("state:")) return row.dataset.state===value.slice(6);
      if (value.startsWith("delivery:")) return row.dataset.deliveryCategory===value.slice(9);
      if (value.startsWith("engine:")) return engines(row).some(e=>e.toLowerCase()===value.slice(7));
      if (value==="ready" || value==="incomplete") return (row.dataset.localReady==="true")===(value==="ready");
      if (value==="load") return row.hasAttribute("data-high-disk") || [...row.querySelectorAll(".ob-gauge meter")].some(m=>m.value>=0.8*m.max);
      const [region,state]=value.split("-");
      return [...row.querySelectorAll("[data-region]")].some(cell=>
        cell.dataset.region===region && (!targetsOnly || cell.querySelector("[data-signal]")) &&
        cell.dataset.states.split(" ").includes(state));
    }
    function filter(reset=true) {
      const text=normalize(search.value.trim());
      // Only a legend click narrows a regional result to eligible targets.
      // A private node with no target is still part of the normal inventory.
      const targetsOnly=filters.get(current)?.[3]===true;
      filters.set(current,[search.value,states.value,states.selectedOptions[0]?.text,targetsOnly]);
      if (reset) {
        pageBy.delete(current);
        shown.delete(current);
      }
      matches=rows.filter(row=>{
        if (text && !terms.has(row)) terms.set(row,normalize([row.cells[0].textContent,row.dataset.search,row.dataset.ipv4].join(" ")));
        if ((text && !terms.get(row).includes(text)) || !matchesStatus(row,states.value,targetsOnly)) return false;
        if (!exceptions.has(current)) return true;
        if (current==="fleet") return row.dataset.state!=="recent";
        if (current==="services") return row.dataset.state!=="active";
        return row.dataset.state!=="running" || row.dataset.deliveryCategory!=="healthy" || row.dataset.localReady!=="true";
      });
      except.setAttribute("aria-pressed",String(exceptions.has(current)));
      const refine=tools.querySelector(".ob-refine");
      const secondary=order.value.includes(":");
      refine.hidden=!text && !states.value && !secondary && !exceptions.has(current);
      refine.querySelector("output").textContent=[targetsOnly && "Check-Host",states.value && states.selectedOptions[0].text,
        exceptions.has(current) && except.title,secondary && order.selectedOptions[0].text,matches.length+" / "+rows.length].filter(Boolean).join(" · ");
      root.querySelector("[data-empty]").hidden=!rows.length || !!matches.length;
      renderWindow(reset);
    }
    const buttons=[...tools.querySelectorAll("[data-view]")];
    const boards=[...tools.parentElement.querySelectorAll("[data-board]")];
    function show(view) {
      current=view;
      for (const button of buttons) button.setAttribute("aria-pressed",String(button.dataset.view===view));
      for (const board of boards) board.hidden=board.dataset.board!==view;
      activeBoard=boards.find(b=>!b.hidden);
      const board=activeBoard;
      rows=[...board.querySelectorAll(":scope > .table-wrap > table > tbody > tr")];
      if (!original.has(board)) original.set(board,[...rows]);
      size.closest(".ob-window").hidden=view==="services";
      size.value=sizes.get(view)||"10";
      size.onchange=()=>{
        sizes.set(view,size.value);
        shown.delete(view);
        renderWindow(true);
      };
      const viewport=board.querySelector(".table-wrap");
      if (viewport) {
        viewport.onscroll=()=>{
          if (current!==view || signal.aborted) return;
          const down=viewport.scrollTop>(positions.get(view)||0);
          positions.set(view,viewport.scrollTop);
          if (!more.hidden && down && viewport.scrollTop+viewport.clientHeight>=viewport.scrollHeight-75) reveal();
          else updateTop(viewport);
        };
        viewport.onkeydown=event=>{
          if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey || !matches.length ||
              event.target.closest("input,textarea,select,[contenteditable]")) return;
          const start=pageBy.get(current)*pageSize();
          // Extend before the browser leaves the final visible row, preserving
          // the normal tab order through its disclosure and expanded links.
          if (event.key==="Tab" && !more.hidden && event.target.closest("tr")===matches[start+windowSize()-1]) reveal();
          if (event.key!=="Home" && event.key!=="End") return;
          event.preventDefault();
          const last=event.key==="End";
          if (last && !more.hidden) {
            shown.set(view,pageSize());
            renderWindow();
          }
          viewport.scrollTop=last?viewport.scrollHeight:0;
          focusRow(last?Math.min(start+pageSize(),matches.length)-1:start);
        };
      }
      prepareSort(board);
      tools.querySelector(".ov-controls").hidden=!rows.length;
      const [text,state,label]=filters.get(view) || ["",""];
      search.value=text;
      states.replaceChildren(states.options[0]);
      states.options[0].text=board.dataset.all;
      const options=board.querySelector("template[data-status-options]")?.content;
      if (options) states.append(options.cloneNode(true));
      if (view==="connections") {
        const engineLabels=new Map();
        for (const link of root.querySelectorAll("[data-engine-jump]"))
          engineLabels.set(link.dataset.engineJump,link.querySelector("bdi").textContent);
        for (const name of rows.flatMap(engines))
          if (!engineLabels.has(name.toLowerCase())) engineLabels.set(name.toLowerCase(),name);
        for (const [key,name] of engineLabels) states.add(new Option(name,"engine:"+key));
      }
      const seen=new Set();
      for (const row of rows) {
        const value="state:"+row.dataset.state;
        if (!seen.has(value)) states.add(new Option(status(row),value));
        seen.add(value);
      }
      // On desktop the column headings handle ordinary sorts. Make the
      // additional measurements available through the same filter menu.
      const orders=document.createElement("optgroup");
      orders.dataset.orders="";
      orders.label=order.getAttribute("aria-label");
      for (const option of order.options) {
        if (!option.value || option.value.includes(":")) orders.append(new Option(option.text,"sort:"+option.value));
      }
      if (orders.childElementCount>1) states.append(orders);
      // A refresh that removes the last matching row must not change a
      // selected status into All. Preserve its label until the user clears it.
      if (state && label && ![...states.options].some(option=>option.value===state))
        states.add(new Option(label,state));
      states.value=state;
      if (!states.value) states.selectedIndex=0;
      filter(false);
      if (viewport) viewport.scrollTop=positions.get(view)||0;
    }
    for (const button of buttons) button.onclick=()=>show(button.dataset.view);
    for (const board of boards) board.onclick=event=>{
      if (event.defaultPrevented || event.target.closest("a,button,details") ||
          event.ctrlKey || event.metaKey || event.shiftKey || event.altKey || !window.getSelection()?.isCollapsed) return;
      const link=event.target.closest("tbody tr")?.querySelector("td:first-child a");
      if (link) {
        link.focus({preventScroll:true});
        link.click();
      }
    };
    search.oninput=()=>filter();
    states.onchange=()=>{
      if (states.value.startsWith("sort:")) {
        order.value=states.value.slice(5);
        states.value=filters.get(current)?.[1] || "";
        order.onchange();
      } else {
        filters.delete(current);
        filter();
      }
    };
    jumpToBoard=event=>{
      const {view,state,engine,region}=event.detail || {};
      const button=buttons.find(b=>b.dataset.view===view);
      if (!button || tools.closest("[hidden]")) return;
      const value=region || (engine?"engine:"+engine.toLowerCase():state?"delivery:"+state:"");
      const target=boards.find(b=>b.dataset.board===view);
      if (region && ![...target.querySelectorAll("[data-region]")].some(c=>matchesStatus(c.parentElement,region,true))) return;
      event.preventDefault();
      exceptions.delete(view);
      filters.set(view,["",value,"",!!region]);
      shown.delete(view);
      pageBy.delete(view);
      positions.delete(view);
      show(view);
      button.focus({preventScroll:true});
      tools.parentElement.scrollIntoView({block:"start"});
    };
    show(current);
  };
  const refresh = root.querySelector("[data-refresh]");
  const toggle = root.querySelector("[data-auto]");
  setup();
  if (!refresh || !toggle || document.querySelector("#panel-error")) return;
  refresh.hidden = toggle.hidden = false;
  toggle.onclick = () => {
    paused = !paused;
    toggle.firstElementChild.hidden = paused;
    toggle.lastElementChild.hidden = !paused;
  };
  // Do not take focus from a reader or interfere with a pending selection.
  const busy = () => paused || document.hidden ||
    root.querySelector(".ov-plot:focus,input:focus,select:focus,summary:focus,a:focus,[data-overview-recent-operations] details[open]") ||
    [...root.querySelectorAll(".path-evidence[open]")].some(item=>item.getClientRects().length) ||
    document.querySelector("#nav-drawer[open],#nx-directory[open],.nx-menu[open],[data-network-overview] dialog[open],.nx-widgets :focus,.ov-board :focus,.ov-bottom :focus");
  async function update(manual) {
    if (loading || signal.aborted || (!manual && busy())) return;
    loading = true;
    refresh.setAttribute("aria-busy","true");
    const prev = root.querySelector("[data-retry]");
    try {
      const response = await fetch(location.href, {signal, cache:"no-store", redirect:"error"});
      if (!response.ok) throw Error("read");
      const doc = parsePanelHTML(await response.text());
      const next = doc.querySelector("[data-network-overview]");
      const session = 'form[action="/logout"] input[name="csrf"]';
      if (!next || doc.querySelector("#panel-error") || !doc.querySelector(session) ||
          doc.querySelector(session).value !== document.querySelector(session)?.value ||
          doc.documentElement.lang !== document.documentElement.lang) throw Error("context");
      if (signal.aborted || !root.isConnected || (!manual && busy())) return;
      const stamp = next.querySelector(".page-head > div");
      const incoming = document.createDocumentFragment();
      const marker = next.querySelector("[data-retry]");
      for (let el = marker.nextElementSibling; el; el = el.nextElementSibling)
        incoming.append(document.importNode(el, true));
      // Preserve the editor and its original revision as one unit. A refresh
      // must not retarget a pending confirmation to a newer policy.
      const editor = root.querySelector("[data-automatic-policy]");
      const newEditor = incoming.querySelector("[data-automatic-policy]");
      if (editor && [...editor.querySelectorAll("input")].some(field =>
          field.type === "checkbox" ? field.checked : field.value !== field.defaultValue)) {
        if (!newEditor) throw Error("schedule unavailable");
        newEditor.replaceWith(editor.cloneNode(true));
      } else if (editor?.open && newEditor) {
        newEditor.open = true;
      }
      const oldForm = root.querySelector("#overview-link-traffic form");
      const newForm = incoming.querySelector("#overview-link-traffic form");
      if (oldForm) {
        const edited = [...oldForm.elements].some(field => field.tagName === "SELECT"
          ? [...field.options].some(option => option.selected !== option.defaultSelected && option.value)
          : field.tagName === "INPUT" && field.value !== field.defaultValue);
        if (edited) {
          if (!newForm) throw Error("link selection unavailable");
          for (const field of newForm.elements) {
            const old = field.name && oldForm.elements.namedItem(field.name);
            if (!old) continue;
            field.value = old.value;
            if (field.value !== old.value) throw Error("link no longer available");
          }
        }
      }
      for (const selector of ["#overview-link-traffic", ".ov-extra", ".nx-summary", "[data-overview-management]",
          "[data-overview-connections]", "[data-overview-findings]"]) {
        const previous = root.querySelectorAll(selector + " details");
        incoming.querySelectorAll(selector + " details").forEach((item, i) => {
          const old = previous[i];
          if (old && old.querySelector("summary")?.textContent === item.querySelector("summary")?.textContent)
            item.open = old.open;
        });
      }
      for (const selector of ["#ov-evidence", ".nx-summary", ".ov-extra", "#ov-evidence > details:last-child"]) {
        const previous = root.querySelector(selector);
        const replacement = incoming.querySelector(selector);
        if (previous && replacement) replacement.open = previous.open;
      }
      if (root.querySelector("[data-automatic-targets][open]")) {
        const results = incoming.querySelector("[data-automatic-targets]");
        if (results) results.open = true;
      }
      const focusedAction = ["[data-clear]", "[data-exceptions]", ".pulse-search summary"].find(sel=>root.querySelector(sel+":focus"));
      const expanded = new Set([...root.querySelectorAll(".ov-board .path-evidence[open]")].map(d=>d.closest("tr").querySelector("a").getAttribute("href")));
      for (const item of incoming.querySelectorAll(".ov-board .path-evidence"))
        item.open = expanded.has(item.closest("tr").querySelector("a").getAttribute("href"));
      const focusedTab = root.querySelector("[data-view]:focus")?.dataset.view;
      root.querySelector(".page-head > div").replaceWith(document.importNode(stamp,true));
      while (prev.nextElementSibling) prev.nextElementSibling.remove();
      root.append(incoming);
      const alerts=document.querySelector(".nx-alerts");
      const freshAlerts=doc.querySelector(".nx-alerts");
      if (alerts && freshAlerts) {
        alerts.setAttribute("aria-label",freshAlerts.getAttribute("aria-label"));
        alerts.querySelector("bdi")?.remove();
        const count=freshAlerts.querySelector("bdi");
        if (count) alerts.append(document.importNode(count,true));
      }
      prev.hidden = true;
      setup();
      if (focusedAction) root.querySelector(focusedAction)?.focus({preventScroll:true});
      if (focusedTab) root.querySelector(`[data-view="${focusedTab}"]`)?.focus({preventScroll:true});
    } catch (_) {
      if (!signal.aborted) prev.hidden = false;
    } finally {
      refresh.removeAttribute("aria-busy");
      loading = false;
    }
  }
  refresh.onclick = () => update(true);
  const delay = Number(document.getElementById("main").dataset.overviewRefreshMs);
  if (!delay) return;
  const timer = setInterval(() => update(false), delay);
  signal.addEventListener("abort", () => clearInterval(timer), {once:true});
}

function bindNodeInventory(listen) {
  for (const button of document.querySelectorAll("[data-node-toggle]")) {
    const row = document.getElementById(button.getAttribute("aria-controls"));
    const details = row?.querySelector("details");
    if (!details) continue;
    const sync = () => {
      row.hidden = !details.open;
      button.setAttribute("aria-expanded",String(details.open));
    };
    button.hidden = false;
    listen(button,"click",()=>{ details.open = !details.open; sync(); });
    listen(details,"toggle",()=>{
      if (!details.open && row.contains(document.activeElement)) button.focus();
      sync();
    });
    sync();
  }
  for (const button of document.querySelectorAll("[data-contact-exceptions]")) {
    const select = button.form.elements.namedItem("contact");
    button.hidden = false;
    const sync = () => button.setAttribute("aria-pressed", String(select.value==="exceptions"));
    listen(select,"change",sync);
    listen(window,"pageshow",sync);
    listen(button,"click",()=>{
      select.value = select.value==="exceptions" ? "" : "exceptions";
      sync();
      button.form.requestSubmit();
    });
    sync();
  }
}

// Update read-only evidence only. No replacement of forms, navigation,
// workflow progress, focus or an operator's expanded rows.
function bindConnectionUpdates(signal) {
  const notice = document.querySelector("[data-check-error]");
  if (!notice) return;
  const session = 'form[action="/logout"] input[name="csrf"]';
  const selector = "[data-connection-live]";
  const timers = document.getElementById("main").dataset;
  const delay = Number(timers.connectionRefreshMs), timeout = Number(timers.connectionTimeoutMs);
  if (!delay || !timeout) return;
  let loading = false;
  async function update() {
    if (loading || document.hidden || signal.aborted || !notice.isConnected) return;
    loading = true;
    const request = new AbortController();
    const cancel = () => request.abort();
    signal.addEventListener("abort", cancel, {once:true});
    const deadline = setTimeout(cancel, timeout);
    try {
      // Creation POSTs have no selection ID in location.href. Read only
      // the canonical selection and keep the one-time command in place.
      const response = await fetch(notice.dataset.enrollmentStatus || location.href, {signal:request.signal,cache:"no-store",redirect:"error"});
      if (!response.ok) throw Error("read");
      const doc = parsePanelHTML(await response.text());
      if (signal.aborted || !notice.isConnected) return;
      const next = [...doc.querySelectorAll(selector)];
      const current = [...document.querySelectorAll(selector)];
      const totals = d=>d.querySelector('[data-inventory="connections"] [data-inventory-footer]')?.dataset;
      // The order is part of a sorted snapshot. Never publish new values
      // under the old sort order or a changed page. Keep the focused view,
      // including open disclosures, and offer the existing refresh notice.
      if (doc.querySelector("#panel-error") || !doc.querySelector(session) ||
          doc.querySelector(session).value !== document.querySelector(session)?.value ||
          doc.documentElement.lang !== document.documentElement.lang ||
          totals(doc)?.total !== totals(document)?.total || totals(doc)?.offset !== totals(document)?.offset ||
          current.length !== next.length ||
          current.some((el,i)=>el.dataset.connectionLive!==next[i].dataset.connectionLive))
        throw Error("context");
      for (const [index,el] of current.entries()) {
        const fresh = next[index];
        if (!el.isEqualNode(fresh)) {
          const focused=el.contains(document.activeElement) ? document.activeElement.href : null;
          if (el.querySelector("[data-automatic-targets][open]")) {
            const results = fresh.querySelector("[data-automatic-targets]");
            if (results) results.open = true;
          }
          el.replaceChildren(...fresh.childNodes);
          if (focused) [...el.querySelectorAll("a")].find(a=>a.href===focused)?.focus({preventScroll:true});
        }
      }
      notice.hidden = true;
    } catch (_) {
      if (!signal.aborted) notice.hidden = false;
    } finally {
      clearTimeout(deadline);
      signal.removeEventListener("abort",cancel);
      loading = false;
    }
  }
  const timer = setInterval(update, delay);
  signal.addEventListener("abort",()=>clearInterval(timer),{once:true});
  document.addEventListener("visibilitychange",update,{signal});
}

function waitForMonitorTargets(signal) {
  const waiting=document.querySelector("[data-monitor-wait]");
  if (!waiting || location.pathname!=="/monitoring/reachability/definitions/new") return;
  const warning=document.querySelector("[data-monitor-retry]");
  let delay=2500;
  async function retry() {
    if (signal.aborted || !waiting.isConnected) return;
    if (!document.hidden) {
      const request=new AbortController();
      const stop=()=>request.abort();
      signal.addEventListener("abort",stop,{once:true});
      const deadline=setTimeout(stop,15000);
      try {
        const response=await fetch(location.href,{signal:request.signal,cache:"no-store",redirect:"error"});
        if (!response.ok) {
          if (response.status>=400 && response.status<500 && !signal.aborted && waiting.isConnected) { location.reload(); return; }
          throw Error("monitor read");
        }
        const doc=parsePanelHTML(await response.text());
        if (!doc.querySelector(".monitor-setup")) throw Error("monitor context");
        if (warning) warning.hidden=true;
        if (!signal.aborted && waiting.isConnected && !doc.querySelector("[data-monitor-wait]")) {
          location.reload();
          return;
        }
      } catch (_) {
        if (!signal.aborted && warning) warning.hidden=false;
      } finally {
        signal.removeEventListener("abort",stop);
        clearTimeout(deadline);
      }
    }
    if (!signal.aborted) timer=setTimeout(retry,delay=Math.min(delay*2,30000));
  }
  let timer=setTimeout(retry,delay);
  signal.addEventListener("abort",()=>clearTimeout(timer),{once:true});
}
// The server owns every review and effect. The enhanced list only refines
// the authorized rows already on the page; hiding a row does not deselect it.
function bindGuidedUpdates(listen, signal) {
  const root = document.querySelector("[data-guided-updates]");
  if (!root) return;
  if (typeof HTMLDialogElement !== "undefined" && HTMLDialogElement.prototype.showModal) {
    // Keep native POST reviews and direct, resumable operation URLs. Their
    // server-rendered content is also the non-script version of this sheet.
    const task = root.querySelector(".gu-decision");
    if (task) {
      const modal = document.createElement("dialog");
      const close = document.createElement("button");
      modal.className = "gu-dialog gu-task";
      modal.setAttribute("aria-label",task.querySelector("h2").textContent);
      close.type = "button";
      close.className = "gu-dismiss";
      close.textContent = "×";
      close.setAttribute("aria-label",root.dataset.close);
      const dismiss = () => task.querySelector("[data-gu-return]").click();
      listen(close,"click",dismiss);
      listen(modal,"cancel",event => {event.preventDefault(); dismiss();});
      task.prepend(close);
      modal.append(task);
      root.append(modal);
      modal.showModal();
      const background = root.querySelector("[data-gu-backdrop]");
      if (background) background.hidden = false;
    }
    listen(root, "click", event => {
      const summary = event.target.closest("[data-gu-drawer] > summary");
      if (!summary || event.defaultPrevented || event.button !== 0) return;
      const body = summary.nextElementSibling;
      if (!body) return;
      event.preventDefault();
      const dialog = document.createElement("dialog");
      const head = document.createElement("header");
      const title = document.createElement("h2");
      const close = document.createElement("button");
      title.textContent = summary.textContent.trim();
      close.textContent = root.dataset.close;
      close.type = "button";
      close.addEventListener("click", () => dialog.close());
      dialog.className = "gu-dialog";
      dialog.setAttribute("aria-label", title.textContent);
      head.append(title, close);
      dialog.append(head, body);
      root.append(dialog);
      dialog.addEventListener("close", () => {
        summary.after(body);
        dialog.remove();
        if (summary.isConnected) summary.focus({preventScroll:true});
      }, {once:true});
      dialog.showModal();
    });
  }
  const source = root.querySelector("[data-gu-source]");
  if (source) {
    const auto = source.form.elements.namedItem("auto");
    const sync = () => {
      auto.disabled = source.selectedOptions[0]?.hasAttribute("data-offline") || false;
      if (auto.disabled) auto.checked = false;
    };
    listen(source, "change", sync);
    sync();
  }
  const agents = root.querySelector("#gu-agents");
  if (agents?.querySelector(".gu-scroll")) bindGuidedInventory(root, agents, listen);
  const review = root.querySelector("[data-gu-confirm]");
  if (review && window.fetch && window.DOMParser) {
    listen(review, "submit", async event => {
      if (event.defaultPrevented || event.submitter?.value !== "apply") return;
      const values = new URLSearchParams(new FormData(review));
      values.set("guided", "apply");
      event.preventDefault();
      if (review.dataset.submitted) return;
      review.dataset.submitted = "true";
      // Mark the submitted value as committed so the draft guard cannot
      // block a return to the same operation after a lost response.
      const batch = review.elements.namedItem("batch");
      if (batch) batch.replaceWith(document.createTextNode(batch.value));
      event.submitter.disabled = true;
      const decision = review.closest(".gu-decision");
      decision.querySelector("[data-gu-reconnect]").hidden = false;
      const url = review.dataset.guConfirm;
      try {
        // Send exactly once. If the Controller exits before its redirect,
        // only inspect the operation ID already present in the review.
        const response = await fetch("/settings/updates", {
          method:"POST", body:values, credentials:"same-origin", redirect:"manual", signal
        });
        if (signal.aborted || !root.isConnected) return;
        if (response.status === 401) {
          location.replace(url);
          return;
        }
        if (response.status >= 400 && response.status < 500) {
          const doc = parsePanelHTML(await response.text());
          const issue = doc.querySelector("#panel-error");
          if (issue) {
            decision.prepend(document.importNode(issue,true));
            decision.querySelector("#panel-error").focus();
          }
          // A rejected POST must never be reissued automatically.
          return;
        }
      } catch (_) { /* a dropped connection cannot tell us the outcome */ }
      if (!signal.aborted && root.isConnected) pollGuidedUpdate(decision, url, signal, true);
    });
  }
  const job = root.querySelector(".gu-decision[data-gu-follow]");
  if (job && window.fetch && window.DOMParser) pollGuidedUpdate(job, job.dataset.guFollow, signal, false);
}

// Poll one exact operation. Replacing the whole page on each observation
// would erase scroll, keyboard focus and in-progress operator actions.
function pollGuidedUpdate(job, url, signal, opening) {
  const expected = new URL(url,location.href).searchParams.get("update");
  const reconnect = job.querySelector("[data-gu-reconnect]");
  const refresh = Number(document.getElementById("main")?.dataset.connectionRefreshMs) || 2500;
  let delay = refresh;
  let timer;
  const stop = () => clearTimeout(timer);
  signal.addEventListener("abort", stop, {once:true});
  const tick = async () => {
    if (!job.isConnected || signal.aborted) return;
    try {
      const response = await fetch(url, {credentials:"same-origin",cache:"no-store",signal});
      if (signal.aborted || !job.isConnected) return;
      if (response.redirected || response.status === 401 || response.status === 403) {
        location.replace(url);
        return;
      }
      const doc = parsePanelHTML(await response.text());
      const next = doc.querySelector(".gu-decision[data-update-run]");
      if (signal.aborted || !job.isConnected) return;
      if (response.status >= 400 && response.status < 500 && doc.querySelector("#panel-error")) {
        // A completed validation error needs operator intervention.
        reconnect.hidden = false;
        job.prepend(document.importNode(doc.querySelector("#panel-error"),true));
        return;
      }
      if (!response.ok || next?.dataset.updateRun !== expected) throw Error("unconfirmed");
      if (opening || !next.hasAttribute("data-gu-follow") ||
          doc.documentElement.lang !== document.documentElement.lang ||
          !doc.querySelector('form[action="/logout"] [name=csrf]') ||
          doc.querySelector('form[action="/logout"] [name=csrf]')?.value !==
          document.querySelector('form[action="/logout"] [name=csrf]')?.value) {
        location.replace(url);
        return;
      }
      reconnect.hidden = true;
      for (const selector of ["[data-gu-results]", "[data-gu-controls]"]) {
        const prior = job.querySelector(selector), incoming = next.querySelector(selector);
        if (!prior || !incoming || prior.isEqualNode(incoming)) continue;
        const y = prior.querySelector(".gu-targets")?.scrollTop || 0;
        const focus = prior.contains(document.activeElement) ? document.activeElement : null;
        const replacement = document.importNode(incoming,true);
        prior.replaceWith(replacement);
        const list = replacement.querySelector(".gu-targets");
        if (list) list.scrollTop = y;
        if (focus) {
          const button = [...replacement.querySelectorAll("button")].find(x => x.value === focus.value);
          (button || list || job.querySelector("[data-native-navigation]"))?.focus({preventScroll:true});
        }
      }
      delay = refresh;
    } catch (_) {
      if (signal.aborted) return;
      reconnect.hidden = false;
      delay = Math.min(Math.max(30000,refresh),delay*2);
    }
    timer = setTimeout(tick,delay);
  };
  timer = setTimeout(tick,opening ? 0 : refresh);
}

function bindGuidedInventory(root, form, listen) {
  const scroll = form.querySelector(".gu-scroll");
  const find = selector => form.querySelector(selector);
  const group = find("[name=group]"), category = find("[name=filter]"), search = find("[name=search]");
  const size = find("[name=rows]"), master = find("[data-gu-master]");
  const command = action => find("button[name=guided][value="+action+"]");
  const mark = command("mark"), clear = command("clear"), batch = command("review-agents");
  const more = find("[data-gu-more]");
  const pages = [...form.querySelectorAll("[data-gu-page]")];
  const rows = [...scroll.querySelectorAll(".gu-row")].map(row => ({
    row, input:row.querySelector("[name=picked]"), key:row.dataset.search.toLowerCase(),
    groups:[...row.querySelectorAll(".gu-col-group bdi")].map(e => e.textContent)
  }));
  const pageSize = 100;
  let page = 0, shown = Number(size.value), matches = [], order = "", reverse = false;
  const select = () => {
    const total = rows.filter(r => r.input.checked).length;
    const ready = matches.filter(r => !r.input.disabled);
    const count = ready.filter(r => r.input.checked).length;
    master.disabled = !ready.length;
    master.checked = count > 0 && count === ready.length;
    master.indeterminate = count > 0 && count < ready.length;
    mark.disabled = count === ready.length;
    clear.hidden = total === 0;
    batch.disabled = !total && !ready.length;
    batch.classList.toggle("primary", total > 0);
    batch.querySelector("span").textContent = total ? batch.dataset.chosen+" ("+total+")" : batch.dataset.group;
  };
  const paint = () => {
    const start = page * pageSize;
    const visible = matches.slice(start,start + Math.min(pageSize,shown));
    const current = new Set(visible);
    for (const row of rows) row.row.hidden = !current.has(row);
    more.hidden = visible.length >= Math.min(pageSize, matches.length - start);
    find("[data-gu-empty]").hidden = matches.length > 0;
    find(".gu-lower").hidden = !matches.length;
    find("[data-gu-range]").textContent = (start+1)+"–"+(start+visible.length);
    find("[data-gu-total]").textContent = String(matches.length);
    pages.forEach((button,i) => {
      button.hidden = matches.length <= pageSize;
      button.disabled = i ? start+pageSize >= matches.length : !start;
    });
    select();
  };
  const filter = () => {
    const needle = search.value.trim().toLowerCase();
    matches = rows.filter(r => (!group.value || r.groups.includes(group.value)) &&
      (!category.value || r.row.dataset.category === category.value) && r.key.includes(needle));
    page = 0;
    shown = Number(size.value);
    scroll.scrollTop = 0;
    paint();
  };
  const markReady = value => {
    for (const r of matches) if (!r.input.disabled) r.input.checked = value;
    select();
  };
  const reset = value => {
    search.value = group.value = "";
    category.value = value;
    filter();
    form.scrollIntoView({block:"start"});
    category.focus({preventScroll:true});
  };
  master.hidden = size.hidden = false;
  command("filter").hidden = true;
  listen(master,"change",() => markReady(master.checked));
  listen(mark,"click",event => {event.preventDefault(); markReady(true); batch.focus();});
  listen(clear,"click",event => {
    event.preventDefault();
    for (const r of rows) r.input.checked = false;
    select();
    master.focus();
  });
  listen(search,"input",filter);
  listen(search,"keydown",event => {if (event.key === "Enter") event.preventDefault();});
  for (const field of [size,group,category]) listen(field,"change",filter);
  listen(scroll,"change",select);
  listen(window,"pageshow",filter);
  listen(scroll,"click",event => {
    const details = event.target.closest("[data-gu-details]");
    if (details && !event.ctrlKey && !event.metaKey && !event.shiftKey) {
      event.preventDefault();
      details.closest(".gu-row").querySelector("summary").click();
    }
  });
  for (const button of root.querySelectorAll("[data-gu-filter]")) {
    button.disabled = false;
    listen(button,"click",() => reset(button.dataset.guFilter));
  }
  listen(find("[data-gu-empty] a"),"click",event => {event.preventDefault(); reset("");});
  for (const button of pages) listen(button,"click",() => {
    page += Number(button.dataset.guPage);
    shown = Number(size.value);
    scroll.scrollTop = 0;
    paint();
    scroll.focus();
  });
  const expand = () => {shown += Number(size.value); paint();};
  listen(more,"click",() => {expand(); scroll.focus({preventScroll:true});});
  listen(scroll,"scroll",() => {
    if (!more.hidden && scroll.scrollTop+scroll.clientHeight >= scroll.scrollHeight-15) expand();
  });
  const sort = {
    node:r=>r.row.dataset.name, group:r=>r.groups.join(" "),
    version:r=>r.row.dataset.version, contact:r=>Number(r.row.dataset.time),
    status:r=>r.row.dataset.category
  };
  const collator = new Intl.Collator(document.documentElement.lang,{numeric:true});
  const sortBy = button => {
    const key = button.dataset.guSort;
    reverse = order === key && !reverse;
    order = key;
    for (const cell of form.querySelectorAll("[aria-sort]")) cell.removeAttribute("aria-sort");
    button.parentElement.setAttribute("aria-sort",reverse ? "descending" : "ascending");
    const value = sort[key];
    rows.sort((a,b) => {
      const cmp = key === "contact" ? value(a) - value(b) : collator.compare(value(a),value(b));
      return (reverse ? -cmp : cmp) || collator.compare(a.input.value,b.input.value);
    });
    scroll.replaceChildren(...rows.map(r=>r.row));
    filter();
  };
  for (const button of form.querySelectorAll("[data-gu-sort]")) {
    button.disabled = false;
    listen(button,"click",() => sortBy(button));
  }
  filter();
}
