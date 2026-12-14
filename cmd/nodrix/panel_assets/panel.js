"use strict";
try {
  const theme = localStorage.getItem("nodrix-theme");
  if (theme === "dark" || theme === "light") document.documentElement.dataset.theme = theme;
} catch (_) {}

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
        const data = await response.json();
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
    listen(observe, "click", () => request("observe"));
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

function bindPanelView() {
  viewBindings?.abort();
  viewBindings = new AbortController();
  const listen = (element, event, handler) => element?.addEventListener(event, handler, {signal:viewBindings.signal});
  bindFieldDescriptions(document);
  listen(document.getElementById("theme"),"click", () => {
    const root = document.documentElement;
    const dark = root.dataset.theme === "dark" || (!root.dataset.theme && matchMedia("(prefers-color-scheme: dark)").matches);
    root.dataset.theme = dark ? "light" : "dark";
    try { localStorage.setItem("nodrix-theme", root.dataset.theme); } catch (_) {}
  });
  listen(document.getElementById("nav-toggle"),"click", event => {
    const nav = document.getElementById("navigation");
    const open = event.currentTarget.getAttribute("aria-expanded") !== "true";
    nav.dataset.open = String(open);
    event.currentTarget.setAttribute("aria-expanded", String(open));
  });
  for (const form of document.querySelectorAll(".busy-form")) {
    listen(form,"submit", event => {
      if (form.dataset.submitted === "true") { event.preventDefault(); return; }
      form.dataset.submitted = "true";
      const message = document.createElement("p");
      message.className = "working-msg"; message.setAttribute("role", "status");
      message.textContent = form.dataset.working || "";
      form.appendChild(message);
      for (const button of form.querySelectorAll("button[type=submit],button:not([type])")) button.disabled = true;
    });
  }
  listen(window,"pageshow", event => {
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
    listen(select,"change", update);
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
        await navigator.clipboard.writeText(field.value);
        status.textContent = button.dataset.copySuccess;
      } catch (_) {
        field.focus();
        field.select();
        status.textContent = button.dataset.copyManual;
      }
    });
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
    listen(control,"change", update);
    listen(window,"pageshow", update);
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
    listen(form,"input", update);
    listen(form,"change", update);
    listen(window,"pageshow", update);
    update();
  }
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
(document.getElementById("panel-error") || document.getElementById("operation-notice") || document.getElementById("operation-preview"))?.focus({preventScroll:false});

// Progressive enhancement of authenticated, canonical read pages only.
// The server remains the sole source of markup, access and form semantics.
// No HTML/data snapshots, prefetch, synthetic POST or client-side routing table.
function enableReadNavigation() {
  if (!document.body.dataset.panelView || !window.fetch || !window.AbortController ||
      !history.pushState || !window.DOMParser) return;

  let activeURL = location.href;
  let activeIndex = 0;
  const group = Math.random().toString(36).slice(2);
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
      if (el.name==="confirm" || el.type==="hidden") continue;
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
  let pending = null, leaving = false, replaying = false;
  const currentMain = () => document.getElementById("main");
  const stateIndex = () => history.state?.nodrixView === group ? history.state.index : null;
  const state = index => ({nodrixView:group,index});
  history.replaceState(state(activeIndex), "", activeURL);
  if ("scrollRestoration" in history) history.scrollRestoration = "manual";

  const feedback = document.createElement("div");
  feedback.className = "navigation-feedback";
  feedback.setAttribute("role","status");
  feedback.hidden = true;
  document.querySelector(".topbar").after(feedback);

  const beforeUnload = event => {
    if (leaving || ![...dirty].some(form=>form.isConnected&&changed(form))) return;
    event.preventDefault();
    event.returnValue = "";
  };
  const clearDirty = () => {
    dirty.clear();
    removeEventListener("beforeunload",beforeUnload);
  };
  const canLeave = except => ![...draftForms()].some(form => form !== except && changed(form)) ||
    window.confirm(document.body.dataset.navDiscard);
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
    scrollPositions.set(activeIndex,{left:scrollX,top:scrollY});
  }
  function nativeNavigate(url,replace) {
    // A non-panel document, authorization failure, login, download or
    // incompatible response must use the normal browser path.
    leaving=true;
    if (replace) location.replace(url);
    else location.assign(url);
  }
  function markEdited(form) {
    if (!form?.closest("main")) return;
    if (form.method.toLowerCase()==="post" || form.matches("[data-connection-selection]")) {
      if (changed(form)) {
        if (!dirty.size) addEventListener("beforeunload",beforeUnload);
        dirty.add(form);
      } else {
        dirty.delete(form);
        if (!dirty.size) removeEventListener("beforeunload",beforeUnload);
      }
    }
    if (pending) {
      cancelPending();
      // A Back/Forward load has already changed the URL. Restore the
      // entry that owns the retained view when the operator edits it.
      const index=stateIndex();
      if (!samePage(activeURL,location.href) && index!==null && index!==activeIndex) {
        replaying=true;
        history.go(activeIndex-index);
      }
    }
  }
  for (const name of ["input","change"]) document.addEventListener(name,event=>{
    if (event.target.matches?.("input:not([type=hidden]):not([name=confirm]),select,textarea")) markEdited(event.target.form);
  });
  document.addEventListener("click",event=>{
    const edit=event.target.closest?.("[data-repeat-add],[data-repeat-remove],[data-add-probe-dependency],[data-remove-probe-dependency]");
    if(edit) markEdited(edit.closest("form"));
  });

  function eligibleURL(raw) {
    const url=new URL(raw,location.href);
    return url.origin===location.origin && (url.protocol==="http:" || url.protocol==="https:") &&
      !url.username && !url.password && !url.hash &&
      !url.pathname.startsWith("/assets/") && url.pathname!=="/login" &&
      url.pathname!=="/logout" && !url.pathname.endsWith("/download") ? url : null;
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
    for (const selector of [".topbar","#navigation","#nav-toggle",".skip"]) sync(selector);
    document.getElementById("navigation").dataset.open="false";
    document.getElementById("nav-toggle").setAttribute("aria-expanded","false");
    currentMain().replaceWith(document.importNode(next.getElementById("main"),true));
    document.documentElement.lang=next.documentElement.lang;
    document.documentElement.dir=next.documentElement.dir;
    document.title=next.title;
    for (const name of ["navLoading","navError","navRetry","navDiscard"])
      document.body.dataset[name]=next.body.dataset[name];
    clearDirty();
    bindPanelView();
    captureDraftStructure();
  }
  async function navigate(url, popIndex=null) {
    const pop=popIndex!==null;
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
      const type=response.headers.get("Content-Type") || "";
      // Do not buffer binary responses or replace auth/error documents
      // with an old authenticated shell.
      if (!response.ok || finalURL.origin!==location.origin || !type.toLowerCase().includes("text/html")) {
        nativeNavigate(response.redirected ? finalURL.href : url,pop);
        return;
      }
      const next=new DOMParser().parseFromString(await response.text(),"text/html");
      if(pending!==job) return;
      const required=[".topbar","#navigation","#nav-toggle",".skip","#main"];
      if(next.body.dataset.panelView!==document.body.dataset.panelView ||
        required.some(selector=>!next.querySelector(selector)) ||
        next.querySelector(".owner-label bdi")?.textContent!==document.querySelector(".owner-label bdi")?.textContent) {
        nativeNavigate(finalURL.href,pop);
        return;
      }
      // Commit URL and view together after a usable response has arrived.
      const index=pop ? popIndex : (stateIndex() ?? activeIndex)+1;
      if(pop) history.replaceState(state(index),"",finalURL.href);
      else if(samePage(activeURL,finalURL.href)) history.replaceState(state(activeIndex),"",finalURL.href);
      else history.pushState(state(index),"",finalURL.href);
      activeIndex=stateIndex() ?? index;
      activeURL=finalURL.href;
      try { adoptView(next); } catch (_) { nativeNavigate(finalURL.href,true); return; }
      hideFeedback();
      focusPanelView();
      if (!document.getElementById("panel-error") && !document.getElementById("operation-notice") && !document.getElementById("operation-preview"))
        scrollTo(pop ? scrollPositions.get(activeIndex) || {top:0,left:0} : {top:0,left:0});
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
      retry.addEventListener("click",()=>{if(canLeave()) navigate(url);});
      feedback.append(retry);
    } finally {
      if(pending===job) pending=null;
    }
  }
  document.addEventListener("click",event=>{
    if(event.defaultPrevented || event.button!==0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    const a=event.target.closest?.("a[href]");
    if(!a?.closest("[data-panel-navigation]") || a.hasAttribute("data-native-navigation") ||
      a.hasAttribute("download") || (a.target && a.target!=="_self") || a.getAttribute("href").startsWith("#")) return;
    const url=eligibleURL(a.href);
    if(!url) return;
    event.preventDefault();
    // The active menu/tab with the same effective URL is already loaded.
    // Explicit refresh actions are not navigation tabs and still read fresh data.
    const selected=a.matches("[aria-current=page]") && a.closest("#navigation nav,.tabs");
    const current=new URL(activeURL);
    const target=new URL(url);
    for(const u of [current,target])
      if(u.searchParams.get("lang")===document.documentElement.lang) u.searchParams.delete("lang");
    if(selected && current.href===target.href && !pending) return;
    if(canLeave()) navigate(url.href);
  });
  document.addEventListener("submit",event=>{
    const form=event.target, submitter=event.submitter;
    if(!(form instanceof HTMLFormElement) || event.defaultPrevented) return;
    const method=(submitter?.getAttribute("formmethod") || form.method).toLowerCase();
    const target=submitter?.getAttribute("formtarget") || form.target;
    if(target && target!=="_self") return;
    if(method==="get" && form.closest("[data-panel-navigation]") && !form.hasAttribute("data-native-navigation")) {
      const url=eligibleURL(submitter?.getAttribute("formaction") || form.action || location.href);
      if(url) {
        let data;
        try { data=new FormData(form,submitter || undefined); } catch (_) { return; }
        if([...data.values()].every(value=>typeof value==="string")) {
          event.preventDefault();
          if(canLeave(form)) {
            url.search=new URLSearchParams(data).toString();
            navigate(url.href);
          }
          return;
        }
      }
    }
    // Preserve the native POST/redirect, signed review and download behavior.
    if(!canLeave(form)) { event.preventDefault(); event.stopImmediatePropagation(); return; }
    cancelPending();
    leaving=true;
    queueMicrotask(()=>{if(event.defaultPrevented) leaving=false;});
  },true);
  addEventListener("popstate",()=>{
    const index=stateIndex();
    if(replaying) { replaying=false; return; }
    if(samePage(activeURL,location.href)) { cancelPending(); return; }
    if(index===null) { nativeNavigate(location.href,true); return; }
    if(!canLeave()) {
      cancelPending();
      replaying=true;
      history.go(activeIndex-index);
      return;
    }
    navigate(location.href,index);
  });
  addEventListener("pagehide",cancelPending);
  addEventListener("pageshow",()=>{leaving=false;});
}
enableReadNavigation();
