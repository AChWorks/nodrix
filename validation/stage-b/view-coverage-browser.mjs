// Offline comparison of the Owner's design study with production SSR fixtures.
// Presence is evidence for a named facet, never a claim of workflow equivalence.
import {createHash} from "node:crypto";
import {readFile} from "node:fs/promises";
import {createRequire} from "node:module";
import {resolve} from "node:path";
import {pathToFileURL} from "node:url";

const facet = (name, reference, native) => ({name, reference, native});
const table = facet("inventory table", "main table", "main table");
const search = facet("search/filter control", "main input[type=search]", "main input[name=q]");
const tabs = facet("subview navigation", "main .tabs", "main nav.tabs");
const review = facet("review action", 'main .actions button.primary', "main .preview-card form button");
const records = facet("record details", "main .line", "main dl");

// Each entry selects the closest actual SSR fixture, not a fabricated route.
// Different data and authorization mean these are deliberately facet comparisons.
export const views = {
    overview: {case:"overview", variants:["overview_empty"], workflow:"/overview", facets:[
        facet("traffic card", "main .chart", "main [data-overview-traffic]"),
        facet("traffic plot", "main #chart svg", "main [data-overview-traffic] .ov-plot svg"),
        facet("node status preview", 'main .grid article:first-child .tiles', "main [data-overview-management] .fleet-tiles"),
        facet("connection receipt preview", "main .grid article:nth-child(2) .tiles", "main [data-overview-connections] .fleet-tiles"),
        facet("operations entry", 'main .pulse button:last-child', 'main [data-overview-recent-operations] a[href="/operations"]')],
        gaps:"Fleet tiles show node status. Selected native link rates and capacity rows cannot prove fleet-level totals.",
        layout:{name:"traffic and adjacent summary", reference:["main .grid .chart","main .grid article:first-child"], native:["main [data-overview-traffic]","main [data-overview-contact]"]}},
    nodes: {case:"nodes", workflow:"/nodes", facets:[search,table,facet("add node",'main .title button.primary','main a[href="/node-onboarding"]')]},
    node: {case:"node", workflow:"/nodes/:node", facets:[
        facet("detail sections", "main .tabs", "main [data-detail-navigation]"),
        facet("identity and management evidence", "main .split article:nth-child(2) .line", "main #node-view-overview dl")]},
    add: {case:"node_add", workflow:"/node-onboarding", facets:[
        {...facet("four onboarding choices", "main .choice", "main .method-choice"), compareCount:true}],
        layout:{name:"first two onboarding choices",reference:["main .choice:nth-of-type(1)","main .choice:nth-of-type(2)"],native:["main .method-choice:nth-of-type(1)","main .method-choice:nth-of-type(2)"]}},
    enroll: {case:"onboarding_command_form", workflow:"/node-onboarding/command", facets:[
        facet("node name","main #hostname",'main input[name=node]')],
        gaps:"Command form only; SSH trust/progress, existing-Agent and offline paths require their own fixtures."},
    connections: {case:"connections_populated", variants:["connections"], workflow:"/connectivity/connections", facets:[tabs,search,table]},
    newConnection: {case:"connection_new", workflow:"/connectivity/connections/new", facets:[
        facet("configure/review/result steps","main .steps","main .connection-steps"),
        facet("connection name",'main #linkname','main input[name=name]'),
        facet("endpoint selection",'main .combo input','main [data-node-picker]'),
        facet("composition",'main .choice.chosen','main select[name=connectivity]')]},
    reviewConnection: {case:"connection_initial_review", variants:["connection_review"], workflow:"connection preview/review", facets:[
        facet("steps","main .steps","main .connection-steps"), review]},
    connection: {case:"connection_detail", workflow:"/connectivity/connections/group/:id", facets:[
        facet("detail sections","main .tabs","main [data-detail-navigation]"),records]},
    engines: {case:"connectivity", workflow:"/connectivity", facets:[tabs,table]},
    tunnel: {case:"operation_tuning", workflow:"/operations/:id (native inspection)", facets:[records],
        gaps:"An inspected STL member is only a partial match for a tunnel with service delivery history."},
    editTunnel: {case:"native_edit", workflow:"native configuration preview", facets:[
        facet("review configuration","main .actions button.primary","main #native-configuration-edit button.primary")],
        gaps:"Backhaul server editor only. Fields depend on the selected engine, role and native capabilities."},
    services: {case:"services", workflow:"/connectivity/services", facets:[tabs,search,table]},
    serviceEdit: {case:"service_edit", workflow:"/connectivity/services/edit", facets:[
        facet("service name","main #svcName","main input[name=service_name]"),
        facet("endpoint","main #svcHost","main input[name=endpoint_address]"),
        facet("binding preview","main .flow","main [data-preview-dependencies] .service-dependency-group")]},
    tests: {case:"path_runs_populated", variants:["path_runs"], workflow:"/connectivity/path-qualification", facets:[tabs,table],
        gaps:"The reference shows sample history. Scheduling and receiver receipts require separate evidence."},
    newTest: {case:"path_new", workflow:"/connectivity/path-qualification/new", facets:[
        facet("source","main #src","main [data-single-node-picker]:has(input[name=node_a]) [data-node-search]"),
        facet("destination","main #dst","main [data-single-node-picker]:has(input[name=node_b]) [data-node-search]"),
        facet("direction","main #direction","main select[name=mode]")]},
    testDetail: {case:"path_detail_retained", variants:["path_detail"], workflow:"/connectivity/path-qualification/:id", facets:[records],
        gaps:"Retained synthetic run is unmeasured; the empty fixture and reference bidirectional observations are not equivalent."},
    monitoring: {case:"monitoring_fleet", variants:["monitoring"], workflow:"/monitoring", facets:[
        facet("node scope","main #board input[type=search]",'main #monitoring-fleet form input[type=search]'),
        facet("fleet data","main #board table","main [data-monitoring-fleet]")],
        gaps:"Reference telemetry is illustrative; native charts and missing/stale states depend on selected evidence."},
    doctor: {case:"diagnosis_selected", variants:["diagnosis"], workflow:"/connectivity/diagnosis", facets:[records],
        gaps:"Reference fleet findings and a selected issue are not the same as a selected native diagnosis."},
    probes: {case:"probe_definitions", workflow:"/monitoring/reachability/definitions", facets:[table],
        gaps:"R2 external observations are illustrative. Native internal definitions are a different scope."},
    operations: {case:"operations", variants:["operations_empty"], workflow:"/operations", facets:[search,table]},
    job: {case:"job", workflow:"/operations/:id", facets:[
        facet("progress evidence","main article .line","main [data-job-evidence]"),records]},
    newOperation: {case:"operation_stl", workflow:"/operations/new", facets:[
        facet("engine selection","main #opEngine",'main select[name=engine]')]},
    backups: {case:"backups", workflow:"/backups", facets:[tabs,table]},
    backupDetail: {case:"backup", workflow:"/backups/:id", facets:[records]},
    schedules: {case:"schedules", workflow:"/schedules", facets:[tabs,
        facet("schedule interval","main #cadence",'main form[action="/schedules"] input[name=interval]')],
        gaps:"Native schedule editor may be inside a closed disclosure; fixture does not establish configured delivery or profile-management behavior."},
    restore: {case:"restore", workflow:"/restore", facets:[tabs,
        facet("archive upload","main input[type=file]","main input[type=file]")],
        layout:{name:"upload and local archive",reference:["main #archive","main details summary"],native:["main .restore-options > :first-child","main .restore-options > :nth-child(2)"]}},
    restorePlan: {case:"plan", workflow:"restore plan review", facets:[records,
        facet("restore next action",'main .actions button:first-child','main form[action*="/apply"] button')],
        gaps:"Reference switches to a simulated ready state. Native apply is a distinct effect."},
    storage: {case:"storage", variants:["storage_empty","storage_zero"], workflow:"/storage", facets:[facet("storage categories","main .line","main table")],
        gaps:"Illustrative historical categories and cleanup amounts are not evidence of actual observations; retention configuration is separate."},
    settings: {case:"settings", workflow:"/settings", facets:[tabs,facet("panel settings","main #origin","main dl")]},
    management: {case:"settings_management", variants:["node_management"], workflow:"/settings/management; /nodes/:node/management", facets:[facet("management routes","main .line","main table")],
        gaps:"Global inventory and per-node management are separate native views; proposed global defaults and relay management are not implied."},
    users: {case:"owner_users", workflow:"/settings/users", facets:[tabs,table]},
    access: {case:"settings_access", workflow:"/settings/access", facets:[tabs,table]},
    login: {case:"login", workflow:"/login", facets:[
        facet("username","main .login label:first-of-type input","main input[name=owner]"),
        facet("password","main .login label:nth-of-type(2) input","main input[name=password]")],
        gaps:"Reference sign-in uses read-only sample fields. Native authentication needs separate evidence."},
    terminal: {case:null, workflow:"nodrix CLI / TUI", facets:[],
        gaps:"No terminal presentation is served by the SSR fixture; CLI/TUI requires separate executable evidence."},
};

// "All pages" opens the private design index, not a product destination.
export const referenceDestinations = '#rail .side-list > button[onclick^="nav("]';

export const referenceDigest = "9e553c99ff1a19e0def411cbd4dfe02129e067ce058d9931d317a494e24b4a5d";

export function verifyReference(bytes) {
    if (createHash("sha256").update(bytes).digest("hex") !== referenceDigest)
        throw Error("Expected the approved NODRIX-Panel-Sidebar.html. Verify the Library copy against PROJECT-SPEC.");
}

// Read the rendered registry. Inline renderer functions contain commas and braces.
export async function referenceKeys(page) {
    return page.evaluate(() => Object.keys(views));
}

export async function prepareReference(page, key, lang) {
    if (await page.evaluate(() => route) !== key) throw Error("reference route mismatch: " + key);
    if (await page.evaluate(() => document.documentElement.lang) !== lang)
        await page.getByRole("button", {name:lang === "en" ? "EN" : "فا", exact:true}).click({timeout:3000});
    if (key === "enroll") await page.evaluate(() => { mode = "command"; render(); });
    await page.evaluate(() => document.fonts.ready);
    const locale = await page.evaluate(() => [document.documentElement.lang, document.documentElement.dir]);
    if (locale[0] !== lang || locale[1] !== (lang === "fa" ? "rtl" : "ltr"))
        throw Error("reference locale mismatch: " + key);
}

export function validateMapping(keys, cases) {
    const missing = keys.filter(k => !Object.hasOwn(views, k));
    const extra = Object.keys(views).filter(k => !keys.includes(k));
    const unavailable = Object.entries(views).flatMap(([k,v]) =>
        [v.case, ...(v.variants || [])].filter(c => c && !cases.includes(c)).map(c => `${k}:${c}`));
    if (new Set(keys).size !== keys.length || missing.length || extra.length || unavailable.length)
        throw Error(JSON.stringify({missing, extra, unavailable, duplicateKeys:new Set(keys).size !== keys.length}));
}

export function allowedFixtureURL(base) {
    const u = new URL(base);
    if (u.protocol !== "http:" || !["127.0.0.1","[::1]","localhost"].includes(u.hostname) ||
        u.username || u.password || u.pathname !== "/" || u.search || u.hash)
        throw Error("fixture must be an HTTP loopback origin");
    return u.origin;
}

export function compareFacets(spec, reference, native) {
    return spec.map(({name, reference:r, native:n, compareCount}) => {
        const a = reference[r], b = native[n];
        return {name, referenceSelector:r, nativeSelector:n, reference:a, native:b,
            result:!a?.visible && !b?.visible ? "both-unrepresented" :
                !a?.visible ? "reference-unrepresented" : !b?.visible ? "native-unrepresented" :
                compareCount && a.count !== b.count ? "count-differs" : "present-on-both"};
    });
}

// Keep the raw HTML attribute in the report, but compare browser-effective
// types so <input> and <input type="text"> are not falsely different.
export function controlDifference(a, b) {
    const controls = ["input","select","textarea","button","a","summary"];
    if (!controls.includes(a.tag) || !controls.includes(b.tag)) return false;
    return a.tag !== b.tag || a.effectiveType !== b.effectiveType;
}

// Snapshot visible structure only. Never collect field values, CSRF or secrets.
export async function snapshot(page, selectors) {
    return page.evaluate(selectors => {
        const visible = el => {
            if (!el) return false;
            for (let p = el; p; p = p.parentElement) {
                if (p !== el && p.tagName === "DETAILS" && !p.open) {
                    const summary = [...p.children].find(child => child.tagName === "SUMMARY");
                    if (!summary?.contains(el)) return false;
                }
            }
            const s = getComputedStyle(el), r = el.getBoundingClientRect();
            return r.width > 0 && r.height > 0 && s.visibility !== "hidden" && s.display !== "none";
        };
        const describe = el => {
            if (!el || !visible(el)) return {visible:false};
            const r = el.getBoundingClientRect();
            return {visible:visible(el), tag:el.tagName.toLowerCase(), type:el.getAttribute("type") || "",
                effectiveType:el.tagName === "INPUT" || el.tagName === "BUTTON" ? el.type : "",
                text:(el.innerText || el.getAttribute("aria-label") || "").replace(/\s+/g," ").trim().slice(0,160),
                top:Math.round(r.top + scrollY), width:Math.round(r.width)};
        };
        const main = document.querySelector("main");
        const choose = selector => {
            const all = [...document.querySelectorAll(selector)];
            return {...describe(all.find(visible) || all[0]), count:all.filter(visible).length};
        };
        const headings = main ? [...main.querySelectorAll("h1,h2,h3")].filter(visible).map(el => ({
            level:el.tagName.toLowerCase(), text:el.textContent.replace(/\s+/g," ").trim()
        })) : [];
        const controls = main ? [...main.querySelectorAll("a[href],button,input:not([type=hidden]),select,textarea,summary")]
            .filter(visible).map(el => ({
                tag:el.tagName.toLowerCase(), type:el.getAttribute("type") || "",
                name:el.getAttribute("aria-label") || [...(el.labels || [])].map(l=>l.textContent.trim()).join(" ") ||
                    el.textContent.trim().replace(/\s+/g," ").slice(0,100) || el.getAttribute("name") || ""
            })) : [];
        return {lang:document.documentElement.lang, dir:document.documentElement.dir,
            viewport:document.documentElement.clientWidth, scroll:document.documentElement.scrollWidth,
            headings, controls, facets:Object.fromEntries(selectors.map(s=>[s,choose(s)]))};
    }, selectors);
}

async function layout(page, selectors) {
    return page.evaluate(selectors => {
        const [a,b] = selectors.map(s => document.querySelector(s)?.getBoundingClientRect());
        if (!a || !b || !a.width || !a.height || !b.width || !b.height) return "unrepresented";
        if (a.bottom <= b.top || b.bottom <= a.top) return "stacked";
        if (a.right <= b.left || b.right <= a.left) return "side-by-side";
        return "overlap";
    }, selectors);
}

// The caller owns the SSR listener and its completion marker.
export async function compareViews(browser, base, referencePath) {
    base = allowedFixtureURL(base);
    const referenceURL = pathToFileURL(resolve(referencePath)).href;
    verifyReference(await readFile(referencePath));
    const refContext = await browser.newContext({serviceWorkers:"block"});
    const nativeContext = await browser.newContext({serviceWorkers:"block"});
    const blocked = [];
    const guard = (allow) => async route => {
        const request = route.request();
        if (request.method() === "GET" && allow(request.url())) return route.continue();
        blocked.push({url:request.url(), method:request.method()});
        return route.abort();
    };
    await refContext.route("**/*", guard(url => url.split(/[?#]/,1)[0] === referenceURL));
    await nativeContext.route("**/*", guard(url => new URL(url).origin === base));
    const ref = await refContext.newPage(), native = await nativeContext.newPage();
    const errors = [];
    ref.on("pageerror", e => errors.push({side:"reference", error:String(e)}));
    native.on("pageerror", e => errors.push({side:"native", error:String(e)}));
    try {
        const response = await native.goto(base + "/cases");
        if (!response?.ok()) throw Error("fixture /cases failed");
        await ref.goto(referenceURL);
        const keys = await referenceKeys(ref);
        validateMapping(keys, await response.json());
        const matrix = [];
        for (const key of keys) for (const fixture of [views[key].case, ...(views[key].variants || [])])
            for (const lang of ["en","fa"]) for (const width of [1440,390]) {
            const v = views[key], viewport = {width, height:900};
            await ref.setViewportSize(viewport);
            await native.setViewportSize(viewport);
            // A different query forces a new document even when only viewport
            // or language changes, so prototype state cannot leak between cases.
            await ref.goto(`${referenceURL}?audit=${encodeURIComponent(key)}-${encodeURIComponent(fixture || "none")}-${lang}-${width}#${key}`, {waitUntil:"load"});
            await prepareReference(ref, key, lang);
            const a = await snapshot(ref, v.facets.map(f=>f.reference));
            let sidebar = null, b = null, facets = [], deviations = [], layoutComparison = null;
            if (a.scroll > a.viewport) deviations.push({facet:"reference overflow", actual:{scroll:a.scroll,viewport:a.viewport}});
            if (fixture) {
                const r = await native.goto(`${base}/?case=${encodeURIComponent(fixture)}&lang=${lang}`, {waitUntil:"load"});
                if (!r?.ok()) throw Error(`fixture ${fixture}: HTTP ${r?.status()}`);
                await native.evaluate(() => document.fonts.ready);
                // The authenticated shell retains its link order on mobile.
                // Opening the modal, focus and Escape are tested separately.
                if (key !== "login") {
                    const readNav = (page,selector) => page.evaluate(sel => {
                        const links = [...document.querySelectorAll(sel)];
                        return {count:links.length, selected:links.flatMap((a,i)=>a.hasAttribute("aria-current")?[i]:[])};
                    },selector);
                    sidebar = {reference:await readNav(ref,referenceDestinations),
                        native:await readNav(native,"#navigation nav a")};
                    if (sidebar.reference.count!==8 || sidebar.native.selected.length!==1 ||
                        JSON.stringify(sidebar.reference)!==JSON.stringify(sidebar.native))
                        deviations.push({facet:"sidebar",issue:"navigation count or current section differs",...sidebar});
                }
                b = await snapshot(native, v.facets.map(f=>f.native));
                facets = compareFacets(v.facets, a.facets, b.facets);
                for (const f of facets) if (f.result !== "present-on-both")
                    deviations.push({facet:f.name, result:f.result, referenceSelector:f.referenceSelector, nativeSelector:f.nativeSelector});
                for (const f of facets) if (f.result === "present-on-both" && controlDifference(f.reference, f.native))
                    deviations.push({facet:f.name, issue:"control semantics differ",
                        reference:{tag:f.reference.tag,type:f.reference.type,effectiveType:f.reference.effectiveType},
                        native:{tag:f.native.tag,type:f.native.type,effectiveType:f.native.effectiveType}});
                const referenceLevels = a.headings.map(h=>h.level);
                const nativeLevels = b.headings.map(h=>h.level);
                if (JSON.stringify(referenceLevels) !== JSON.stringify(nativeLevels))
                    deviations.push({facet:"content hierarchy", issue:"visible heading sequence differs",
                        reference:referenceLevels, native:nativeLevels});
                if (b.headings.filter(h=>h.level==="h1").length !== 1)
                    deviations.push({facet:"hierarchy", issue:"native must have one visible h1", headings:b.headings});
                if (b.dir !== (lang === "fa" ? "rtl" : "ltr") || b.lang !== lang)
                    deviations.push({facet:"locale", actual:{lang:b.lang,dir:b.dir}});
                if (b.scroll > b.viewport)
                    deviations.push({facet:"responsive overflow", actual:{scroll:b.scroll,viewport:b.viewport}});
                if (v.layout) {
                    const reference = await layout(ref, v.layout.reference);
                    const nativeLayout = await layout(native, v.layout.native);
                    layoutComparison = {name:v.layout.name, reference, native:nativeLayout,
                        referenceSelectors:v.layout.reference, nativeSelectors:v.layout.native};
                    if (reference !== nativeLayout || reference === "unrepresented")
                        deviations.push({facet:v.layout.name, issue:"layout differs or is unrepresented", ...layoutComparison});
                }
                // Heading preceding a visible mapped facet is a meaningful
                // hierarchy check; coordinates are document-relative.
                const h = await native.locator("main h1").first().boundingBox();
                for (const f of facets) if (f.result === "present-on-both" && h && f.native.top < h.y)
                    deviations.push({facet:f.name, issue:"native facet precedes page heading", top:f.native.top, headingTop:h.y});
            } else deviations.push({facet:"native workflow", result:"unrepresented", reason:v.gaps});
            matrix.push({key,workflow:v.workflow,fixture,lang,width,reference:a,native:b,sidebar,facets,layout:layoutComparison,deviations,gaps:v.gaps || null});
        }
        return {reference:referenceURL, fixture:base,
            note:"Approved bilingual sample. Presence and layout do not prove operational parity.",
            unrepresented:"Only listed fixture states are compared. Other tabs, errors, empty/partial/stale states, authorization, submissions and installed workflows need separate evidence.",
            matrix, blocked, errors};
    } finally {
        await refContext.close();
        await nativeContext.close();
    }
}

async function main() {
    const [base, reference = process.env.PANEL_REFERENCE || "NODRIX-Panel-Sidebar.html"] = process.argv.slice(2);
    if (!base) throw Error("usage: node validation/stage-b/view-coverage-browser.mjs http://127.0.0.1:PORT [NODRIX-Panel-Sidebar.html]");
    const require = createRequire(import.meta.url);
    const {chromium} = require(process.env.NODRIX_PLAYWRIGHT_MODULE || "playwright");
    const browser = await chromium.launch({headless:true});
    try {
        const report = await compareViews(browser, base, reference);
        console.log(JSON.stringify(report, null, 2));
        // Unrepresented facets and explicit gaps are not passes.
        if (report.errors.length || report.blocked.length || report.matrix.some(x=>x.deviations.length || x.gaps))
            process.exitCode = 1;
    } finally { await browser.close(); }
}
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
    main().catch(e => { console.error(e.stack || String(e)); process.exitCode = 2; });
