// Compare the approved private reference with synthetic, read-only SSR fixtures.
// Facet presence never establishes workflow equivalence or update safety.
import {createHash} from "node:crypto";
import {readFile} from "node:fs/promises";
import {createRequire} from "node:module";
import {resolve} from "node:path";
import {pathToFileURL} from "node:url";

const facet = (name, reference, native) => ({name, reference, native});
const inventory = facet("inventory table", "main #console .tdata", "main table");
const catalog = facet("records", "main .catalog-body", "main table");
const search = facet("search/filter control", "main input[type=search]", "main input[name=q]");
const tabs = facet("subview navigation", "main #local-menu", "main nav.tabs");
const records = facet("record details", "dialog .kv", "main dl");
const review = facet("review action", "dialog .sheetfoot .primary", "main .preview-card form button");
const scope = (route, fixture, workflow, facets, extra = {}) =>
    ({route, case:fixture, workflow, facets, ...extra});
const drawer = (route, actions, ...args) => ({...scope(route, ...args), actions});

// One entry for each navigation destination. Route slugs belong to the private
// reference only. Several destinations share a native page and differ by scope or filter.
export const views = {
    overview: scope("overview", "overview", "/overview", [
        facet("traffic card", "main .chart", "main [data-overview-traffic]"),
        facet("traffic plot", "main .plot svg", "main [data-overview-traffic] .ov-plot svg"),
        facet("node status preview", 'main .snap[data-a="table:0"]', "main .nx-stats [data-overview-stat=nodes] strong"),
        facet("connection summary", 'main .snap[data-a="table:1"]', "main .nx-stats [data-overview-stat=tunnels] strong"),
        facet("operations entry", 'main .events [data-a="go:7"]', 'main [data-overview-recent-operations] a[href="/operations"]')
    ], {variants:["overview_empty"], gaps:"Delivery uses actual recent evidence for the displayed tunnels. Fleet and installed qualification remain separate.",
        layout:{name:"traffic and Check-Host", reference:["main .grid .chart","main .grid #public"], native:["main [data-overview-traffic]","main [data-automatic-checks]"]}}),
    nodes: scope("nodes", "nodes", "/nodes", [search, inventory,
        facet("add node",'main [data-a="new:0"]','main a[href="/node-onboarding"]')]),
    nodePaths: scope("nodes/1", "inventory_paths", "/nodes?view=paths", [tabs,catalog], {variants:["node_management"]}),
    add: scope("nodes/2", "node_add", "/node-onboarding", [
        {...facet("four onboarding choices", 'main [data-a^="enroll:"]', "main .method-choice"), compareCount:true}
    ], {layout:{name:"first two onboarding choices",reference:['main [data-a="enroll:0"]','main [data-a="enroll:1"]'],native:["main .method-choice:nth-of-type(1)","main .method-choice:nth-of-type(2)"]}}),
    enrollmentHistory: scope("nodes/3","inventory_history","/node-onboarding/bundles",[facet("identity history",'main [data-a="start:recovery"]',"main table")]),
    connections: scope("tunnels", "connections_populated", "/connectivity/connections", [tabs,search,inventory], {variants:["connections"]}),
    engines: scope("tunnels/1", "connectivity", "/connectivity", [tabs,catalog]),
    doctor: scope("tunnels/2", "monitoring_connections", "/monitoring?view=connections", [catalog], {variants:["diagnosis_selected", "diagnosis"]}),
    discovery: scope("tunnels/3", "inventory_discovery", "/connectivity?view=discovery", [facet("node scope","main .catalog-body","main .nx-discovery")], {variants:["capabilities"]}),
    services: scope("services", "services", "/connectivity/services", [tabs,search,inventory]),
    bindings: scope("services/1", "monitoring_services", "Service paths", [catalog], {gaps:"Check dependent bindings separately from delivery."}),
    endpoints: scope("services/2","inventory_endpoints","/connectivity/services?view=endpoints",[facet("endpoint roles","main .catalog-body","main .nx-endpoints")]),
    monitoring: scope("monitoring", "monitoring_fleet", "/monitoring", [
        facet("node scope","main input[type=search]",'main #monitoring-fleet form input[type=search]'),
        facet("fleet data","main .catalog-body","main [data-monitoring-fleet]")
    ], {variants:["monitoring"], gaps:"Charts need aligned sample times, scopes and explicit gaps."}),
    incidents: scope("monitoring/1","monitoring_incidents","Incidents",[facet("findings","main .finding","main table")]),
    probes: scope("monitoring/2","probe_definitions","/monitoring/reachability/definitions",[catalog]),
    collection: scope("monitoring/3","report_collection","/monitoring?view=collection",[facet("collection scope",'main [data-a="start:collect"]',"main [data-monitor-collection]")],{variants:["monitoring_collection"]}),
    engineHealth: scope("monitoring/4","monitoring_engines","Engine monitoring",[catalog]),
    traffic: scope("monitoring/5","report_traffic","/monitoring?view=traffic",[
        facet("interface or link rates","main .trace-drawing","main [data-monitor-interfaces],main #monitoring-rates [data-link-rate-chart] svg")
    ], {variants:["monitoring_link_rates","monitoring_rates"], gaps:"Link and node interface rates have different scopes. Node intervals alone do not show a link series."}),
    tests: scope("tests","path_runs_populated","/connectivity/path-qualification",[tabs,catalog],
        {variants:["path_runs"],gaps:"Schedules and receiver receipts need separate evidence."}),
    observers: scope("tests/1","report_observers","/monitoring?view=observers",[facet("regional observations","main #matrix","main [data-monitor-matrix]")]),
    targets: scope("tests/2","report_targets","/monitoring?view=targets",[facet("monitored targets","main .catalog-body","main [data-target-list]")]),
    testSchedules: scope("tests/3","report_schedules","/connectivity/path-qualification?tab=schedules",[facet("test schedule",'main [data-a="start:timer"]',"main .nx-schedule-row")]),
    quality: scope("quality","report_stability","/monitoring?view=quality",[facet("stability","main .catalog-body","main [data-monitor-stability]")],{variants:["monitoring_quality"]}),
    comparison: scope("quality/1","report_comparison","/monitoring?view=quality&tab=comparison",[facet("comparable measurements",'main [data-a^="pair:"]',"main [data-quality-matches]")]),
    measurements: scope("quality/2","report_measurements","/monitoring?view=quality&tab=measurements",[facet("measurements","main .catalog-body","main [data-quality-measurements]")]),
    operations: scope("operations","operations","/operations",[search,catalog],{variants:["operations_empty"]}),
    nativeActions: scope("operations/1","native_actions","/operations/new",[
        facet("operation entry",'main [data-a="start:operation"]','main .page-head a[href^="/operations/new?"]'),
        facet("native engine inventory","main .catalog-body","main [data-native-actions] table")]),
    followUp: scope("operations/2","operations_follow","/operations?state=follow_up",[facet("follow-up","main .emptyart","main [data-operation-row],main .empty")],{variants:["operations_empty"],gaps:"The reference illustrates the empty state. Verify pending and rejected operations separately."}),
    backups: scope("backups","backups","/backups",[tabs,catalog]),
    schedules: scope("backups/1","schedules","/schedules",[tabs,facet("schedule editor",'main [data-a="start:schedule"]','main [data-admin-open][href="#new-schedule"]')]),
    restore: scope("backups/2","restore","/restore",[tabs,facet("archive import",'main [data-a="start:import"]',"main #upload-archive > summary:has(~ form input[type=file])")],
        {layout:{name:"local archive and import",
            reference:['main [data-a="start:restore:0"]','main [data-a="start:import"]'],
            native:['main .bk-restore :is(select[name=backup_id], p + a[href="/backups"])',
                'main .bk-restore summary:has(~ form[enctype="multipart/form-data"])']},
            gaps:"The fixture offers a catalog link and an upload form without a selectable local archive."}),
    destinations: scope("backups/3","backup_destinations","/schedules#destinations",[facet("destination editor",'main [data-a="start:destination"]',"main #destinations")]),
    storage: scope("storage","storage","/storage",[facet("storage categories","main .pack","main table")],{variants:["storage_empty","storage_zero","storage_comparison"]}),
    retention: scope("storage/1","monitoring_retention","/monitoring/retention",[facet("retention policies",'main [data-a^="start:retention:"]','main #retention-settings > summary:has(~ form[action="/monitoring/retention"].fields)')]),
    settings: scope("settings","settings","/settings",[tabs,facet("panel settings","main .kv","main dl")]),
    updates: scope("settings/1","settings_updates","/settings/updates",[tabs,
        {...search, native:"main input[type=search][name=search]"},
        facet("Controller update",'main [data-a="up:review:-1"]',"main .gu-controller button[name=guided][value=review-controller]"),
        facet("Agent selection",'main [data-up-node]',"main input[name=picked]")
    ]),
    alerts: scope("settings/2","settings_alerts","/settings/alerts",[tabs,
        facet("alert rules",'main [data-a^="start:alert:"]',"main #rules [data-admin-row]"),
        facet("add rule",'main [data-a="start:alert"]',"main [data-admin-open][href='#new-rule']")
    ]),
    management: scope("settings/3","settings_management","/settings/management",[catalog],{variants:["node_management"]}),
    users: scope("settings/4","account_inventory","/settings/users",[tabs,
        facet("user accounts","main .catalog-body",'main section:has(form[action="/settings/users"]) table')
    ],{variants:["owner_users"]}),
    access: scope("settings/5","settings_access","/settings/access",[tabs,catalog]),
    login: scope("login","login","/login",[
        facet("username","#demo-login #user","main input[name=owner]"),
        facet("password","#demo-login #pw","main input[name=password]")
    ],{gaps:"Offline sample inputs cannot establish authentication or session behavior."}),

    // Inspect nested states in the verified offline document only.
    node: drawer("nodes",["node:0"],"node","/nodes/:node",[
        facet("detail sections","dialog .tabline","main [data-detail-navigation]"),
        facet("identity and management evidence","dialog .node-address","main #node-view-overview dl")]),
    enroll: drawer("nodes/2",["enroll:0"],"onboarding_command_form","/node-onboarding/command",[
        facet("node name","dialog #ed-name","main input[name=node]")],{gaps:"SSH trust, existing identity and offline onboarding need separate checks."}),
    newConnection: drawer("tunnels",["new:1"],"connection_new","/connectivity/connections/new",[
        facet("configure/review/result steps","dialog .steps","main .connection-steps"),
        facet("connection name","dialog #ed-name","main input[name=name]"),
        facet("endpoint selection",'dialog [data-a="lookup:a"]',"main [data-node-picker]"),
        facet("composition","dialog #ed-topology","main select[name=connectivity]")]),
    reviewConnection: drawer("tunnels",["new:1","continue"],"connection_initial_review","Connection review",[
        facet("steps","dialog .steps","main .connection-steps"),review],{variants:["connection_review"]}),
    connection: drawer("tunnels",["detail:0"],"connection_detail","Connection detail",[
        facet("path","dialog .pathvis","main #connection-view-overview .route-diagram"),
        facet("member contact","dialog .kv","main #connection-view-overview .connection-evidence table")]),
    tunnel: drawer("tunnels/1",["native:0"],"operation_tuning","Native inspection",[
        facet("local state","dialog .kv",'main section:has(> form[action$="/lifecycle-preview"]) > dl')],
        {gaps:"The inspected engine and the sample member may differ."}),
    editTunnel: drawer("tunnels/1",["start:instance:1"],"native_edit","Native configuration",[
        facet("review configuration","dialog .sheetfoot .primary","main #native-configuration-edit button.primary")]),
    serviceEdit: drawer("services",["start:service:0"],"service_edit","Service editor",[
        facet("service name","dialog #ed-name","main input[name=service_name]"),
        facet("endpoint","dialog #ed-destination","main input[name=endpoint_address]"),
        facet("binding preview",'dialog [data-a="lookup:path"]',"main [data-preview-dependencies] .service-dependency-group")]),
    newTest: drawer("tests",["new:3"],"path_new","Path editor",[
        facet("source",'dialog [data-a="lookup:fFrom"]',"main [data-single-node-picker]:has(input[name=node_a]) [data-node-search]"),
        facet("destination",'dialog [data-a="lookup:fTo"]',"main [data-single-node-picker]:has(input[name=node_b]) [data-node-search]"),
        facet("direction","dialog #ed-direction","main select[name=mode]")],{disclose:"dialog details.advanced"}),
    testDetail: drawer("tests",["measurement:0"],"path_detail_retained","Path result",[
        {...facet("directions","dialog .barrows > .barrow","main [data-nt-direction]"),compareCount:true},
        facet("measured values","dialog .barrows .meter","main [data-nt-direction] dl.nt-values")
    ],{variants:["path_detail"],gaps:"Direction cards can be visible without measured receiver results."}),
    job: drawer("operations",["job:0"],"job","/operations/:id",[
        facet("progress evidence","dialog .tag","main [data-job-evidence]"),records]),
    newOperation: drawer("operations",["start:operation"],"operation_stl","/operations/new",[
        facet("operation target",'dialog [data-a="lookup:target"]',"main input[name=instance]")],
        {gaps:"The native typed draft accepts an instance ID. Verify the installed target picker separately."}),
    backupDetail: drawer("backups",["archive:0"],"backup","/backups/:id",[records]),
    restorePlan: drawer("backups/2",["start:restore:0","continue"],"plan","Restore review",[
        facet("archive details","dialog .reviewkey","main dl"),
        facet("simulated restore","dialog .sheetfoot .primary",null)],
        {gaps:"The sample stops at review. Native apply is a distinct effect."})
};

export const referenceDestinations = '.rail nav a.navbtn';
export const referenceDigest = "a81105948dedd4a822ad2b8bb4838e5389f5492dbce62b567b388435f51d4de5";

export function verifyReference(bytes) {
    if (createHash("sha256").update(bytes).digest("hex") !== referenceDigest)
        throw Error("Expected the approved private panel. Check its SHA-256 against PROJECT-SPEC.");
}

export async function referenceKeys(page) {
    return page.evaluate(() => screens.flatMap((entry, i) =>
        Array.from({length:entry[4].length || 1}, (_, j) => see(i, j).slice(1))).concat("login"));
}

export async function prepareReference(page, key, lang) {
    const {route, actions=[], disclose} = views[key];
    if (await page.evaluate(() => document.documentElement.lang) !== lang)
        await page.locator('.bar [data-a="lang"], .demosign [data-a="lang"]').click({timeout:3000});
    await page.evaluate(async ({route, actions}) => {
        const selected = signin ? "login" : see(screen,part).slice(1);
        if (location.hash.slice(1) !== route || selected !== route)
            throw Error("reference route mismatch: " + route);
        for (const action of actions) act(action);
        if (!!actions.length !== !!document.querySelector("dialog[open]"))
            throw Error("reference drawer mismatch: " + route);
        await document.fonts.ready;
    }, {route, actions});
    if (disclose) await page.locator(disclose + " > summary").click({timeout:3000});
    const locale = await page.evaluate(() => [document.documentElement.lang, document.documentElement.dir]);
    if (locale[0] !== lang || locale[1] !== (lang === "fa" ? "rtl" : "ltr"))
        throw Error("reference locale mismatch: " + key);
}

export function mappedRoutes() {
    return Object.values(views).filter(v => !v.actions).map(v => v.route);
}

export function validateMapping(keys, cases) {
    const routes = mappedRoutes();
    const missing = keys.filter(k => !routes.includes(k));
    const extra = Object.values(views).map(v => v.route).filter(k => !keys.includes(k));
    const unavailable = Object.entries(views).flatMap(([k,v]) =>
        [v.case, ...(v.variants || [])].filter(c => c && !cases.includes(c)).map(c => k + ":" + c));
    const duplicateKeys = new Set(keys).size !== keys.length || new Set(routes).size !== routes.length;
    if (duplicateKeys || missing.length || extra.length || unavailable.length)
        throw Error(JSON.stringify({missing, extra, unavailable, duplicateKeys}));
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
        const main = document.querySelector("dialog[open]") || document.querySelector("main");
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
        for (const key of Object.keys(views)) for (const fixture of [views[key].case, ...(views[key].variants || [])])
            for (const lang of ["en","fa"]) for (const width of [1440,390]) {
            const v = views[key], viewport = {width, height:900};
            await ref.setViewportSize(viewport);
            await native.setViewportSize(viewport);
            // A different query forces a new document even when only viewport
            // or language changes, so prototype state cannot leak between cases.
            await ref.goto(`${referenceURL}?audit=${encodeURIComponent(key)}-${encodeURIComponent(fixture || "none")}-${lang}-${width}#${v.route}`, {waitUntil:"load"});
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
                    if (sidebar.reference.count!==11 || sidebar.reference.selected.length!==1 || sidebar.native.selected.length!==1 ||
                        JSON.stringify(sidebar.reference)!==JSON.stringify(sidebar.native))
                        deviations.push({facet:"sidebar",issue:"navigation count or current section differs",...sidebar});
                }
                b = await snapshot(native, v.facets.map(f=>f.native).filter(Boolean));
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
            matrix.push({key,route:v.route,workflow:v.workflow,fixture,lang,width,reference:a,native:b,sidebar,facets,layout:layoutComparison,deviations,gaps:v.gaps || null});
        }
        return {reference:referenceURL, fixture:base,
            note:"Approved bilingual sample. Presence and layout do not prove operational parity.",
            unrepresented:"CLI and TUI require executable evidence. Only listed fixture states are compared. Other tabs, errors, empty/partial/stale states, authorization, submissions and installed workflows need separate evidence.",
            matrix, blocked, errors};
    } finally {
        await refContext.close();
        await nativeContext.close();
    }
}

async function main() {
    const [base, reference = process.env.PANEL_REFERENCE] = process.argv.slice(2);
    if (!base || !reference) throw Error("usage: node validation/stage-b/view-coverage-browser.mjs http://127.0.0.1:PORT PRIVATE_HTML_PATH");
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
