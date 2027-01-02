import {readFile} from "node:fs/promises";
import test from "node:test";
import assert from "node:assert/strict";
import {createRequire} from "node:module";
import {resolve} from "node:path";
import {pathToFileURL} from "node:url";
import {referenceDigest, allowedFixtureURL, compareFacets, controlDifference, verifyReference, referenceDestinations, prepareReference, referenceKeys, snapshot, validateMapping, mappedRoutes, views} from "./view-coverage-browser.mjs";

test("approved reference and fixture mapping reject drift", () => {
    assert.throws(() => verifyReference(Buffer.from("old reference")), /approved/);
    const keys = mappedRoutes();
    assert.equal(keys.length, 41);
    assert.equal(views.updates.route, "settings/1");
    assert.equal(views.updates.case, "settings_updates");
    assert.equal(views.updates.gaps, undefined);
    assert.deepEqual(views.updates.facets.slice(1).map(f => f.name),
        ["search/filter control","Controller update","Agent selection"]);
    for (const f of views.updates.facets.slice(1)) assert.ok(f.native);
    assert.equal(views.login.route, "login");
    assert.equal(views.observers.case, "report_observers");
    for (const spec of Object.values(views)) assert.ok(spec.case, spec.route);
    assert.equal(views.tunnel.case, "operation_tuning");
    assert.equal(views.nativeActions.case, "native_actions");
    assert.deepEqual([views.traffic.case, ...views.traffic.variants], ["report_traffic","monitoring_link_rates","monitoring_rates"]);
    assert.equal(views.editTunnel.case, "native_edit");
    const cases = Object.values(views).flatMap(v => [v.case, ...(v.variants || [])].filter(Boolean));
    assert.doesNotThrow(() => validateMapping(keys, cases));
    assert.throws(() => validateMapping([...keys,"unmapped"], cases), /unmapped/);
    assert.throws(() => validateMapping(keys.filter(k => k !== "settings/1"), cases), /settings\/1/);
    assert.throws(() => validateMapping(keys, []), /unavailable/);
    assert.throws(() => validateMapping(keys, cases.filter(c => c !== "connections")), /connections/);
    assert.throws(() => validateMapping([...keys,keys[0]], cases), /duplicateKeys/);
});

test("approved file matches the project reference and live route catalog", {skip: !process.env.PANEL_REFERENCE}, async () => {
    const file = resolve(process.env.PANEL_REFERENCE);
    const bytes = await readFile(file);
    verifyReference(bytes);
    const digest = (await readFile(new URL("../../docs/PROJECT-SPEC.md", import.meta.url), "utf8"))
        .split("### Approved panel reference")[1].split("## 3.")[0];
    assert.ok(digest.includes(referenceDigest));
    assert.ok(digest.includes(bytes.length.toLocaleString("en-US")));
    const require = createRequire(import.meta.url);
    const {chromium} = require(process.env.NODRIX_PLAYWRIGHT_MODULE || "playwright");
    const browser = await chromium.launch({headless:true});
    try {
        const page = await browser.newPage({serviceWorkers:"block"});
        const reference = pathToFileURL(file).href;
        const errors = [];
        page.on("pageerror", e => errors.push(e.message));
        await page.route("**/*", route => {
            const request = route.request();
            if (request.method() === "GET" && request.url().split(/[?#]/,1)[0] === reference)
                return route.continue();
            errors.push("external request");
            return route.abort();
        });
        await page.goto(reference);
        assert.deepEqual((await referenceKeys(page)).sort(), mappedRoutes().sort());
        for (const [key, view] of Object.entries(views)) {
            await page.goto(reference + "?case=" + key + "#" + view.route);
            await prepareReference(page, key, "fa");
            for (const f of view.facets)
                assert.ok((await snapshot(page, [f.reference])).facets[f.reference].visible, key + " missing " + f.name);
        }
        assert.deepEqual(errors, []);
    } finally {
        await browser.close();
    }
});

test("control semantics compare effective types without losing raw attributes", () => {
    const implicit = {tag:"input", type:"", effectiveType:"text"};
    const explicit = {tag:"input", type:"text", effectiveType:"text"};
    assert.equal(controlDifference(implicit, explicit), false);
    assert.equal(controlDifference(implicit, {tag:"input", type:"search", effectiveType:"search"}), true);
    assert.equal(controlDifference(implicit, {tag:"select", type:"", effectiveType:""}), true);
    assert.equal(controlDifference({tag:"select"}, {tag:"summary"}), true);
    assert.equal(controlDifference(implicit, {tag:"div", type:"", effectiveType:""}), false);
});

test("missing reference, missing native and count differences are not passes", () => {
    const spec = [{name:"x",reference:"#r",native:"#n",compareCount:true}];
    const item = (visible,count) => ({visible,count});
    const compare = (r,n) => compareFacets(spec,{"#r":r},{"#n":n})[0].result;
    assert.equal(compare(item(false,0),item(false,0)), "both-unrepresented");
    assert.equal(compare(item(false,0),item(true,1)), "reference-unrepresented");
    assert.equal(compare(item(true,1),item(false,0)), "native-unrepresented");
    assert.equal(compare(item(true,4),item(true,3)), "count-differs");
    assert.equal(compare(item(true,4),item(true,4)), "present-on-both");
});

test("populated and empty states and initial and correction reviews stay distinct", () => {
    assert.deepEqual([views.overview.case, ...views.overview.variants], ["overview","overview_empty"]);
    assert.equal(views.overview.facets.find(f => f.name === "traffic plot").native, "main [data-overview-traffic] .ov-plot svg");
    assert.equal(views.overview.facets.find(f => f.name === "node status preview").reference, 'main .snap[data-a="table:0"]');
    assert.deepEqual([views.connections.case, ...views.connections.variants], ["connections_populated","connections"]);
    assert.deepEqual([views.tests.case, ...views.tests.variants], ["path_runs_populated","path_runs"]);
    assert.deepEqual([views.reviewConnection.case, ...views.reviewConnection.variants], ["connection_initial_review","connection_review"]);
    assert.equal(views.enroll.case, "onboarding_command_form");
    assert.equal(views.newConnection.facets.find(f => f.name === "connection name").reference, "dialog #ed-name");
});

async function checkWorkflowFacets(page, base, reference, lang, width) {
    // Keep unrelated charts, navigation and job controls visible.
    // A generic SVG, tab strip or prepared review is never evidence for these tasks.
    for (const [key, unrelated] of [
        ["traffic","main svg"],
        ["connection","main [data-detail-navigation]"],
        ["nativeActions","main table"]
    ]) {
        const view = views[key], item = view.facets[0];
        await page.goto(`${reference}?audit=${key}-${lang}-${width}#${view.route}`);
        await prepareReference(page, key, lang);
        const ref = await snapshot(page, [item.reference]);
        await page.goto(`${base}/?case=${view.case}&lang=${lang}`);
        const result = async () => {
            const native = await snapshot(page, [item.native]);
            return compareFacets([item], ref.facets, native.facets)[0].result;
        };
        assert.equal(await result(), "present-on-both", key);
        await page.locator(item.native).evaluate(el => el.style.display = "none");
        assert.ok((await snapshot(page, [unrelated])).facets[unrelated].visible, unrelated);
        assert.equal(await result(), "native-unrepresented", key);
    }
    await page.goto(`${base}/?case=monitoring_rates&lang=${lang}`);
    assert.equal(await page.locator(views.traffic.facets[0].native).count(), 0);
    for (const [fixture, count] of [["path_detail_retained",2],["path_detail",0]]) {
        await page.goto(`${base}/?case=${fixture}&lang=${lang}`);
        const [cards, values] = views.testDetail.facets.map(f => f.native);
        const path = await snapshot(page, [cards, values]);
        assert.equal(path.facets[cards].count, count);
        assert.equal(path.facets[values].count, 0);
    }
    await page.goto(`${base}/?case=settings_alerts&lang=${lang}`);
    const [, rules, addRule] = views.alerts.facets;
    assert.equal(await page.locator(addRule.native).isVisible(), true);
    assert.equal(await page.locator(rules.native).count(), 1);
    assert.ok((await page.locator(rules.native).innerText()).includes("check"));
    await page.goto(`${base}/?case=restore&lang=${lang}`);
    for (const sel of views.restore.layout.native)
        assert.equal(await page.locator(sel).isVisible(), true, sel);
}

test("live snapshots distinguish visible workflow controls, real charts, unmeasured directions and review states", {skip: !process.env.PANEL_URL}, async () => {
    const base = allowedFixtureURL(process.env.PANEL_URL);
    const require = createRequire(import.meta.url);
    const {chromium} = require(process.env.NODRIX_PLAYWRIGHT_MODULE || "playwright");
    assert.ok(process.env.PANEL_REFERENCE, "Set PANEL_REFERENCE to the approved private file");
    const file = resolve(process.env.PANEL_REFERENCE);
    verifyReference(await readFile(file));
    const browser = await chromium.launch({headless:true});
    const context = await browser.newContext({serviceWorkers:"block"});
    const reference = pathToFileURL(file).href;
    await context.route("**/*", route => {
        const url = route.request().url();
        return route.request().method() === "GET" && (url.split(/[?#]/,1)[0] === reference || url.startsWith(base + "/"))
            ? route.continue() : route.abort();
    });
    try {
        const page = await context.newPage();
        const facets = views.overview.facets;
        const plot = facets.find(f => f.name === "traffic plot");
        const card = facets.find(f => f.name === "traffic card");
        const capacity = facets.find(f => f.name === "node status preview");
        for (const lang of ["en","fa"]) for (const width of [1440,390]) {
            await page.setViewportSize({width,height:900});
            const updates = views.updates.facets.slice(1);
            await page.goto(`${reference}?audit=${lang}-${width}#settings/1`);
            await prepareReference(page, "updates", lang);
            const expected = await snapshot(page, updates.map(f => f.reference));
            await page.goto(`${base}/?case=settings_updates&lang=${lang}`);
            const actual = await snapshot(page, updates.map(f => f.native));
            for (const item of compareFacets(updates, expected.facets, actual.facets))
                assert.equal(item.result, "present-on-both", `${lang} ${width} ${item.name}`);
            for (const f of updates) {
                await page.locator(f.native).evaluateAll(items => items.forEach(el => el.style.display = "none"));
                const hidden = await snapshot(page, [f.native]);
                assert.equal(compareFacets([f], expected.facets, hidden.facets)[0].result, "native-unrepresented");
            }
            for (const kind of ["monitoring_fleet","human_monitoring_fleet"]) {
                await page.goto(`${base}/?case=${kind}&lang=${lang}`);
                assert.equal(await page.locator("[data-fleet-scope]").count(), 0);
                const links = page.locator("[data-monitoring-row] td:first-child a");
                const targets = await links.evaluateAll(items => items.map(item => item.href));
                const urls = targets.map(href => new URL(href));
                const nodes = urls.map(u => u.searchParams.get("node")).sort();
                const expected = ["fixture-node","fixture-stale"];
                if (kind === "monitoring_fleet") expected.push("fixture-unknown");
                assert.deepEqual(nodes, expected);
                assert.ok(urls.every(u => u.pathname === (kind === "human_monitoring_fleet" ? "/human/monitoring" : "/monitoring")));
                assert.equal(urls.find(u => u.searchParams.get("node") === "fixture-stale").searchParams.get("resource"), "node:resources");
                const toggle = page.locator("[data-monitoring-row] [data-node-toggle]").first();
                await toggle.press("Enter");
                assert.equal(await toggle.getAttribute("aria-expanded"), "true");
                await toggle.press("Space");
                assert.equal(await toggle.getAttribute("aria-expanded"), "false");
                assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), true);
            }
            await page.goto(`${base}/?case=monitoring_engines&lang=${lang}`);
            const row = page.locator("[data-monitoring-instance]").first();
            const toggle = row.locator("[data-node-toggle]");
            const detail = page.locator("#" + await toggle.getAttribute("aria-controls"));
            assert.equal(await detail.isVisible(), false);
            const height = (await row.boundingBox()).height;
            await toggle.press("Enter");
            assert.equal(await detail.isVisible(), true);
            assert.ok(Math.abs((await detail.boundingBox()).width - (await row.boundingBox()).width) < 2);
            assert.ok(Math.abs((await row.boundingBox()).height - height) < 2);
            assert.deepEqual(await detail.locator(".instance-checks strong").evaluateAll(es => es.map(e => e.className)),
                ["check-unknown", "check-satisfied", "check-satisfied"]);
            const technical = detail.locator("details.technical-details");
            const raw = technical.locator("[data-runtime-components]");
            assert.equal(await raw.isVisible(), false);
            await technical.locator("summary").press("Enter");
            assert.equal(await raw.isVisible(), true);
            assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), true);
            await toggle.press("Space");
            assert.equal(await detail.isVisible(), false);
            await checkWorkflowFacets(page, base, reference, lang, width);
            const engine = "main select[name=engine]";
            await page.goto(`${base}/?case=${views.newOperation.case}&lang=${lang}`);
            assert.equal((await snapshot(page, [engine])).facets[engine].visible, true);
            assert.equal(await page.locator(views.newOperation.facets[0].native).isVisible(), true);
            await page.goto(`${base}/?case=operation_new&lang=${lang}`);
            assert.equal(await page.locator("#operation-preview").isVisible(), true);
            assert.equal(await page.locator(views.nativeActions.facets[0].native).count(), 0);
            assert.equal(await page.locator(engine).count(), 0);
            await page.goto(`${reference}?audit=${lang}-${width}#overview`);
            await prepareReference(page, "overview", lang);
            assert.equal(await page.locator(referenceDestinations).count(),11);
            assert.equal(await page.locator(referenceDestinations).first().getAttribute("aria-current"),"page");
            assert.deepEqual((await referenceKeys(page)).sort(), mappedRoutes().sort());
            const ref = await snapshot(page, [plot.reference, capacity.reference]);
            assert.equal(ref.facets[plot.reference].visible, true);
            assert.equal(ref.facets[capacity.reference].count, 1);
            await page.goto(`${reference}?audit=${lang}-${width}#tunnels`);
            await prepareReference(page, "newConnection", lang);
            const closed = "dialog details #ed-keepalive", summary = "dialog details.advanced summary";
            const hidden = await snapshot(page, [closed, summary]);
            assert.equal(hidden.facets[closed].visible, false);
            assert.equal(hidden.facets[closed].text, undefined);
            assert.equal(hidden.facets[summary].visible, true);
            await page.locator(summary).click();
            assert.equal((await snapshot(page, [closed])).facets[closed].visible, true);
            await page.goto(`${base}/?case=native_edit&lang=${lang}`);
            assert.equal(await page.locator(views.editTunnel.facets[0].native).isVisible(), true);
            for (const fixture of ["overview","overview_empty"]) {
                await page.goto(`${base}/?case=${fixture}&lang=${lang}`);
                const native = await snapshot(page, [plot.native, capacity.native]);
                assert.equal(native.facets[plot.native].visible, fixture === "overview");
                assert.equal(native.facets[capacity.native].visible, fixture === "overview");
                assert.equal(compareFacets([plot], ref.facets, native.facets)[0].result,
                    fixture === "overview" ? "present-on-both" : "native-unrepresented");
                if (fixture === "overview") {
                    await page.locator(plot.native).evaluate(svg => svg.style.display = "none");
                    const hidden = await snapshot(page, [card.native, plot.native]);
                    assert.equal(hidden.facets[card.native].visible, true);
                    assert.equal(hidden.facets[plot.native].visible, false);
                    assert.equal(compareFacets([plot], ref.facets, hidden.facets)[0].result, "native-unrepresented");
                }
            }
        }
    } finally {
        await context.close();
        await browser.close();
    }
});

test("only a loopback HTTP fixture origin is accepted", () => {
    assert.equal(allowedFixtureURL("http://127.0.0.1:1234"),"http://127.0.0.1:1234");
    assert.equal(allowedFixtureURL("http://[::1]:1234/"),"http://[::1]:1234");
    for (const url of ["https://example.com","http://192.0.2.1:1234","http://127.0.0.1:1234/cases",
        "http://user:pass@localhost:1234","file:///tmp/a"]) {
        assert.throws(() => allowedFixtureURL(url));
    }
});
