// Shared presentation regression. Uses actual embedded assets and synthetic
// views only; never submits forms or calls the Controller.
export async function validatePanelPresentationBrowser(page, base, selection = {}) {
    const cases = await (await page.request.get(base + "/cases")).json();
    const errors = [];
    const failures = [];
    let views = 0;
    page.on("pageerror", error => errors.push(String(error)));
    const chosen = cases.filter((_, i) => i % (selection.parts || 1) === (selection.part || 0));
    const url = (name, lang) => base + "?case=" + encodeURIComponent(name) + "&lang=" + lang;
    for (const name of chosen) for (const lang of ["en", "fa"]) {
        await page.setViewportSize({width: 1440, height: 900});
        const response = await page.goto(url(name, lang), {waitUntil: "load"});
        if (!response.ok()) { failures.push({name, lang, status: response.status()}); continue; }
        await page.evaluate(() => document.fonts.ready);
        for (const theme of ["light", "dark"]) {
            await page.evaluate(t => document.documentElement.dataset.theme = t, theme);
            for (const width of [320, 390, 800, 1440]) {
                await page.setViewportSize({width, height: 900});
                const actual = await page.evaluate(() => {
                    const visible = el => {
                        const r = el.getBoundingClientRect(), s = getComputedStyle(el);
                        return r.width > 0 && r.height > 0 && s.visibility !== "hidden";
                    };
                    const unnamed = [...document.querySelectorAll("input:not([type=hidden]),select,textarea,button,a[href]")]
                        .filter(visible).filter(el => !(
                            el.getAttribute("aria-label")?.trim() ||
                            el.getAttribute("aria-labelledby")?.split(/\s+/).some(id => document.getElementById(id)?.textContent.trim()) ||
                            [...(el.labels || [])].some(l => l.textContent.trim()) ||
                            (["BUTTON","A"].includes(el.tagName) && el.textContent.trim()) || el.title ||
                            (["button","submit","reset"].includes(el.type) && el.value)
                        )).map(el => el.tagName + ":" + (el.name || el.id || ""));
                    return {scroll: document.documentElement.scrollWidth,
                        dir: document.documentElement.dir, lang: document.documentElement.lang,
                        theme: document.documentElement.dataset.theme, title: document.title,
                        font: document.fonts.check("14px Vazirmatn"),
                        headings: [...document.querySelectorAll("main h1")].filter(visible).length,
                        unnamed};
                });
                views++;
                if (actual.scroll > width + 1 || actual.dir !== (lang === "fa" ? "rtl" : "ltr") ||
                    actual.lang !== lang || actual.theme !== theme || actual.headings !== 1 ||
                    actual.unnamed.length || (lang === "fa" && !actual.font))
                    failures.push({name,lang,theme,width,actual});
            }
        }
        for (const nav of [page.locator("aside nav a").first(), page.locator("main nav.tabs a").first()]) {
            if (await nav.isVisible()) {
                await nav.hover();
                if (await nav.evaluate(el => getComputedStyle(el).textDecorationLine.includes("underline")))
                    failures.push({name,lang,issue:"navigation hover underline"});
            }
        }
    }
    // Exercise the shared navigation and disclosure controls in both languages.
    if (!selection.part) for (const lang of ["en","fa"]) {
        await page.setViewportSize({width:390,height:844});
        await page.goto(url("connection_new",lang));
        const field = page.locator("label:has(input:not([type=hidden]):not([type=checkbox]))").first();
        if (await field.count()) {
            const weights = await field.evaluate(el => [Number(getComputedStyle(el).fontWeight),Number(getComputedStyle(el.querySelector("input")).fontWeight)]);
            if (weights[1] >= weights[0]) failures.push({lang,issue:"label/value hierarchy",weights});
        }
        await page.goto(url("backup",lang));
        const theme = page.locator("#theme");
        const before = await page.locator("html").getAttribute("data-theme");
        await theme.click();
        const after = await page.locator("html").getAttribute("data-theme");
        await page.reload();
        if (!after || before === after || await page.locator("html").getAttribute("data-theme") !== after)
            failures.push({lang,issue:"theme selection not retained"});
        const nav = page.locator("#nav-toggle");
        await nav.focus();
        await nav.press("Enter");
        if (await nav.getAttribute("aria-expanded") !== "true" || !await page.locator("#navigation a").first().isVisible())
            failures.push({lang,issue:"keyboard navigation opening"});
        await nav.press("Enter");
        if (await nav.getAttribute("aria-expanded") !== "false")
            failures.push({lang,issue:"keyboard navigation closing"});
        const heading = await page.locator("main h2").first().innerText();
        const details = page.locator("main details.technical-details").first();
        if (/^[a-f0-9]{32,}$/i.test(heading.trim()) || await details.getAttribute("open") !== null)
            failures.push({lang,issue:"technical identifier in primary heading"});
        await details.locator("summary").click();
        if (!await details.locator("dd").first().isVisible() || !await details.textContent().then(s => s.includes("a".repeat(32))))
            failures.push({lang,issue:"retained backup identifier unavailable"});
        await page.goto(url("plan",lang));
        const apply = page.locator("form[action$='/apply']");
        if (await apply.count() !== 1 || await apply.locator("input[name=confirm][required]").count() !== 1)
            failures.push({lang,issue:"restore confirmation lost"});
        // Technical evidence rows must remain present and disclosed on demand,
        // rather than pushing the action beneath all expanded tables.
        const tables = page.locator("main details:has(table)");
        if (!await tables.count() || await tables.first().getAttribute("open") !== null)
            failures.push({lang,issue:"restore evidence missing or expanded by default"});
        else {
            await tables.first().locator("summary").first().click();
            if (!await tables.first().locator("table").isVisible())
                failures.push({lang,issue:"restore evidence cannot be disclosed"});
        }
    }
    if (failures.length || errors.length)
        throw Error(JSON.stringify({views, cases:chosen.length, failures:failures.slice(0,30), failureCount:failures.length, errors}));
    return {views,cases:chosen.length,errors:0,failures:0};
}
