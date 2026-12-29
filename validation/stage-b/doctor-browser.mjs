// Execute this function in the existing managed Playwright browser against
// the private operational-workspace.sh fixture (NODRIX_OPS_BROWSER=1).
// The credential literals belong only to that synthetic fixture.
// Retain the complete returned matrix and representative screenshot bytes
// with the tested HEAD/TREE, not merely a browser request ID or image hash.
export async function validateDoctorBrowser(page, base) {
    page.setDefaultTimeout(5000);
    await page.goto(base + "/login");
    await page.locator('input[name=owner]').fill("fixture-owner");
    await page.locator('input[name=password]').fill("synthetic-panel-test-password-only");
    await page.locator('form[action="/login"] button').click();
    await page.waitForURL(u => !u.pathname.endsWith("/login"));
    await page.goto(base + "/connectivity?node=fixture-node-a&lang=en");
    const doctor = await page.locator('a[href^="/connectivity/diagnosis"]').first().getAttribute("href");
    const detail = "/monitoring/reachability/fixture-node-a/fixture-ir-foreign";
    const matrix = [];
    for (const lang of ["en", "fa"]) for (const theme of ["light", "dark"]) {
        await page.evaluate(t => localStorage.setItem("nodrix-theme", t), theme);
        await page.emulateMedia({colorScheme:theme});
        for (const [width,height] of [[1440,900],[768,1024],[390,844]]) {
            await page.setViewportSize({width,height});
            for (const route of ["/monitoring/reachability",detail,doctor]) {
                const u = new URL(route, base); u.searchParams.set("lang", lang);
                const response = await page.goto(u.toString());
                await page.locator("main").waitFor();
                await page.evaluate(() => document.fonts.ready);
                const actual = await page.evaluate(() => ({
                    dir:document.documentElement.dir,
                    scroll:document.documentElement.scrollWidth,
                    heading:document.querySelector("h1")?.textContent,
                    theme:document.documentElement.dataset.theme,
                    font:document.fonts.check("14px Vazirmatn")
                }));
                if (response.status() !== 200 || actual.scroll > width+1 ||
                    actual.dir !== (lang==="fa"?"rtl":"ltr") || actual.theme !== theme ||
                    (lang==="fa" && !actual.font) || !actual.heading)
                    throw Error(JSON.stringify({route,lang,theme,width,status:response.status(),actual}));
                if (route === doctor) {
                    const count = await page.locator("[data-doctor-count]").innerText();
                    if (Number(count) !== await page.locator("[data-doctor-finding]").count())
                        throw Error("Doctor finding count mismatch");
                    const valid = await page.locator("[data-doctor-finding]").evaluateAll(rows =>
                        rows.every(row => {
                            const links = row.querySelectorAll("a");
                            return links.length === 1 && links[0].hash &&
                                document.querySelectorAll(links[0].hash).length === 1;
                        }));
                    if (!valid) throw Error("Missing or ambiguous Doctor evidence");
                    const inspect = page.locator("[data-doctor-finding] a").first();
                    const target = await inspect.getAttribute("href");
                    await inspect.click();
                    await page.locator(target + ":focus").waitFor();
                    if (await page.locator(target).evaluate(el => getComputedStyle(el).outlineStyle === "none"))
                        throw Error("Doctor evidence focus is not visible");
                }
                matrix.push({lang,theme,width,height,route:route.split("?")[0],status:response.status(),actual});
            }
        }
    }
    await page.goto(base + "/monitoring/reachability?lang=fa");
    await page.locator('details.mt-advanced > summary').click();
    await page.locator('input[name=source_group]').fill("fixture-region-b");
    await page.locator('form[action="/monitoring/reachability"] button[type=submit]').click();
    await page.waitForURL(u=>u.searchParams.get("source_group")==="fixture-region-b");
    await page.locator("main").getByText("fixture-foreign-ir",{exact:true}).waitFor();
    const filtered = await page.locator("main").innerText();
    if (!filtered.includes("fixture-foreign-ir") || filtered.includes("fixture-ir-foreign"))
        throw Error("filter mismatch");
    await page.goto(base+detail+"?lang=en&receipt_age=1ns");
    const stale = await page.locator("main").innerText();
    if (!stale.includes("Freshness unconfirmed") || !stale.includes("Stale"))
        throw Error("missing stale qualification");
    await page.goto(base+doctor+"&lang=fa");
    return {matrix,filter:true,staleView:true,doctor,fixture:base};
}
