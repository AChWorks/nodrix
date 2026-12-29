import {validateConnectionKeyboardBrowser} from "./connection-keyboard-browser.mjs";
// Disposable TestNativeOperationalWorkspace only. No native confirmation.
export async function validateConnectionDraftBrowser(page, base) {
    const origin = new URL(base);
    if (origin.hostname !== "127.0.0.1" || origin.protocol !== "http:") throw Error("private loopback fixture required");
    const errors = [];
    page.on("pageerror", e => errors.push(String(e)));
    page.setDefaultTimeout(8000);
    const check = (ok, msg) => { if (!ok) throw Error(msg); };
    await page.goto(base + "/login?lang=en");
    const login = page.locator('form[action="/login"]');
    await login.locator('input[name=owner]').fill("fixture-owner");
    await login.locator('input[name=password]').fill("synthetic-panel-test-password-only");
    await login.locator("button").click();
    const path = "/connectivity/connections";
    await validateConnectionKeyboardBrowser(page, base, path, ["fixture-planning-a", "fixture-planning-b"]);
    const query = "?workflow_id=browser-planning&node_a=fixture-planning-a&node_b=fixture-planning-b&connectivity=new&mode=gre&transfer=backhaul%3Atcp";
    const form = page.locator("[data-connection-selection]");
    const field = name => form.locator('[name="' + name + '"]');
    const setNode = async (name, id) => {
        const picker = form.locator("[data-single-node-picker]").filter({has:page.locator('input[name="'+name+'"]')});
        await picker.locator("[data-node-search]").click();
        await picker.locator("[data-node-search]").fill(id);
        await picker.locator("[data-node-manual]").click();
    };
    const composition = form.locator("[data-connection-composition]");
    const checkSettings = async () => {
        const target = form.locator("#connection-settings");
        check(await target.evaluate(el => {
            const box = el.getBoundingClientRect();
            return document.activeElement === el && box.top >= 0 && box.bottom <= innerHeight;
        }), "configured settings are outside the viewport or lack focus");
        check(await form.locator(".connection-config-settings [name=name]").count() === 1, "name missing from settings");
    };
    let matrixCount = 0;
    for (const lang of ["en", "fa"]) {
        await page.goto(base + path + "/new" + query + "&lang=" + lang);
        await checkSettings();
        for (const theme of ["light", "dark"]) {
            await page.evaluate(t => {localStorage.setItem("nodrix-theme", t);document.documentElement.dataset.theme=t;}, theme);
            for (const width of [320, 390, 800, 1440]) {
                await page.setViewportSize({width, height: 900});
                await page.evaluate(async()=>{await document.fonts.ready;});
                const actual = await page.evaluate(()=>({dir:document.documentElement.dir,scroll:document.documentElement.scrollWidth,theme:document.documentElement.dataset.theme,font:document.fonts.check("14px Vazirmatn")}));
                check(actual.scroll<=width+1 && actual.dir===(lang==="fa"?"rtl":"ltr") && actual.theme===theme && (lang!=="fa"||actual.font), JSON.stringify({lang,theme,width,actual}));
                check(await composition.isVisible(), "composition absent");
                check(await form.count()===1 && await field("node_b").count()===1, "duplicated selection");
                matrixCount++;
            }
        }
    }
    await page.goto(base + path + "/new" + query + "&lang=en");
    check(await field("underlay_b").inputValue()==="192.0.2.62", "fixture B address missing");
    check(await form.locator('[data-connection-origin="underlay_b"]').innerText()===await form.locator('[data-connection-origin="underlay_b"]').getAttribute("data-automatic"), "automatic origin missing");
    await field("server_side").selectOption("b");
    const endpoint=(await field("prefix_b").inputValue()).split("/")[0]+":"+(await field("control_port").inputValue());
    check(await form.locator('[data-connection-effective="bind"]').innerText()===endpoint, "effective bind not updated");
    check(await form.locator('[data-connection-effective="dial"]').innerText()===endpoint, "effective dial not updated");
    check(await form.locator('[data-connection-role="b"]').innerText()===await composition.getAttribute("data-role-server"), "role not updated");
    await field("name").fill("Browser preserved draft");
    await field("underlay_a").fill("192.0.2.199");
    await field("control_port").fill("19943");
    await field("gre_key").fill("0");
    await setNode("node_b","fixture-planning-c");
    check(!await form.locator("[data-connection-configuration]").isVisible(), "stale configuration displayed");
    await setNode("node_b","fixture-planning-b");
    check(await composition.isVisible() && await field("underlay_a").inputValue()==="192.0.2.199", "undo lost input");
    await setNode("node_b","fixture-planning-c");
    const apply=form.locator('button[formaction$="/suggest"]').first();
    await Promise.all([page.waitForURL("**/connections/suggest*"),apply.click()]);
    await checkSettings();
    check(await field("underlay_b").inputValue()==="192.0.2.63", "changed B suggestion not rebuilt");
    check(await field("underlay_a").inputValue()==="192.0.2.199" && await field("name").inputValue()==="Browser preserved draft" && await field("control_port").inputValue()==="19943" && await field("gre_key").inputValue()==="0", "manual settings lost");
    check(await field("server_side").inputValue()==="b", "server side lost");
    check(await page.locator('input[name=prepared]').count()===0, "refresh created review");
    check(await composition.isVisible(), "reconfigured composition absent");
    check(errors.length===0, JSON.stringify(errors));
    return {matrixCount, liveRoles:true, effectiveEndpoints:true, reconfigured:true, manualPreserved:true, zeroPreserved:true, noReview:true, errors};
}
