// Run only against the private NODRIX_LIFECYCLE_BROWSER fixture.
// Real signed owner HTTP actions; native effects are synthetic and the
// final browser-submitted start stays queued for independent DB readback.
export async function validateLifecycleBrowser(page, base) {
    const u = new URL(base);
    if (u.protocol !== "http:" || u.hostname !== "127.0.0.1" || !u.port ||
        u.pathname !== "/" || u.search || u.hash || u.username || u.password)
        throw Error("exact private loopback fixture URL required");
    const origin = u.origin;
    const connectivity = "/connectivity?node=fixture-node-b&engine=backhaul&q=web-lifecycle";
    const current = "/operations/web-life-inspect-final";
    const historical = "/operations/web-life-inspect-active";
    const detached = "/operations/web-life-inspect-detached";
    const failures = [];
    page.on("pageerror", error => failures.push(String(error)));
    page.setDefaultTimeout(5000);
    await page.goto(origin + "/login");
    await page.locator('input[name=owner]').fill("fixture-owner");
    await page.locator('input[name=password]').fill("synthetic-panel-test-password-only");
    await page.locator('form[action="/login"] button').click();
    await page.waitForURL(url => url.pathname !== "/login");

    const matrix = [];
    async function load(route, lang) {
        const url = new URL(route, origin);
        url.searchParams.set("lang", lang);
        const response = await page.goto(url.toString());
        if (response.status() !== 200) throw Error("fixture page unavailable: " + route);
        await page.locator("main").waitFor();
        await page.evaluate(() => document.fonts.ready);
    }
    async function layout(name, lang, theme, width) {
        const result = await page.evaluate(() => ({
            dir: document.documentElement.dir,
            theme: document.documentElement.dataset.theme,
            scroll: document.documentElement.scrollWidth,
            font: document.fonts.check("14px Vazirmatn"),
            main: !!document.querySelector("main h1")
        }));
        if (result.dir !== (lang === "fa" ? "rtl" : "ltr") ||
            result.theme !== theme || result.scroll > width + 1 ||
            !result.main || (lang === "fa" && !result.font))
            throw Error(JSON.stringify({name, lang, theme, width, result}));
        matrix.push({name, lang, theme, width, ...result});
    }
    async function preview(lang, action) {
        await load(current, lang);
        const form = page.locator('form[action="' + current + '/lifecycle-preview"]');
        const id = await form.locator('[name=id]').inputValue();
        await form.locator('select[name=action]').selectOption(action);
        await form.locator("button").click();
        const submit = page.locator('form[action="/operations/submit"]');
        await submit.waitFor();
        const prepared = JSON.parse(await submit.locator('[name=prepared]').inputValue());
        const signature = await submit.locator('[name=signature]').inputValue();
        if (prepared.id !== id || prepared.action !== action ||
            prepared.node !== "fixture-node-b" || prepared.resource.engine !== "backhaul" ||
            prepared.resource.instance !== "web-lifecycle" ||
            !prepared.instance_lifecycle?.revision || !prepared.instance_lifecycle?.native_identity ||
            !prepared.instance_lifecycle?.native_revision || !signature)
            throw Error("signed preview lost exact selected instance");
        const confirm = submit.locator('[name=confirm]');
        if (await confirm.isChecked() || !await confirm.evaluate(e => e.required))
            throw Error("explicit unchecked confirmation missing");
        return {id, submit, confirm};
    }
    for (const lang of ["en", "fa"]) for (const theme of ["light", "dark"]) {
        await page.evaluate(t => localStorage.setItem("nodrix-theme", t), theme);
        await page.emulateMedia({colorScheme: theme});
        for (const [width, height] of [[1440, 900], [768, 1024], [390, 844]]) {
            await page.setViewportSize({width, height});
            for (const [name, route] of [["inventory", connectivity], ["active-record", historical],
                ["stopped-record", current], ["detached-record", detached]]) {
                await load(route, lang);
                await layout(name, lang, theme, width);
                const body = await page.locator("main").innerText();
                const stopped = lang === "fa" ? "عمداً متوقف‌شده" : "Intentionally stopped";
                const removed = lang === "fa" ? "خارج از مدیریت" : "Detached from management";
                if ((name === "inventory" || name === "stopped-record") && !body.includes(stopped))
                    throw Error("intentional stop missing");
                if (name === "detached-record" && !body.includes(removed))
                    throw Error("detached management state missing");
                if (name !== "inventory") {
                    const opts = await page.locator('form[action$="/lifecycle-preview"] select[name=action] option')
                        .evaluateAll(es => es.map(e => e.value).filter(Boolean));
                    const expected = name === "detached-record" ? ["adopt"] : ["start", "stop", "restart", "detach"];
                    if (JSON.stringify(opts) !== JSON.stringify(expected)) throw Error("action selection differs: " + name);
                }
            }
            await preview(lang, "start");
            await layout("signed-preview", lang, theme, width);
        }
    }
    await page.setViewportSize({width:390,height:844});
    const canceled = await preview("fa", "start");
    // Exercise the same busy form handler as named confirmation actions.
    // Cancel both events locally, leaving the signed draft unsubmitted.
    await canceled.confirm.check();
    const captured = await canceled.submit.evaluate(form => {
        const button = form.querySelector("button.primary");
        button.name = "mode";
        button.value = "detach";
        const values = [];
        form.addEventListener("submit", event => {
            if (!event.defaultPrevented) values.push(new FormData(form, event.submitter).get("mode"));
            event.preventDefault();
        });
        form.requestSubmit(button);
        form.requestSubmit(button);
        return values;
    });
    if (captured.length !== 1 || captured[0] !== "detach")
        throw Error("busy form lost the selected mode or accepted a duplicate");
    await load(current, "en"); // no submit; server will verify absent job
    const selected = await preview("en", "start");
    await selected.confirm.check();
    await selected.submit.locator("button").click();
    await page.waitForURL(url => url.pathname === "/operations/" + selected.id);
    if (failures.length) throw Error(JSON.stringify(failures));
    return {matrix, canceled: canceled.id, submitted: selected.id, errors: failures};
}
