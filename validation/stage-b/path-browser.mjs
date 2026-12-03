// Run against the disposable operational-workspace.sh fixture
// (NODRIX_OPS_BROWSER=1), whose two logical nodes share loopback.
export async function validatePathBrowser(page, base) {
    const path = "/connectivity/path-qualification";
    const native = path + "/fixture-native-path-browser";
    const matrix = [];
    page.setDefaultTimeout(5000);
    await page.goto(base + "/login");
    await page.locator('input[name=owner]').fill("fixture-owner");
    await page.locator('input[name=password]').fill("synthetic-panel-test-password-only");
    await page.locator('form[action="/login"] button').click();
    await page.waitForURL(u => !u.pathname.endsWith("/login"));
    await page.goto(base + path + "?lang=en");
    const links = await page.locator('main table a[href^="' + path + '/"]').evaluateAll(els => els.map(e => e.getAttribute("href")));
    const canceled = links.find(x => x !== native);
    if (!canceled || !links.includes(native)) throw Error("missing completed or canceled fixture run");
    for (const lang of ["en","fa"]) for (const theme of ["light","dark"]) {
        await page.evaluate(t => localStorage.setItem("nodrix-theme",t),theme);
        await page.emulateMedia({colorScheme:theme});
        for (const [width,height] of [[1440,900],[768,1024],[390,844]]) {
            await page.setViewportSize({width,height});
            for (const [name,route] of [["list",path],["new",path+"/new?node=fixture-node-a"],["native",native],["compare",native+"?compare="+encodeURIComponent(canceled.split("/").pop())]]) {
                const u = new URL(route,base);
                u.searchParams.set("lang",lang);
                const response = await page.goto(u.toString());
                await page.locator("main").waitFor();
                await page.evaluate(()=>document.fonts.ready);
                const actual = await page.evaluate(()=>({
                    dir:document.documentElement.dir, scroll:document.documentElement.scrollWidth,
                    heading:document.querySelector("h1")?.textContent,
                    theme:document.documentElement.dataset.theme,
                    font:document.fonts.check("14px Vazirmatn"),
                    result:[...document.querySelectorAll("main .capacity-reading strong")].map(e=>e.textContent.trim()).filter(s=>/^[0-9.]+ bit\/s$/.test(s))
                }));
                if (response.status()!==200 || actual.scroll>width+1 || actual.dir!==(lang==="fa"?"rtl":"ltr") || actual.theme!==theme || (lang==="fa"&&!actual.font) || !actual.heading ||
                    ((name==="native"||name==="compare") && (actual.result.length!==2||actual.result.some(s=>parseFloat(s)<=0)))) {
                    throw Error(JSON.stringify({name,lang,theme,width,status:response.status(),actual}));
                }
                matrix.push({name,lang,theme,width,status:response.status(),actual});
            }
        }
    }
    await page.setViewportSize({width:390,height:844});
    await page.goto(base+path+"/new?node=fixture-node-a&lang=fa");
    const field = n => page.locator('main [name="'+n+'"]');
    const fill = (n,v) => field(n).fill(v);
    await fill("node_b","fixture-node-b");
    await fill("plan_id","browser-real-flow");
    await field("mode").selectOption("forward");
    await field("f_protocol").selectOption("udp");
    await fill("f_sender_address","127.0.0.1");
    await fill("f_receiver_address","127.0.0.2");
    await fill("f_sender_interface","lo");
    await fill("f_receiver_interface","lo");
    await fill("f_port","5201");
    await fill("f_duration","1");
    await fill("f_payload","1000");
    const id = await field("run_id").inputValue();
    await page.locator('form[action="'+path+'/preview"] button').click();
    await page.locator('form[action="'+path+'/submit"]').waitFor();
    const prepared = JSON.parse(await field("prepared").inputValue());
    if (!prepared || !JSON.stringify(prepared).includes("browser-real-flow")) throw Error("preview intent missing");
    await field("confirm").check();
    await page.locator('form[action="'+path+'/submit"] button').click();
    await page.waitForURL(u=>u.pathname===path+"/"+id);
    await page.locator('form[action="'+path+'/'+id+'/cancel"] button').click();
    await page.waitForURL(u=>u.pathname===path+"/"+id);
    await page.locator('form[action="'+path+'/'+id+'/cancel"]').waitFor({state:"detached"});
    await page.goto(base+path+"?node=fixture-node-a&q=browser-real-flow&lang=en");
    if (!(await page.locator("main").innerText()).includes(id)) throw Error("filtered run missing");
    await page.goto(base+native+"?lang=fa");
    return {matrix, createdRun:id, canceled:true, filter:true, nativeResults:true};
}
