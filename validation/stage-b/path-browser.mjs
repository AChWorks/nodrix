// Run against the disposable operational-workspace.sh fixture
// (NODRIX_OPS_BROWSER=1), whose two logical nodes share loopback.
export async function validatePathBrowser(page, base, capture = async () => {}) {
    const path = "/connectivity/path-qualification";
    const native = path + "/fixture-native-path-browser";
    const service = path + "/fixture-service-path-browser";
    const matrix = [];
    page.setDefaultTimeout(5000);
    await page.goto(base + "/login");
    await page.locator('input[name=owner]').fill("fixture-owner");
    await page.locator('input[name=password]').fill("synthetic-panel-test-password-only");
    await page.locator('form[action="/login"] button').click();
    await page.waitForURL(u => !u.pathname.endsWith("/login"));
    await page.goto(base + path + "?lang=en");
    const links = await page.locator('main table a[href^="' + path + '/"]').evaluateAll(els => els.map(e => e.getAttribute("href")));
    const canceled = links.find(x => x !== native && x !== service);
    if (!canceled || !links.includes(native) || !links.includes(service)) throw Error("missing completed or canceled fixture run");
    for (const lang of ["en","fa"]) for (const theme of ["light","dark"]) {
        await page.evaluate(t => localStorage.setItem("nodrix-theme",t),theme);
        await page.emulateMedia({colorScheme:theme});
        for (const [width,height] of [[1440,900],[768,1024],[390,844]]) {
            await page.setViewportSize({width,height});
            for (const [name,route] of [["list",path],["new",path+"/new?node=fixture-node-a"],["native",native],["service",service],["compare",native+"?compare="+encodeURIComponent(canceled.split("/").pop())]]) {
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
                    result:[...document.querySelectorAll("main .capacity-reading strong")].map(e=>e.textContent.trim()).filter(s=>/^\d+(?:\.\d+)?(?:e[+-]?\d+)? [kMGT]?bit\/s$/.test(s))
                }));
                if (response.status()!==200 || actual.scroll>width+1 || actual.dir!==(lang==="fa"?"rtl":"ltr") || actual.theme!==theme || (lang==="fa"&&!actual.font) || !actual.heading ||
                    ((name==="native"||name==="compare"||name==="service") && (actual.result.length!==(name==="service"?1:2)||actual.result.some(s=>parseFloat(s)<=0)))) {
                    throw Error(JSON.stringify({name,lang,theme,width,status:response.status(),actual}));
                }
                matrix.push({name,lang,theme,width,status:response.status(),actual});
                if ((name==="native" || name==="list" || name==="service") && (width===1440 || width===390)) {
                    await capture(page,`${name}-${lang}-${theme}-${width}`);
                }
            }
        }
    }
    await page.setViewportSize({width:390,height:844});
    async function preview(plan, translated = false) {
        await page.goto(base+path+"/new?node=fixture-node-a&lang=fa");
        const field = n => page.locator('main [name="'+n+'"]');
        const fill = (n,v) => field(n).fill(v);
        const picker = page.locator("[data-single-node-picker]").filter({has:page.locator('input[name=node_b]')});
        await picker.locator("[data-node-search]").click();
        await picker.locator('[data-node-choice="fixture-node-b"]').click();
        await field("plan_id").locator("xpath=ancestor::details[1]/summary").click();
        await fill("plan_id",plan);
        await field("mode").selectOption("forward");
        await field("f_protocol").selectOption(translated?"tcp":"udp");
        await fill("f_sender_address","127.0.0.1");
        await fill("f_receiver_address","127.0.0.2");
        await field("f_sender_interface").locator("xpath=ancestor::details[1]/summary").click();
        await fill("f_sender_interface","lo");
        await fill("f_receiver_interface","lo");
        await fill("f_port","5201");
        await fill("f_duration","1");
        await fill("f_payload","1000");
        if (translated) {
            await field("f_service_entry").locator("xpath=ancestor::details[1]/summary").click();
            await fill("f_service_entry","127.0.0.3:55211");
            await field("f_connector_role").selectOption("receiver");
        }
        const id = await field("run_id").inputValue();
        await page.locator('form[action="'+path+'/preview"] button.primary').click();
        const manual=page.locator('form[action="'+path+'/submit"]');
        await manual.waitFor();
        const prepared=JSON.parse(await manual.locator('[name="prepared"]').inputValue());
        if (!JSON.stringify(prepared).includes(plan)) throw Error("preview intent missing");
        if (translated) {
            const d=prepared.intent.directions[0];
            if (d.service?.entry!=="127.0.0.3:55211" || d.service?.connector_role!=="receiver" || d.port!==5201)
                throw Error("translated service review identity missing");
            if (!(await page.locator("main").innerText()).includes("127.0.0.1:5201")) throw Error("listener endpoint missing from review");
        }
        return {id,manual};
    }
    const {id,manual}=await preview("browser-real-flow");
    await manual.locator('[name="confirm"]').check();
    await manual.locator("button").click();
    await page.waitForURL(u=>u.pathname===path+"/"+id);
    await page.locator('form[action="'+path+'/'+id+'/cancel"] button').click();
    await page.waitForURL(u=>u.pathname===path+"/"+id);
    await page.locator('form[action="'+path+'/'+id+'/cancel"]').waitFor({state:"detached"});
    await page.goto(base+path+"?node=fixture-node-a&q=browser-real-flow&lang=en");
    if (!(await page.locator("main").innerText()).includes(id)) throw Error("filtered run missing");

    const translated=await preview("browser-translated-flow",true);
    await capture(page,"service-preview-fa-mobile");
    await translated.manual.locator('[name="confirm"]').check();
    await translated.manual.locator("button").click();
    await page.waitForURL(u=>u.pathname===path+"/"+translated.id);
    const reviewText=await page.locator("main").innerText();
    if (!reviewText.includes("127.0.0.3:55211") || !reviewText.includes("127.0.0.1:5201")) throw Error("retained service scope missing");
    const stopService=page.locator('form[action="'+path+'/'+translated.id+'/cancel"]');
    await stopService.locator("button").click();
    await stopService.waitFor({state:"detached"});

    // Schedule from a different exact reviewed draft, initially paused.
    // These are synthetic disposable owner records, not a production policy.
    const plan="browser-scheduled-flow";
    const schedulePreview=await preview(plan);
    const scheduleId="schedule-"+schedulePreview.id;
    const create=page.locator('form[action="'+path+'/schedules"]');
    await create.locator("xpath=ancestor::details[1]/summary").click();
    await create.locator('[name="schedule_interval"]').fill("1h");
    await create.locator('[name="schedule_max_bytes"]').fill("125000");
    await create.locator('[name="schedule_total_bytes"]').fill("125000");
    if (await create.locator('[name="schedule_activate"]').isChecked()) throw Error("schedule active by default");
    await capture(page,"schedule-preview-fa-mobile");
    await create.locator("button").click();
    await page.waitForURL(u=>u.pathname===path);
    const editAction=path+"/schedules/"+scheduleId+"/edit";
    const filtered=base+path+"?q="+encodeURIComponent(plan)+"&lang=en";
    async function editForm() {
        await page.goto(filtered);
        const edit=page.locator('form[action="'+editAction+'"]');
        await edit.locator("xpath=ancestor::details[1]/summary").click();
        return edit;
    }
    let edit=await editForm();
    if (await edit.locator('[name="schedule_activate"]').isChecked()) throw Error("paused save not preserved");
    await edit.locator('[name="schedule_activate"]').check();
    await edit.locator("button").click();
    await page.waitForURL(u=>u.pathname===path);
    // Reload the server's actual status until the generation worker admits.
    let scheduledRun="";
    for (let i=0;i<20;i++) {
        edit=await editForm();
        const link=edit.locator("xpath=ancestor::details[1]").locator('a[href^="'+path+'/scheduled-"]');
        if (await link.count()===1) {
            scheduledRun=(await link.getAttribute("href")).split("/").pop();
            break;
        }
        await new Promise(resolve=>setTimeout(resolve,200));
    }
    if (!scheduledRun) throw Error("activated schedule did not expose an admitted run");
    await capture(page,"schedule-active-en-mobile");
    await edit.locator('[name="schedule_activate"]').uncheck();
    await edit.locator("button").click();
    await page.waitForURL(u=>u.pathname===path);
    edit=await editForm();
    if (await edit.locator('[name="schedule_activate"]').isChecked()) throw Error("pause not preserved");
    if (!(await edit.locator("xpath=ancestor::details[1]").innerText()).includes(scheduledRun)) throw Error("pause lost history");
    await page.goto(base+path+"/"+scheduledRun);
    await page.locator('form[action="'+path+'/'+scheduledRun+'/cancel"] button').click();
    await page.waitForURL(u=>u.pathname===path+"/"+scheduledRun);
    await page.locator('form[action="'+path+'/'+scheduledRun+'/cancel"]').waitFor({state:"detached"});

    await page.goto(base+native+"?lang=fa");
    const nativeContext=page.locator("main details").filter({hasText:"اجرای بومی و MTU محلی"}).first();
    await nativeContext.locator("summary").click();
    if (!(await nativeContext.innerText()).includes("iperf3")) throw Error("native provenance missing");
    await capture(page,"native-context-fa-mobile");
    return {matrix,createdRun:id,canceled:true,filter:true,nativeResults:true,
            scheduleId,scheduledRun,schedulePaused:true,scheduleCanceled:true,nativeContext:true,
            serviceResults:true,serviceCreatedRun:translated.id,serviceCanceled:true};
}

// Optional human-run entrypoint. It uses only the already-created private
// fixture's printed loopback URL and exact marker; no installed service,
// external navigation, production login, or change to browser policy.
async function runLocalFixture() {
    const {mkdir,writeFile,stat}=await import("node:fs/promises");
    const {resolve,dirname}=await import("node:path");
    const {createRequire}=await import("node:module");
    const [base,marker,output]=process.argv.slice(2);
    if (!base||!marker||!output) {
        console.error("Usage: node validation/stage-b/path-browser.mjs http://127.0.0.1:PORT /tmp/nodrix-ops-XXXXXXXX/browser-done ARTIFACT_DIR");
        process.exitCode=2;
        return;
    }
    const u=new URL(base);
    if (u.protocol!=="http:"||u.hostname!=="127.0.0.1"||!u.port||u.pathname!=="/"||u.search||u.hash||u.username||u.password||
        !/^\/tmp\/nodrix-ops-[A-Za-z0-9]+\/browser-done$/.test(marker)) throw Error("exact private fixture URL and marker required");
    if (!(await stat(dirname(marker))).isDirectory()) throw Error("fixture directory unavailable");
    const dir=resolve(output);
    let browser;
    try {
        await mkdir(dir,{mode:0o700});
        const req=createRequire(import.meta.url);
        const selected=process.env.NODRIX_PLAYWRIGHT_MODULE||"playwright";
        const {chromium}=req(selected);
        browser=await chromium.launch({headless:true});
        const page=await browser.newPage();
        const result=await validatePathBrowser(page,u.origin,async (p,name)=>{
            await p.screenshot({path:resolve(dir,name+".png"),fullPage:true});
        });
        await writeFile(resolve(dir,"result.json"),JSON.stringify(result,null,2)+"\n",{mode:0o600,flag:"wx"});
        console.log("PATH_BROWSER_PASS",dir);
    } catch(err) {
        console.error("PATH_BROWSER_FAILED",err.message);
        process.exitCode=1;
    } finally {
        try { if (browser) await browser.close(); }
        finally { await writeFile(marker,"done\n",{mode:0o600,flag:"wx"}); }
    }
}

if (typeof process!=="undefined"&&process.argv[1]) {
    const {pathToFileURL}=await import("node:url");
    if (pathToFileURL(process.argv[1]).href===import.meta.url) {
        await runLocalFixture();
    }
}
