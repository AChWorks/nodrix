// Exercise only the scoped monitoring extension; the earlier qualified
// browser journeys remain independently reusable.
export async function validateHumanMonitoringBrowser(page, base) {
    page.setDefaultTimeout(8000);
    const errors=[];
    page.on("pageerror", error=>errors.push(String(error)));
    const assert=(ok,message)=>{if(!ok)throw Error(message);};
    const login=async (user,target=page)=>{
        await target.goto(base+"/login?lang=en");
        await target.locator('form[action="/login"] input[name=owner]').fill(user);
        await target.locator('form[action="/login"] input[name=password]').fill("fixture-human-password-only");
        await target.locator('form[action="/login"] button').click();
        await target.locator("main").waitFor();
        assert(new URL(target.url()).pathname!=="/login","fixture login failed");
    };
    const logout=async()=>{
        const account = page.locator("#navigation .owner-label");
        if (!await account.isVisible()) await page.locator("#nav-toggle").click();
        if (!await account.evaluate(el => el.open)) await account.locator("summary").click();
        await account.locator('form[action="/logout"] button').click();
        await page.waitForURL("**/login");
    };
    const plain = await page.context().browser().newPage({javaScriptEnabled:false,ignoreHTTPSErrors:true});
    plain.setDefaultTimeout(8000);
    try {
        await login("operator-associated-service",plain);
        for (const lang of ["en","fa"]) for (const view of ["services","connections"]) {
            await plain.goto(base+"/human/monitoring?lang="+lang);
            await plain.locator('main nav.tabs a[href="/human/monitoring?view='+view+'"]').click();
            const detail = plain.locator('main details:has(form input[name=id])').last();
            if (!await detail.evaluate(el=>el.open)) await detail.locator("summary").click();
            await detail.locator("input[name=id]").fill("fixture-monitor-association");
            await detail.locator("form button").click();
            assert(await plain.locator("html").getAttribute("lang")===lang, "Detail language lost");
            const selector = view==="services" ? "[data-service-monitoring-binding]" : "[data-connection-member]";
            assert(await plain.locator(selector).count()>0, "No-script detail unavailable "+view+" "+lang);
        }
    } finally { await plain.close(); }
    const monitor="/human/monitoring?node=fixture-monitor-a&resource=node%3Aresources";
    await login("operator-monitor");
    await page.goto(base+"/human/resources?lang=en");
    const link=page.locator('main a[href^="/human/diagnosis?"]').first();
    assert(await link.count()===1,"missing exact selection");
    const doctor=await link.getAttribute("href");
    await link.click();
    await page.waitForFunction(()=>!document.querySelector("main[aria-busy=true]"));
    assert((await page.locator("main").innerText()).includes("fixture-monitor-probe"),"Doctor retained evidence");
    const matrix=[];
    for(const lang of ["en","fa"])for(const theme of ["light","dark"]){
        await page.evaluate(t=>localStorage.setItem("nodrix-theme",t),theme);
        await page.emulateMedia({colorScheme:theme});
        for(const [width,height] of [[1440,900],[768,1024],[390,844]]){
            await page.setViewportSize({width,height});
            for(const path of [monitor,doctor]){
                const target=new URL(base+path);target.searchParams.set("lang",lang);
                const response=await page.goto(target.href);
                await page.locator("main").waitFor();
                await page.evaluate(async()=>{await document.fonts.ready;});
                const actual=await page.evaluate(()=>({dir:document.documentElement.dir,scroll:document.documentElement.scrollWidth,theme:document.documentElement.dataset.theme,font:document.fonts.check("14px Vazirmatn"),current:document.querySelectorAll('#navigation nav [aria-current="page"]').length}));
                assert(response.status()===200&&actual.scroll<=width+1&&actual.dir===(lang==="fa"?"rtl":"ltr")&&actual.theme===theme&&(lang!=="fa"||actual.font)&&actual.current===1,JSON.stringify({path,lang,theme,width,actual,status:response.status()}));
                assert(await page.locator('main form[method=post],main a[href^="/connectivity/"],main a[href^="/monitoring/"],main a[href^="/nodes/"]').count()===0,"Owner actions present");
                const body=await page.locator("main").innerText();
                assert(body.includes(path===monitor?"30.0%":"fixture-monitor-probe"),"missing evidence");
                assert(!body.includes("89.0%"),"foreign evidence");
                matrix.push({lang,theme,width,kind:path===monitor?"monitoring":"doctor",scroll:actual.scroll});
            }
        }
    }
    await page.goto(base+monitor+"&lang=en");
    // Select the actual continuation action. The analysis link can also
    // carry history_cursor to retain the selected observations page.
    const next=key=>page.getByRole("link",{name:key==="capacity_cursor"?"Older samples":"Older records",exact:true})
        .and(page.locator('main a[href*="'+key+'="]'));
    const goNext=async key=>{
        const link=next(key);
        assert(await link.count()===1,key+" continuation missing");
        const target=new URL(await link.getAttribute("href"),page.url());
        const cursor=target.searchParams.get(key);
        assert(cursor,key+" missing cursor");
        await link.click();
        await page.waitForURL(u=>u.searchParams.get(key)===cursor);
        await page.waitForFunction(()=>!document.querySelector("main[aria-busy=true]"));
        assert(await next(key).count()===0,key+" next page not terminal");
        return cursor;
    };
    const capacityCursor=await goNext("capacity_cursor");
    const historyCursor=await goNext("history_cursor");
    assert(new URL(page.url()).searchParams.get("capacity_cursor")===capacityCursor,"lost capacity page");
    const historySection=page.locator("main section.card").filter({
        has:page.getByRole("heading",{name:"Observation history",exact:true})
    });
    assert(await historySection.locator(".sample-history[open] tbody tr").count()===1,"history did not reach the final retained sample");
    const analysis=historySection.getByRole("link",{name:"Analyze counter intervals",exact:true});
    assert(await analysis.count()===1 &&
        new URL(await analysis.getAttribute("href"),page.url()).searchParams.get("history_cursor")===historyCursor,
        "analysis did not preserve the selected history page");
    await analysis.click();
    await page.locator("#monitoring-rates").waitFor();
    const analyzed=new URL(page.url()).searchParams;
    assert(analyzed.get("capacity_cursor")===capacityCursor && analyzed.get("history_cursor")===historyCursor,
        "analyzing intervals reset an independent page");
    await page.locator('a[lang=fa]').click();
    await page.locator('html[lang="fa"][dir="rtl"]').waitFor();
    assert(await page.locator("html").getAttribute("dir")==="rtl","locale readback failed");
    await page.goto(base+monitor+"&lang=en");
    assert((await page.locator("main").innerText()).includes("Partial evidence"),"partial read not identified");
    await logout();
    await login("operator-stream");
    const response=await page.goto(base+monitor+"&lang=en");
    await page.locator(".stream-list > summary").click();
    assert(response.status()===200&&(await page.locator("main").innerText()).includes("fixture-monitor-native-stream"),"independent stream read");
    assert(!(await page.locator("main").innerText()).includes("30.0%"),"stream grant implied capacity");
    assert(!await page.locator('main nav.tabs a:is([href$="?view=connections"],[href$="?view=services"])').count(),
        "stream grant implied catalog links");
    await logout();
    await login("operator-doctor-limited");
    const denied=await page.goto(base+doctor+"&lang=en");
    assert(denied.status()===403&&!(await page.locator("main").innerText()).includes("fixture-monitor-probe"),"unauthorized dependency rendered");
    await logout();
    await login("operator-monitor");
    await page.setViewportSize({width:1024,height:720});
    await page.goto(base+doctor+"&lang=fa");
    assert(errors.length===0,JSON.stringify(errors));
    return {exactDetailsWithoutScript:4,matrixCount:matrix.length,matrix,partialEvidence:true,independentPaging:true,localeReadback:true,contextualSelection:true,independentStream:true,deniedDependency:true,ownerActionsAbsent:true,errors};
}
