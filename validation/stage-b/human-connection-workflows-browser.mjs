// Disposable private TestNativeHumanPanel fixture only. No native Jobs.
export async function validateHumanConnectionWorkflowsBrowser(page, base) {
    page.setDefaultTimeout(8000);
    const errors=[];
    page.on("pageerror", e=>errors.push(String(e)));
    const check=(ok, msg)=>{if(!ok)throw Error(msg);};
    const path="/human/connections";
    await page.goto(base+"/login?lang=en");
    await page.locator('form[action="/login"] input[name=owner]').fill("operator-connection-browser");
    await page.locator('form[action="/login"] input[name=password]').fill("fixture-human-password-only");
    await page.locator('form[action="/login"] button').click();
    const query="?workflow_id=browser-human-connection&node_a=fixture-node-a&node_b=fixture-node-b&connectivity=direct&transfer=none";
    let matrixCount=0;
    for(const lang of ["en","fa"])for(const theme of ["light","dark"])for(const [width,height] of [[1440,900],[768,1024],[390,844]]){
        await page.setViewportSize({width,height});
        await page.goto(base+path+"/new"+query+"&lang="+lang);
        await page.evaluate(t=>localStorage.setItem("nodrix-theme",t),theme);
        await page.emulateMedia({colorScheme:theme});
        const res=await page.reload();
        await page.evaluate(async()=>{await document.fonts.ready;});
        const actual=await page.evaluate(()=>({dir:document.documentElement.dir,scroll:document.documentElement.scrollWidth,theme:document.documentElement.dataset.theme,font:document.fonts.check("14px Vazirmatn")}));
        check(res.status()===200&&actual.scroll<=width+1&&actual.dir===(lang==="fa"?"rtl":"ltr")&&actual.theme===theme&&(lang!=="fa"||actual.font),JSON.stringify({lang,theme,width,actual}));
        check(await page.locator('main form[action="/human/connections/preview"]').count()===1,"shared scoped form missing");
        check(await page.locator('main form[action^="/connectivity/"]').count()===0,"Owner form exposed");
        matrixCount++;
    }
    await page.goto(base+path+"/new"+query+"&lang=en");
    await page.locator('form[action="/human/connections/preview"] button[type=submit],form[action="/human/connections/preview"] button.primary').first().click();
    const group=page.locator('form[action="/human/connections/group/save"]');
    check(await group.count()===1,"logical review missing");
    await page.locator('form.language-form button[lang=fa]').click();
    check(await page.locator("html").getAttribute("dir")==="rtl","signed locale view lost");
    await group.locator('input[name=name]').fill("Browser association");
    await group.locator('input[name=confirm]').check();
    await group.locator("button.primary").click();
    await page.waitForURL("**/human/connections/group/browser-human-connection");
    await group.locator('input[name=name]').fill("Browser association revised");
    await group.locator('input[name=confirm]').check();
    await group.locator("button.primary").click();
    await page.waitForURL("**/human/connections/group/browser-human-connection");
    await page.goto(base+path+"/group/browser-human-connection?revision=1&lang=en");
    check(await group.count()===0,"historical group editable");
    check((await page.locator("main").innerText()).includes("Browser association"),"historical name missing");
    check(errors.length===0,JSON.stringify(errors));
    return {matrixCount,signedLocale:true,logicalCreateEdit:true,historicalReadOnly:true,ownerFormsAbsent:true,errors};
}
