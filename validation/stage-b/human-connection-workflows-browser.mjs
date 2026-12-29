import {validateConnectionKeyboardBrowser} from "./connection-keyboard-browser.mjs";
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
    await validateConnectionKeyboardBrowser(page, base, path, ["fixture-node-a", "fixture-node-b"]);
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
    await page.locator('form[action="/human/connections/preview"] button.primary[type=submit]').first().click();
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

// Focus only on the reviewed missing ordinary existing-selection journey.
// The account has connection_save but no independent inventory/list/detail.
export async function validateHumanConnectionReuseBrowser(page, base) {
    page.setDefaultTimeout(8000);
    const errors=[];
    page.on("pageerror", e=>errors.push(String(e)));
    const check=(ok,msg)=>{if(!ok)throw Error(msg);};
    const path="/human/connections";
    await page.goto(base+"/login?lang=en");
    await page.locator('form[action="/login"] input[name=owner]').fill("operator-connection-reuse");
    await page.locator('form[action="/login"] input[name=password]').fill("fixture-human-password-only");
    await page.locator('form[action="/login"] button').click();
    check((await page.goto(base+"/human/resources?lang=en")).status()===403,"inventory unexpectedly granted");
    check((await page.goto(base+path+"?lang=en")).status()===403,"connection list unexpectedly granted");
    await page.setViewportSize({width:390,height:844});
    await page.goto(base+path+"/new?workflow_id=browser-human-reuse&lang=en");
    const choose=page.locator('form[action="/human/connections/new"]');
    { const picker=choose.locator("[data-single-node-picker]").filter({has:page.locator('input[name=node_a]')});
      await picker.locator("[data-node-search]").click(); await picker.locator("[data-node-search]").fill("fixture-node-a"); await picker.locator("[data-node-manual]").click(); }
    { const picker=choose.locator("[data-single-node-picker]").filter({has:page.locator('input[name=node_b]')});
      await picker.locator("[data-node-search]").click(); await picker.locator("[data-node-search]").fill("fixture-node-b"); await picker.locator("[data-node-manual]").click(); }
    await choose.locator('[data-link-goal="existing"]').click();
    await choose.locator('select[name=transfer]').selectOption("none");
    await choose.getByRole("button",{name:"Configure",exact:true}).click();
    await page.waitForURL(u=>u.pathname===path+"/new"&&u.searchParams.get("connectivity")==="existing");
    await page.waitForFunction(()=>!document.querySelector("main[aria-busy=true]"));
    const preview=page.locator('form[action="/human/connections/preview"]');
    const choices=preview.locator('input[name=reuse]');
    check(await choices.count()===1,"incorrect scoped choices");
    const selected=await choices.first().getAttribute("value");
    const sel=JSON.parse(selected);
    check(sel.node==="fixture-node-a"&&sel.resource==="address:visible-one"&&sel.source==="central","wrong exact selection");
    check(!(await page.locator("main").innerText()).includes("fixture-node-b · address:visible-one"),"foreign choice exposed");
    await choices.first().check();
    await preview.locator('input[name=name]').fill("Browser selected association");
    await preview.locator("button.primary[type=submit]").click();
    const group=page.locator('form[action="/human/connections/group/save"]');
    check(await group.locator('input[name=member]').count()===1,"review member missing");
    check(await group.locator('input[name=member]').getAttribute("value")===selected,"review changed exact selection");
    await page.locator('form.language-form button[lang=fa]').click();
    check(await page.locator("html").getAttribute("dir")==="rtl","locale not RTL");
    check(await group.locator('input[name=member]').getAttribute("value")===selected,"locale changed exact member");
    check(await group.locator('input[name=member]').isChecked(),"locale lost checked selection");
    check(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth+1),"mobile overflow");
    await group.locator('input[name=confirm]').check();
    await group.locator("button.primary").click();
    check((await page.locator("main").innerText()).includes("browser-human-reuse / 1"),"save-only receipt missing");
    check((await page.goto(base+path+"/group/browser-human-reuse?lang=en")).status()===403,"detail unexpectedly granted");
    check(errors.length===0,JSON.stringify(errors));
    return {inventoryDenied:true,oneAuthorizedChoice:true,exactReview:true,signedLocale:true,saveOnlyReceipt:true,detailDenied:true,errors};
}
