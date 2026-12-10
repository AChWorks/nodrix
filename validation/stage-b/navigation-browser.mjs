// Test the real embedded navigation code against isolated SSR fixtures.
// This is browser interaction evidence, not Controller or authorization proof.
export async function validateReadNavigationBrowser(page, base) {
    const assert=(condition,message)=>{if(!condition)throw Error(message);};
    const requests=[];
    const errors=[];
    page.on("request",r=>requests.push({url:r.url(),method:r.method(),type:r.resourceType()}));
    page.on("pageerror",e=>errors.push(String(e)));
    await page.setViewportSize({width:1440,height:900});
    await page.goto(base+"/overview?lang=en");
    await page.evaluate(()=>{
        window.fixtureDocument={header:document.querySelector(".topbar"),sidebar:document.querySelector("#navigation")};
    });
    const sameDocument=()=>page.evaluate(()=>!!window.fixtureDocument &&
        window.fixtureDocument.header===document.querySelector(".topbar") &&
        window.fixtureDocument.sidebar===document.querySelector("#navigation"));
    const ready=()=>page.waitForFunction(()=>!document.querySelector("main[aria-busy=true]"));
    const go=async path=>{
        await page.locator('#navigation a[href="'+path+'"]').click();
        await page.waitForURL(u=>u.pathname===path);
        await ready();
        assert(await sameDocument(),"document or shell replaced: "+path);
        assert(await page.locator('#navigation a[href="'+path+'"]').getAttribute("aria-current")==="page","active navigation lost: "+path);
    };
    await go("/nodes");
    const sameTabRequests=requests.length;
    await page.locator('#navigation a[href="/nodes"]').click();
    assert(requests.length===sameTabRequests,"active menu requested data again");
    await go("/monitoring");
    const helper=await page.locator("#monitor-node").evaluate(el=>{
        const h=document.getElementById(el.getAttribute("aria-describedby"));
        return {gap:h.getBoundingClientRect().top-el.getBoundingClientRect().bottom,contained:h.closest(".field")===el.closest(".field")};
    });
    assert(helper.contained&&helper.gap>=0&&helper.gap<=8,"monitoring field help is detached");
    await page.goBack();
    await page.waitForURL(u=>u.pathname==="/nodes");
    await ready();
    assert(await sameDocument() && await page.locator('#navigation a[href="/nodes"]').getAttribute("aria-current")==="page","Back did not restore nodes");
    await page.goForward();
    await page.waitForURL(u=>u.pathname==="/monitoring");
    await ready();
    assert(await sameDocument() && await page.locator("#monitor-node").isVisible(),"Forward did not restore monitoring");
    await go("/nodes");
    const form=page.locator("main form.inline-form");
    await form.locator('input[name=q]').fill("fixture-search");
    await form.locator("button").click();
    await page.waitForURL(u=>u.pathname==="/nodes"&&u.searchParams.get("q")==="fixture-search");
    await ready();
    assert(await sameDocument(),"GET filter reloaded document");

    await go("/connectivity/connections");
    await page.locator('main .tabs a[href="/connectivity/services"]').click();
    await page.waitForURL(u=>u.pathname==="/connectivity/services");
    await ready();
    assert(await sameDocument(),"routed tab reloaded document");
    const selected=page.locator('main .tabs a[aria-current=page]');
    const count=requests.length;
    await selected.click();
    assert(requests.length===count,"selected tab requested data again");
    await page.locator('main .tabs a[href="/connectivity/connections"]').click();
    await page.waitForURL(u=>u.pathname==="/connectivity/connections");
    await ready();
    await page.locator('main a.button[href="/connectivity/connections/new"]').first().click();
    await page.waitForURL(u=>u.pathname==="/connectivity/connections/new");
    await ready();
    assert(await sameDocument(),"connection draft route reloaded document");
    const beforeLocal=requests.length;
    await page.locator('select[name=connectivity]').selectOption("direct");
    assert(requests.length===beforeLocal,"local display selection read the server");
    await page.locator('input[name=node_a]:not([type=hidden])').fill("unsaved-fixture");
    let dialogSeen=false;
    page.once("dialog",async d=>{dialogSeen=d.type()==="confirm";await d.dismiss();});
    await page.locator('#navigation a[href="/settings"]').click();
    assert(dialogSeen && await page.locator('input[name=node_a]:not([type=hidden])').inputValue()==="unsaved-fixture","canceled navigation lost unsaved draft");
    page.once("dialog",d=>d.dismiss());
    await page.evaluate(()=>history.back());
    await page.waitForURL(u=>u.pathname==="/connectivity/connections/new");
    assert(await page.locator('input[name=node_a]:not([type=hidden])').inputValue()==="unsaved-fixture","canceled Back lost unsaved draft");
    page.once("dialog",d=>d.accept());
    await go("/settings");

    // Actual browser request interruption; the old view and URL remain.
    const failedRoute=base+"/nodes";
    await page.route(failedRoute,r=>r.abort("failed"));
    await page.locator('#navigation a[href="/nodes"]').click();
    await page.locator(".navigation-feedback.error").waitFor();
    assert(new URL(page.url()).pathname==="/settings" && await sameDocument(),"failed read lost current view");
    await page.unroute(failedRoute);
    await page.locator(".navigation-feedback button").click();
    await page.waitForURL(u=>u.pathname==="/nodes");
    await ready();

    // A slow earlier response may not overwrite the newer selection.
    await go("/settings");
    let release,enteredResolve,finishedResolve;
    const entered=new Promise(r=>enteredResolve=r),finished=new Promise(r=>finishedResolve=r);
    const slow=new Promise(r=>release=r);
    await page.route(failedRoute,async route=>{
        enteredResolve();
        await slow;
        try{await route.continue();}catch(_){}
        finishedResolve();
    });
    await page.locator('#navigation a[href="/nodes"]').click();
    await entered;
    await go("/monitoring");
    release();
    await finished;
    await page.unroute(failedRoute);
    assert(new URL(page.url()).pathname==="/monitoring" && await page.locator("#monitor-node").isVisible(),"stale response replaced newer navigation");

    // Rebinding must not multiply local handlers.
    await go("/settings");
    await page.locator('main a[href="/settings/access"]').first().click();
    await page.waitForURL(u=>u.pathname==="/settings/access");
    await ready();
    const add=page.locator("[data-repeat-add]").first();
    const rows=page.locator("[data-repeat-row]");
    const rowCount=await rows.count();
    await add.click();
    assert(await rows.count()===rowCount+1,"repeat handler duplicated");
    await page.locator("[data-repeat-remove]").last().click();
    assert(await rows.count()===rowCount,"repeat remove handler duplicated");
    const allDescriptions=await page.locator("main [aria-describedby]").evaluateAll(es=>es.every(e=>
        e.getAttribute("aria-describedby").split(/\s+/).every(id=>!!document.getElementById(id))));
    assert(allDescriptions,"description reference broken");
    await go("/monitoring");

    const reads=requests.filter(r=>r.type==="fetch");
    const documentRequests=requests.filter(r=>r.type==="document");
    assert(documentRequests.length===1,"unexpected full-document read before auth transition");
    assert(reads.length>5&&reads.every(r=>r.method==="GET"),"non-GET navigation intercepted");

    // Expired-session fixture redirects to the native login boundary.
    await page.locator('#navigation a[href="/nodes"]').evaluate(a=>a.href="/nodes?fixture-expired=1");
    await page.locator('#navigation a[href*="fixture-expired"]').click();
    await page.waitForURL(u=>u.pathname==="/login");
    await page.locator('form[action="/login"]').waitFor();
    assert(!(await sameDocument())&&!await page.locator("#navigation").count(),"authentication boundary retained old shell");
    assert(errors.length===0,"page errors: "+errors.join("; "));
    return {documentReadsBeforeAuth:documentRequests.length,partialReads:reads.length,helper,activeTabNoRequest:true,localSelectionNoRequest:true,history:true,dirtyDraft:true,retry:true,staleResponse:true,authFallback:true,errors:0};
}
