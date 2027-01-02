// Test the real embedded navigation code against isolated SSR fixtures.
// This is browser interaction evidence, not Controller or authorization proof.
async function openNodeEditor(page,node) {
    const link=page.locator('main a[href="'+node+'#node-metadata"]');
    const row=await link.evaluate(a=>a.closest("tr.node-evidence").id);
    await page.locator('button[data-node-toggle][aria-controls="'+row+'"]').click();
    await link.click();
}

export async function validateReadNavigationBrowser(page, base) {
    const assert=(condition,message)=>{if(!condition)throw Error(message);};
    const requests=[];
    const errors=[];
    page.on("request",r=>requests.push({url:r.url(),method:r.method(),type:r.resourceType()}));
    page.on("pageerror",e=>errors.push(String(e)));
    // Navigation is a native list until the enhancement has actually bound.
    // Exercise both owner and scoped-human shells in both directions.
    await page.setViewportSize({width:390,height:900});
    await page.route("**/assets/panel.js",r=>r.abort());
    for (const lang of ["en","fa"]) for (const path of ["/overview","/human/nodes"]) {
        await page.goto(base+path+"?lang="+lang);
        assert(await page.locator("#navigation").isVisible(),"no-script navigation hidden: "+path+" "+lang);
        assert(!await page.locator("#nav-toggle").isVisible(),"nonfunctional no-script toggle visible");
        assert(await page.locator("#navigation a").count()>0,"no-script navigation has no links");
    }
    await page.unroute("**/assets/panel.js");
    for (const lang of ["en","fa"]) {
        await page.goto(base+"/overview?lang="+lang);
        const toggle=page.locator("#nav-toggle"), nav=page.locator("#navigation");
        assert(await toggle.isVisible() && !await nav.isVisible(),"mobile navigation did not collapse");
        await toggle.click();
        assert(await nav.isVisible() && await toggle.getAttribute("aria-expanded")==="true","mobile navigation did not open");
        await page.keyboard.press("Escape");
        assert(!await nav.isVisible() && await toggle.getAttribute("aria-expanded")==="false" &&
            await toggle.evaluate(el=>el===document.activeElement),"Escape did not close navigation and restore focus");
        await toggle.click();
        await nav.locator('a[href="/nodes"]').click();
        await page.waitForURL(u=>u.pathname==="/nodes");
        await page.waitForFunction(()=>!document.querySelector("main[aria-busy=true]"));
        assert(!await page.locator("#navigation").isVisible() &&
            await page.locator("#nav-toggle").getAttribute("aria-expanded")==="false","navigation remained open after route change");

        await page.goto(base+"/connectivity/connections/new?lang="+lang);
        const picker=page.locator("[data-single-node-picker]").filter({has:page.locator('input[name=node_a]')});
        const search=picker.locator("[data-node-search]");
        await search.fill("pending-node");
        await toggle.focus();
        await page.keyboard.press("Enter");
        await page.keyboard.press("Escape");
        await nav.waitFor({state:"hidden"});
        assert(await search.inputValue()==="pending-node" && await search.getAttribute("aria-expanded")==="false" &&
            await toggle.evaluate(el=>el===document.activeElement),"drawer Escape lost draft or was intercepted by picker");
        await search.fill("");
        const drawer = page.locator("#nav-drawer");
        const close = drawer.locator("[data-close-nav]");
        const mainTop = await page.locator("main").evaluate(el=>el.getBoundingClientRect().top);
        await toggle.click();
        const bounds = await drawer.boundingBox();
        const width = page.viewportSize().width;
        assert(bounds && bounds.width < width && Math.abs(lang==="fa" ? bounds.x+ bounds.width-width : bounds.x)<1,
            "drawer not anchored to inline start");
        assert(await close.evaluate(el=>el===document.activeElement) &&
            await page.locator("main").evaluate(el=>el.getBoundingClientRect().top)===mainTop,"drawer moved content or failed to focus");
        await search.focus();
        assert(!await search.evaluate(el=>el===document.activeElement),"background field focused inside modal");
        await close.evaluate(el=>el.addEventListener("keydown",event=>{
            if(event.key==="Escape") event.preventDefault();
        },{once:true}));
        await page.keyboard.press("Escape");
        assert(await nav.isVisible(),"prevented Escape closed navigation");
        await close.click();
        assert(!await nav.isVisible(),"close button did not dismiss drawer");
        await toggle.click();
        await page.mouse.click(lang==="fa"?2:width-2,100);
        assert(!await nav.isVisible(),"backdrop did not dismiss drawer");
        await toggle.click();
        await page.setViewportSize({width:1080,height:800});
        assert(await drawer.isVisible(),"drawer disappeared at its inclusive breakpoint");
        await page.setViewportSize({width:1081,height:800});
        await drawer.waitFor({state:"hidden"});
        assert(await nav.isVisible(),"desktop sidebar missing after resize");
        await page.setViewportSize({width,height:844});
        await search.click();
        await search.evaluate(el=>el.addEventListener("keydown",event=>{
            if(event.key==="Escape") event.preventDefault();
        },{once:true}));
        await page.keyboard.press("Escape");
        assert(await search.getAttribute("aria-expanded")==="true","prevented Escape dismissed picker");
        await page.keyboard.press("Escape");
        assert(await search.getAttribute("aria-expanded")!=="true" &&
            await search.evaluate(el=>el===document.activeElement),"picker dismissal lost focus");
        await search.click();
        await toggle.focus();
        await page.keyboard.press("Escape");
        assert(await search.getAttribute("aria-expanded")!=="true" &&
            await search.evaluate(el=>el===document.activeElement),"outside Escape did not dismiss picker");
    }
    await page.setViewportSize({width:1440,height:900});
    const desktopRequestStart=requests.length;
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
    const history=page.locator("[data-monitor-history]");
    const expand=history.locator("summary").first();
    if(await expand.isVisible() && !await history.evaluate(h=>h.open)) await expand.click();
    const searchNode=history.locator("[data-node-search]");
    const helper=await searchNode.isVisible() && await searchNode.evaluate(el=>{
        const help=document.getElementById(el.getAttribute("aria-describedby"));
        return help && help.textContent.trim() && el.form===help.closest("form");
    });
    assert(helper,"monitoring exact-node help is detached");
    await page.goBack();
    await page.waitForURL(u=>u.pathname==="/nodes");
    await ready();
    assert(await sameDocument() && await page.locator('#navigation a[href="/nodes"]').getAttribute("aria-current")==="page","Back did not restore nodes");
    await page.goForward();
    await page.waitForURL(u=>u.pathname==="/monitoring");
    await ready();
    assert(await sameDocument() && await history.isVisible(),"Forward did not restore monitoring");
    await go("/nodes");
    const form=page.locator("main form.inline-form");
    await form.locator('input[name=q]').fill("fixture-search");
    await form.locator('button:not([type]),button[type="submit"]').click();
    await page.waitForURL(u=>u.pathname==="/nodes"&&u.searchParams.get("q")==="fixture-search");
    await ready();
    assert(await sameDocument(),"GET filter reloaded document");

    await go("/connectivity/connections");
    await page.locator('main .tabs a[href="/connectivity"]').click();
    await page.waitForURL(u=>u.pathname==="/connectivity");
    await ready();
    assert(await sameDocument(),"routed tab reloaded document");
    const selected=page.locator('main .tabs a[href="/connectivity"][aria-current=page]');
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
    const picker=page.locator("[data-single-node-picker]").filter({has:page.locator('input[name=node_a]')});
    await picker.locator("[data-node-search]").click();
    await picker.locator("[data-node-search]").fill("unsaved-fixture");
    await picker.locator("[data-node-manual]").click();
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
    assert(new URL(page.url()).pathname==="/monitoring" && await history.isVisible(),"stale response replaced newer navigation");

    // Rebinding must not multiply local handlers.
    await go("/settings");
    await page.locator('main a[href="/settings/access"]').first().click();
    await page.waitForURL(u=>u.pathname==="/settings/access");
    await ready();
    await page.locator('main a[href="#add-client"][data-admin-open]').click();
    const add=page.locator("dialog[open] [data-repeat-add]").first();
    const rows=page.locator("[data-repeat-row]");
    const rowCount=await rows.count();
    await add.click();
    assert(await rows.count()===rowCount+1,"repeat handler duplicated");
    await page.locator("[data-repeat-remove]").last().click();
    assert(await rows.count()===rowCount,"repeat remove handler duplicated");
    const allDescriptions=await page.locator("main [aria-describedby]").evaluateAll(es=>es.every(e=>
        e.getAttribute("aria-describedby").split(/\s+/).every(id=>!!document.getElementById(id))));
    assert(allDescriptions,"description reference broken");
    await page.keyboard.press("Escape");
    await page.locator("dialog[open]").waitFor({state:"hidden"});
    await go("/monitoring");

    const desktopRequests=requests.slice(desktopRequestStart);
    const reads=desktopRequests.filter(r=>r.type==="fetch");
    const documentRequests=desktopRequests.filter(r=>r.type==="document");
    assert(documentRequests.length===1,"unexpected full-document read before auth transition");
    assert(reads.length>5&&reads.every(r=>r.method==="GET"),"non-GET navigation intercepted");

    // Expired-session fixture redirects to the native login boundary.
    await page.locator('#navigation a[href="/nodes"]').evaluate(a=>a.href="/nodes?fixture-expired=1");
    await page.locator('#navigation a[href*="fixture-expired"]').click();
    await page.waitForURL(u=>u.pathname==="/login");
    await page.locator('form[action="/login"]').waitFor();
    assert(!(await sameDocument())&&!await page.locator("#navigation").count(),"authentication boundary retained old shell");
    assert(errors.length===0,"page errors: "+errors.join("; "));
    const fragments=await validateFragmentNavigationBrowser(page,base);
    const foreign=await validateForeignHistoryBrowser(page,base);
    const restoration=await validateRestorationFailureBrowser(page,base);
    return {documentReadsBeforeAuth:documentRequests.length,partialReads:reads.length,helper,activeTabNoRequest:true,localSelectionNoRequest:true,history:true,dirtyDraft:true,retry:true,staleResponse:true,authFallback:true,fragments,foreign,restoration,errors:0};
}

// Exercise the shared history owner across local fragments, new read
// destinations and actual browser traversal. No server mutations.
export async function validateFragmentNavigationBrowser(page, base) {
    const context=await page.context().browser().newContext();
    const p=await context.newPage({viewport:{width:1440,height:900}});
    const reads=[],errors=[];
    p.on("request",r=>{if(["document","fetch"].includes(r.resourceType()))reads.push(r.url());});
    p.on("pageerror",e=>errors.push(String(e)));
    const assert=(ok,message)=>{if(!ok)throw Error(message);};
    const node="/nodes/fixture-node",settings="/settings";
    const local=hash=>p.locator('[data-detail-navigation] a[href="'+hash+'"]');
    const edit=()=>p.locator('main a[href="#node-metadata"]');
    const draft=()=>p.locator('#node-metadata input[name="group_id"]').first();
    const menu=path=>p.locator('#navigation a[href="'+path+'"]');
    const state=()=>p.evaluate(()=>({url:location.href,history:history.state,length:history.length}));
    const ready=()=>p.waitForFunction(()=>!document.querySelector("main[aria-busy=true]"),null,{timeout:8000});
    const paint=()=>p.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));
    const atNode=async(lang,hash,panel="node-view-overview",query={})=>{
        await p.waitForFunction(({node,lang,hash,panel,query})=>{
            const url=new URL(location.href);
            return url.pathname===node&&url.hash===hash&&document.documentElement.lang===lang&&
                Object.entries(query).every(([k,v])=>url.searchParams.get(k)===v)&&
                !!document.getElementById("node-metadata")&&
                document.getElementById(panel)?.hidden===false&&
                !document.querySelector("main[aria-busy=true]");
        },{node,lang,hash,panel,query},{timeout:8000});
        assert(!!(await state()).history?.nodrixView,"unowned Node history entry "+lang+" "+hash);
    };
    const atSettings=async()=>{
        await p.waitForFunction(()=>location.pathname==="/settings"&&
            document.querySelector('[data-settings-navigation] a[aria-current="page"]')?.getAttribute("href")==="/settings"&&
            !document.getElementById("node-metadata")&&!document.querySelector("main[aria-busy=true]"),null,{timeout:8000});
    };
    const traverse=direction=>p.evaluate(d=>history.go(d),direction);
    const bounded=async(promise,label)=>{
        let timer;
        try {
            return await Promise.race([promise,new Promise((_,reject)=>{
                timer=setTimeout(()=>reject(Error(label)),8000);
            })]);
        } finally { clearTimeout(timer); }
    };
    const delayed=async(path,trigger,latest)=>{
        const match=u=>u.pathname===path;
        let entered,rejectEntry,release,finished,intercepted=false;
        const started=new Promise((r,j)=>{entered=r;rejectEntry=j;}),
            hold=new Promise(r=>release=r),done=new Promise(r=>finished=r);
        // A route-fetch failure before release is a test failure, not
        // evidence that the newer intent canceled the browser request.
        started.catch(()=>{});
        const handler=async route=>{
            intercepted=true;
            let response;
            try {
                response=await route.fetch({timeout:8000});
                entered();
                await hold;
                try { await route.fulfill({response}); }
                catch (_) { /* The newer intent may have aborted it. */ }
            } catch(e) { rejectEntry(e); }
            finally { finished(); }
        };
        await p.route(match,handler);
        try {
            await trigger();
            await bounded(started,"delayed read was not intercepted");
            assert(await p.locator("main").getAttribute("aria-busy")==="true","delayed read not pending");
            await latest();
        } finally {
            release();
            await p.unroute(match,handler);
            if(intercepted) await bounded(done,"delayed response did not finish");
        }
        await paint();
    };
    let cases=0;
    try {
        for(const lang of ["en","fa"]){
            // The real panel stores this language preference on GET. The
            // synthetic fixture only renders it, so supply the same cookie.
            await context.addCookies([{name:"nodrix-lang",value:lang,url:base}]);
            const openNode=async()=>{
                await p.goto(base+node+"?lang="+lang);
                await atNode(lang,"");
            };

            // REQUIRED 1: nested Edit is a real history entry, local tabs
            // replace rather than push. Back/Forward never loses the DOM.
            await openNode();
            const initial=await state(),before=reads.length;
            assert(!await draft().isVisible(),"metadata expanded on initial load");
            await p.locator("#node-metadata > summary").click();
            await draft().fill("fragment-draft");
            await edit().click();
            await atNode(lang,"#node-metadata");
            const anchor=await state();
            assert(anchor.history.nodrixView===initial.history.nodrixView&&anchor.history.index===initial.history.index+1,"Edit history identity");
            await traverse(-1); await atNode(lang,"");
            await traverse(1); await atNode(lang,"#node-metadata");
            assert(await draft().inputValue()==="fragment-draft"&&reads.length===before,"same-resource traversal lost draft or refetched");
            await local("#node-view-resources").click();
            await atNode(lang,"#node-view-resources","node-view-resources");
            const tab=await state();
            assert(tab.history.index===anchor.history.index&&tab.length===anchor.length,"local tab grew history");
            await local("#node-view-overview").click();
            await edit().click(); await atNode(lang,"#node-metadata");
            await draft().fill(await draft().evaluate(e=>e.defaultValue));
            const owned=await state();
            await menu(settings).click(); await atSettings();
            await traverse(-1); await atNode(lang,"#node-metadata");
            assert((await state()).history.nodrixView===owned.history.nodrixView,"Edit Back changed document group");
            await traverse(1); await atSettings();
            await traverse(-1); await atNode(lang,"#node-metadata");
            await p.reload(); await atNode(lang,"#node-metadata");
            cases++;

            // Real selected evidence links require a fresh scoped read
            // and keep the exact query+fragment across route traversal.
            for(const [view,selector,hash,query] of [
                ["node-view-connections","[data-node-connection] a","#node-connection-evidence",{connection_kind:"group",connection_id:"fixture-link"}],
                ["node-view-network","[data-node-path] a","#node-path-evidence",{path_run:"fixture-run"}]
            ]){
                await openNode();
                const start=await state(),count=reads.length;
                await local("#"+view).click();
                await p.locator("#"+view+" "+selector).first().click();
                await atNode(lang,hash,view,query);
                assert(await p.locator(hash).isVisible(),"selected evidence hidden");
                assert(reads.length===count+1&&(await state()).history.nodrixView===start.history.nodrixView,"selected evidence did not use one scoped read");
                await menu(settings).click(); await atSettings();
                await traverse(-1); await atNode(lang,hash,view,query);
                assert(await p.locator(hash).isVisible(),"Back lost selected evidence");
                await traverse(1); await atSettings();
                await traverse(-1); await atNode(lang,hash,view,query);
                await p.reload(); await atNode(lang,hash,view,query);
                cases++;
            }

            // REQUIRED 2: a later tab or nested anchor supersedes a
            // delayed routed GET. Even a previously confirmed discard
            // does not erase a draft when the destination never commits.
            for(const nested of [false,true]){
                await openNode();
                if(nested) await p.locator("#node-metadata > summary").click();
                if(nested) await draft().fill("retain-uncommitted-draft");
                const start=await state(),count=reads.length;
                const hash=nested?"#node-metadata":"#node-view-resources";
                const panel=nested?"node-view-overview":"node-view-resources";
                await delayed(settings,async()=>{
                    if(nested)p.once("dialog",d=>d.accept());
                    await menu(settings).click();
                },async()=>{
                    if(nested) await edit().click();
                    else await local(hash).click();
                    await atNode(lang,hash,panel);
                });
                await atNode(lang,hash,panel);
                assert((await state()).history.nodrixView===start.history.nodrixView&&reads.length===count+1,"superseded route performed extra navigation");
                if(nested){
                    assert(await draft().inputValue()==="retain-uncommitted-draft","pending read discarded retained draft");
                    await draft().fill(await draft().evaluate(e=>e.defaultValue));
                }
                cases++;
            }

            // During a pending Back the browser is at another URL, but the
            // retained Node owns local clicks. Cancel and return to its
            // original history entry without rewriting the destination.
            await p.goto(base+"/nodes?lang="+lang);
            await openNodeEditor(p,node);
            await atNode(lang,"#node-metadata");
            const origin=await state(),count=reads.length;
            await delayed("/nodes",()=>traverse(-1),async()=>{
                await local("#node-view-network").click();
                await atNode(lang,"#node-view-network","node-view-network");
            });
            await atNode(lang,"#node-view-network","node-view-network");
            assert((await state()).history.index===origin.history.index&&reads.length===count+1,"pending Back lost resource entry");
            // Back still goes to the actual list, Forward to the Node.
            await traverse(-1);
            await p.waitForFunction(()=>location.pathname==="/nodes"&&!!document.querySelector("[data-node-inventory]")&&!document.getElementById("node-metadata"),null,{timeout:8000});
            await traverse(1); await atNode(lang,"#node-view-network","node-view-network");
            cases++;

            // Declined routed click and declined cross-resource Back both
            // preserve the exact fragment, draft and managed entry.
            await local("#node-view-overview").click();
            await p.locator("#node-metadata > summary").click();
            await draft().fill("do-not-discard");
            await local("#node-view-resources").click();
            await atNode(lang,"#node-view-resources","node-view-resources");
            const dirty=await state(),dirtyReads=reads.length;
            for(const action of [()=>menu(settings).click(),()=>traverse(-1)]){
                let seen=false;
                p.once("dialog",d=>{seen=true;return d.dismiss();});
                await action();
                await atNode(lang,"#node-view-resources","node-view-resources");
                await paint();
                assert(seen&&(await state()).history.index===dirty.history.index&&await draft().inputValue()==="do-not-discard"&&reads.length===dirtyReads,"canceled dirty navigation lost state");
            }
            await local("#node-view-overview").click();
            await draft().fill(await draft().evaluate(e=>e.defaultValue));
            cases++;

            // A foreign (null) history entry is not proof that the current
            // adopted DOM belongs to it. Native fallback must really load.
            await openNode();
            await edit().click(); await atNode(lang,"#node-metadata");
            await p.evaluate(()=>history.replaceState(null,"",location.href));
            await menu(settings).click(); await atSettings();
            await traverse(-1); await atNode(lang,"#node-metadata");
            cases++;

            // The same shared navigator must also retain a restricted
            // Human's own scoped Node, without importing Owner controls.
            const humanNode="/human/nodes/fixture-node",humanList="/human/nodes";
            const atHuman=async(hash,panel)=>{
                await p.waitForFunction(({humanNode,lang,hash,panel})=>location.pathname===humanNode&&
                    location.hash===hash&&document.documentElement.lang===lang&&
                    document.body.dataset.panelView==="human"&&
                    document.getElementById(panel)?.hidden===false&&
                    !document.querySelector("main[aria-busy=true]"),{humanNode,lang,hash,panel},{timeout:8000});
                assert(!!(await state()).history?.nodrixView,"unowned Human entry");
                assert(await p.locator('a[href="/settings"],form[action$="/revoke"]').count()===0,"Owner controls in Human view");
            };
            await p.goto(base+humanNode+"?lang="+lang);
            await atHuman("","node-view-overview");
            const humanInitial=await state();
            await edit().click(); await atHuman("#node-metadata","node-view-overview");
            await menu(humanList).click();
            await p.waitForFunction(()=>location.pathname==="/human/nodes"&&
                !!document.querySelector("[data-node-inventory]")&&!document.getElementById("node-metadata"),null,{timeout:8000});
            await traverse(-1); await atHuman("#node-metadata","node-view-overview");
            assert((await state()).history.nodrixView===humanInitial.history.nodrixView,"Human history group lost");
            await delayed(humanList,()=>menu(humanList).click(),async()=>{
                await local("#node-view-resources").click();
                await atHuman("#node-view-resources","node-view-resources");
            });
            await atHuman("#node-view-resources","node-view-resources");
            cases++;
        }
        assert(errors.length===0,"fragment navigation page errors: "+errors.join("; "));
        return {cases,languages:2,history:true,selectedEvidence:true,latestIntent:true,dirtyDraft:true,nativeFallback:true,humanScope:true,errors:0};
    } finally { await context.close(); }
}

// Fresh contexts preserve the actual browser entries in this regression.
// Do not treat immediate draft retention alone as successful cancellation.
export async function validateForeignHistoryBrowser(page,base) {
    const assert=(ok,message)=>{if(!ok)throw Error(message);};
    let cases=0;
    for(const mode of ["normal","reject","throw","native"]) for(const human of [false,true]) for(const lang of ["en","fa"]) {
        const legacy=mode==="native";
        const context=await page.context().browser().newContext();
        try {
            if(legacy) await context.addInitScript(()=>Object.defineProperty(window,"navigation",{value:undefined}));
            await context.addCookies([{name:"nodrix-lang",value:lang,url:base}]);
            const p=await context.newPage({viewport:{width:1440,height:900}});
            const reads=[],errors=[];
            p.on("request",r=>{if(["document","fetch"].includes(r.resourceType()))reads.push({url:r.url(),type:r.resourceType()});});
            p.on("pageerror",e=>errors.push(String(e)));
            const list=(human?"/human":"")+"/nodes",node=list+"/fixture-node";
            const listURL=base+list+"?lang="+lang;
            const draft=()=>p.locator('#node-metadata input[name="group_id"]').first();
            const at=async(path,hash,detail,exactURL=null)=>{
                await p.waitForFunction(({path,hash,detail,lang,human,exactURL})=>{
                    return location.pathname===path&&location.hash===hash&&(!exactURL||location.href===exactURL)&&
                        document.documentElement.lang===lang&&document.body.dataset.panelView===(human?"human":"owner")&&
                        (!!document.getElementById("node-metadata"))===detail&&
                        (detail||!!document.querySelector("[data-node-inventory]"))&&
                        !document.querySelector("main[aria-busy=true]");
                },{path,hash,detail,lang,human,exactURL},{timeout:8000});
            };
            const snap=()=>p.evaluate(()=>({url:location.href,length:history.length,
                key:window.navigation?.currentEntry?.key,
                entries:window.navigation?.entries().map(e=>({key:e.key,url:e.url}))}));
            const traverse=d=>p.evaluate(d=>{history.go(d);},d);
            await p.goto(listURL); await at(list,"",false,listURL);
            const original=await snap(),start=reads.length;
            await openNodeEditor(p,node);
            await at(node,"#node-metadata",true);
            const detail=await snap();
            const docRead=reads.at(-1);
            assert(reads.length===start+1&&docRead.type===(legacy?"document":"fetch"),"incorrect enhanced/native route");
            // Force a genuinely native, initially state-less fragment entry,
            // then return to the managed metadata entry.
            const beforeHash=reads.length;
            await p.evaluate(()=>location.hash="#node-view-resources");
            await at(node,"#node-view-resources",true);
            await p.locator("#node-view-resources").waitFor({state:"visible"});
            const native=await snap();
            await traverse(-1); await at(node,"#node-metadata",true,detail.url);
            await p.locator("#node-metadata").waitFor({state:"visible"});
            assert(reads.length===beforeHash,"native local fragment caused a read");
            if(!legacy) {
                assert((await snap()).key===detail.key&&native.key!==detail.key,"native entry identity lost");
                // Also remove app metadata from the older list entry using
                // a real traversal, without changing its browser key.
                await traverse(-1); await at(list,"",false,listURL);
                await p.evaluate(()=>history.replaceState(null,"",location.href));
                await traverse(1); await at(node,"#node-metadata",true,detail.url);
                // The list is now foreign to the app, but remains a valid
                // browser history destination. No offset guessing allowed.
            }
            await draft().fill("foreign-history-draft");
            if(mode==="reject" || mode==="throw") await p.evaluate(mode=>{
                const nativeTraverse=navigation.traverseTo, nativeGo=history.go;
                window.restoreCalls={traverse:0,go:[]};
                navigation.traverseTo=()=>{
                    window.restoreCalls.traverse++;
                    if(mode==="throw") throw new DOMException("fixture synchronous restoration failure","InvalidStateError");
                    return {committed:Promise.reject(new DOMException("fixture rejected commit","AbortError")),
                        finished:Promise.reject(new DOMException("fixture rejected finish","AbortError"))};
                };
                history.go=function(delta) {window.restoreCalls.go.push(delta);return nativeGo.call(this,delta);};
                window.restoreMethods=()=>{navigation.traverseTo=nativeTraverse;history.go=nativeGo;};
            },mode);
            const beforeCancel=await snap(),count=reads.length;
            let dialogType="";
            p.once("dialog",d=>{dialogType=d.type();return d.dismiss();});
            await traverse(-1);
            // Wait for the actual discard prompt and its completed
            // cancellation, not just the pre-traversal Node DOM.
            for(let i=0;i<80&&!dialogType;i++) await new Promise(r=>setTimeout(r,25));
            assert(dialogType===(legacy?"beforeunload":"confirm"),"missing discard confirmation "+lang+" "+human+" "+legacy);
            await at(node,"#node-metadata",true,detail.url);
            assert(await draft().inputValue()==="foreign-history-draft","canceled traversal lost draft");
            const afterCancel=await snap();
            assert(afterCancel.length===beforeCancel.length&&reads.length===count,"canceled traversal altered length or fetched");
            if(!legacy) assert(afterCancel.key===beforeCancel.key&&JSON.stringify(afterCancel.entries)===JSON.stringify(beforeCancel.entries),"canceled traversal overwrote a browser entry");
            if(mode==="reject" || mode==="throw") {
                const calls=await p.evaluate(()=>{window.restoreMethods();return window.restoreCalls;});
                assert(calls.traverse===1&&JSON.stringify(calls.go)===JSON.stringify([-1,1]),"restoration did not use exactly one native fallback: "+JSON.stringify(calls));
            }
            await draft().fill(await draft().evaluate(e=>e.defaultValue));
            await traverse(-1); await at(list,"",false,listURL);
            const back=await snap();
            if(!legacy) assert(back.key===original.key,"original list key destroyed");
            assert(reads.length>count,"retry Back never read its destination");
            const retryReads=reads.slice(count);
            assert(retryReads.every(r=>new URL(r.url).pathname===list),"unexpected read during retry");
            await traverse(1); await at(node,"#node-metadata",true,detail.url);
            if(!legacy) assert((await snap()).key===detail.key,"Forward lost metadata entry");
            await traverse(1); await at(node,"#node-view-resources",true,native.url);
            await p.locator("#node-view-resources").waitFor({state:"visible"});
            if(!legacy) assert((await snap()).key===native.key,"Forward lost native fragment entry");
            if(human) assert(await p.locator('a[href="/settings"],form[action$="/revoke"]').count()===0,"Owner controls in Human view");
            assert(errors.length===0,"page errors: "+errors.join("; "));
            console.log("FOREIGN_HISTORY_PASS",JSON.stringify({mode,legacy,human,lang,cancelReads:0,retryReads:retryReads.length,entries:afterCancel.length}));
            cases++;
        } finally { await context.close(); }
    }
    return {cases,exactBrowserEntries:true,nativeFallback:true,errors:0};
}

// Faults after a traversal has committed: verify actual native history,
// not a mocked entry list. In the irrecoverable case keep the draft
// explicitly detached from the address bar; never relabel another entry.
export async function validateRestorationFailureBrowser(page,base,modes=["canceled","disposed","superseded","latest-local","ignored","draft-edited","draft-retry","retry-only","disposed-hidden","decline-new","local-failed","departure-confirmed","draft-remove"]) {
    const assert=(ok,message)=>{if(!ok)throw Error(message);};
    let cases=0;
    for(const mode of modes) {
        // The ignored native call exercises the no-event watchdog once;
        // the other failures exercise both scopes and both languages.
        const variants=mode==="ignored"?[[false,"en"]]:[[false,"en"],[false,"fa"],[true,"en"],[true,"fa"]];
        for(const [human,lang] of variants) {
            const context=await page.context().browser().newContext();
            try {
                await context.addCookies([{name:"nodrix-lang",value:lang,url:base}]);
                const p=await context.newPage({viewport:{width:1440,height:900}});
                const reads=[],errors=[];
                p.on("request",r=>{if(["document","fetch"].includes(r.resourceType()))reads.push({url:r.url(),type:r.resourceType()});});
                p.on("pageerror",e=>errors.push(String(e)));
                const list=(human?"/human":"")+"/nodes",node=list+"/fixture-node",listURL=base+list+"?lang="+lang;
                const draft=()=>p.locator('#node-metadata input[name="group_id"]').first();
                const snap=()=>p.evaluate(()=>({url:location.href,key:navigation.currentEntry.key,
                    entries:navigation.entries().map(e=>({key:e.key,url:e.url})),length:history.length,
                    detail:!!document.getElementById("node-metadata")}));
                const at=async(url,detail,key)=>p.waitForFunction(({url,detail,key,human,lang})=>
                    location.href===url&&navigation.currentEntry.key===key&&
                    (!!document.getElementById("node-metadata"))===detail&&
                    document.body.dataset.panelView===(human?"human":"owner")&&document.documentElement.lang===lang&&
                    !document.querySelector("main[aria-busy=true]"),{url,detail,key,human,lang},{timeout:8000});
                const sameEntries=(a,b)=>JSON.stringify(a.entries)===JSON.stringify(b.entries)&&a.length===b.length;
                const paint=()=>p.evaluate(()=>new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r))));
                // Only this synthetic document permits native form submission;
                // the exact POST is intercepted locally, never sent to a backend.
                let submitted=null;
                if(mode==="disposed-hidden") {
                    await p.route(listURL,async route=>{
                        const response=await route.fetch();
                        const headers=response.headers();
                        headers["content-security-policy"]=headers["content-security-policy"].replace("form-action 'none'","form-action 'self'");
                        await route.fulfill({response,headers});
                    });
                    await p.route(base+node+"/metadata",async route=>{
                        const request=route.request();
                        submitted={method:request.method(),type:request.resourceType(),data:request.postData()};
                        await route.fulfill({status:200,contentType:"text/html",body:"<!doctype html><p>Fixture POST intercepted</p>"});
                    });
                }
                await p.goto(listURL);
                const original=await snap();
                await openNodeEditor(p,node);
                await p.waitForFunction(path=>location.pathname===path&&location.hash==="#node-metadata"&&!!document.getElementById("node-metadata"),node);
                const detail=await snap();
                await p.evaluate(()=>location.hash="#node-view-resources");
                await p.locator("#node-view-resources").waitFor({state:"visible"});
                const fragment=await snap();
                await p.evaluate(()=>history.back());
                await at(detail.url,true,detail.key);
                await p.locator("#node-metadata").waitFor({state:"visible"});
                await draft().fill("retain-unrestored-draft");
                const groupRows=p.locator("#node-metadata form fieldset").first();
                assert(await p.locator("main noscript :is(input,button,select,link)").count()===0,
                    "scripted navigation imported no-script controls or styles");
                if(mode==="draft-remove") {
                    await groupRows.locator("[data-repeat-add]").click();
                    await groupRows.locator('input[name="group_id"]').last().fill("remaining-group-draft");
                    assert(await groupRows.locator('input[name="group_id"]').count()>=2,"fixture did not add a group row");
                }
                if(mode==="disposed-hidden") {
                    await p.locator('[data-detail-navigation] a[href="#node-view-resources"]').click();
                    await p.locator("#node-view-resources").waitFor({state:"visible"});
                    assert(!await draft().isVisible(),"fixture did not hide dirty metadata");
                }
                const before=await snap(),count=reads.length;
                const deferredDeparture=["draft-edited","draft-retry","retry-only","decline-new","departure-confirmed","draft-remove"].includes(mode);
                await p.evaluate(({mode,key})=>{
                    const nativeTraverse=navigation.traverseTo,nativeGo=history.go;
                    window.restoreCalls={traverse:0,go:[]};
                    let rejectCommit,rejectFinish;
                    const failure=()=>new DOMException("fixture restoration failure","AbortError");
                    navigation.traverseTo=()=>{
                        window.restoreCalls.traverse++;
                        if(["disposed","superseded","latest-local","draft-edited","draft-retry","retry-only","disposed-hidden","decline-new","local-failed","departure-confirmed","draft-remove"].includes(mode)) return {
                            committed:new Promise((_,reject)=>{rejectCommit=reject;}),
                            finished:new Promise((_,reject)=>{rejectFinish=reject;})};
                        return {committed:Promise.reject(failure()),finished:Promise.reject(failure())};
                    };
                    window.rejectRestoration=()=>{rejectCommit?.(failure());rejectFinish?.(failure());};
                    const block=event=>{
                        if(["canceled","draft-retry","retry-only","local-failed"].includes(mode) && event.navigationType==="traverse"&&event.destination.key===key&&event.cancelable)
                            event.preventDefault();
                    };
                    navigation.addEventListener("navigate",block);
                    history.go=function(delta){
                        window.restoreCalls.go.push(delta);
                        if(mode!=="ignored") return nativeGo.call(this,delta);
                    };
                    window.restoreMethods=()=>{
                        navigation.traverseTo=nativeTraverse;
                        history.go=nativeGo;
                        navigation.removeEventListener("navigate",block);
                        return window.restoreCalls;
                    };
                },{mode,key:before.key});
                let confirmed=false;
                p.once("dialog",d=>{confirmed=d.type()==="confirm";return d.dismiss();});
                await p.evaluate(()=>history.back());
                await p.waitForFunction(()=>window.restoreCalls.traverse===1);
                assert(confirmed,"restoration attempted without the declined discard");
                const feedback=p.locator(".navigation-feedback.error");
                if(deferredDeparture) {
                    const menu=p.locator('#navigation a[href="'+list+'"]');
                    let prompt=false;
                    p.once("dialog",d=>{prompt=d.type()==="confirm";return d.accept();});
                    await menu.click();
                    assert(prompt,"fixture did not confirm deferred departure");
                    assert((await snap()).key===original.key&&reads.length===count,"departure started before restoration");
                    let expected="retain-unrestored-draft";
                    if(mode==="draft-edited") {
                        expected="newer-draft-before-restore";
                        await draft().fill(expected);
                    }
                    if(mode==="draft-remove") {
                        const countBefore=await groupRows.locator('input[name="group_id"]').count();
                        await groupRows.locator("[data-repeat-remove]").first().click();
                        expected=await draft().inputValue();
                        assert(await groupRows.locator('input[name="group_id"]').count()===countBefore-1 &&
                            await groupRows.locator('input[name="group_id"]').last().inputValue()==="remaining-group-draft","fixture did not remove the edited row");
                    }
                    if(mode==="decline-new") {
                        let declined=false;
                        p.once("dialog",d=>{declined=true;return d.dismiss();});
                        await menu.click();
                        assert(declined,"new departure was not declined");
                    }
                    await p.evaluate(()=>window.rejectRestoration());
                    if(mode==="draft-retry"||mode==="retry-only") {
                        await feedback.waitFor({state:"visible"});
                        if(mode==="draft-retry") {
                            expected="newer-draft-before-retry";
                            await draft().fill(expected);
                        }
                        assert(await draft().inputValue()===expected&&sameEntries(before,await snap())&&reads.length===count,"failed restoration lost draft or history");
                        await p.evaluate(()=>window.restoreMethods());
                        await feedback.locator("button").click();
                    }
                    if(mode==="departure-confirmed") {
                        // A still-current authorized departure must not be
                        // lost merely because restoration was asynchronous.
                        await p.waitForFunction(path=>location.pathname===path&&!!document.querySelector("[data-node-inventory]")&&!document.getElementById("node-metadata"),list);
                        assert(reads.length===count+1&&reads.at(-1).type==="fetch"&&(await snap()).entries.some(e=>e.key===before.key&&e.url===before.url),"current confirmed departure did not commit exactly once");
                    } else {
                        // Either restoration completes or the old deferred route
                        // starts. The latter is itself an observable failure.
                        await p.waitForFunction(({key,list})=>
                            navigation.currentEntry.key===key ||
                            (location.pathname===list&&!document.getElementById("node-metadata")),
                            {key:before.key,list},{timeout:8000});
                        await paint();
                        const restored=await snap();
                        assert(restored.key===before.key&&restored.url===before.url&&restored.detail&&
                            sameEntries(before,restored)&&reads.length===count&&
                            await draft().inputValue()===expected,"STALE_DEPARTURE: older confirmation survived later intent or restore-only Retry");
                        assert(!await feedback.isVisible(),"restored entry left a false error");
                        if(mode==="draft-remove") assert(await groupRows.locator('input[name="group_id"]').last().inputValue()==="remaining-group-draft"&&
                            !await groupRows.locator('input[name="group_id"]').evaluateAll(es=>es.some(e=>e.value==="retain-unrestored-draft")),"removed row reappeared after restoration");
                        await p.evaluate(()=>window.restoreMethods());
                        // A new explicit departure still requires confirmation
                        // against the retained, current draft.
                        let dismissed=false;
                        p.once("dialog",d=>{dismissed=true;return d.dismiss();});
                        await menu.click();
                        assert(dismissed&&reads.length===count&&await draft().inputValue()===expected,"renewed discard refusal did not preserve draft");
                        let accepted=false;
                        p.once("dialog",d=>{accepted=true;return d.accept();});
                        await menu.click();
                        await p.waitForFunction(path=>location.pathname===path&&!!document.querySelector("[data-node-inventory]")&&!document.getElementById("node-metadata"),list);
                        assert(accepted&&reads.length===count+1&&reads.at(-1).type==="fetch","renewed explicit departure did not commit once");
                        assert((await snap()).entries.some(e=>e.key===before.key&&e.url===before.url),"renewed departure rewrote recovered entry");
                    }
                } else if(mode==="superseded") {
                    // The actual next native fragment is newer intent;
                    // the rejected earlier restoration must not bounce it back.
                    await p.evaluate(()=>history.go(2));
                    await at(fragment.url,true,fragment.key);
                    await p.locator("#node-view-resources").waitFor({state:"visible"});
                    await p.evaluate(()=>window.rejectRestoration());
                    await paint();
                    const calls=await p.evaluate(()=>window.restoreMethods());
                    assert(JSON.stringify(calls.go)==="[2]","stale restoration issued a fallback");
                    assert(sameEntries(before,await snap()),"superseded restore changed browser history");
                    assert(!await feedback.isVisible(),"superseded restore left a false error");
                    await p.evaluate(()=>history.back());
                    await at(detail.url,true,detail.key);
                    await p.locator("#node-metadata").waitFor({state:"visible"});
                    assert(await draft().inputValue()==="retain-unrestored-draft"&&reads.length===count,"supersession discarded draft or read");
                } else if(mode==="latest-local") {
                    // While restoration is pending, two real local clicks
                    // supersede each other; only the last may commit.
                    await p.locator('[data-detail-navigation] a[href="#node-view-network"]').click();
                    await p.locator('[data-detail-navigation] a[href="#node-view-resources"]').click();
                    await p.evaluate(()=>window.rejectRestoration());
                    const latest=new URL(detail.url);
                    latest.hash="#node-view-resources";
                    await at(latest.href,true,detail.key);
                    await p.locator("#node-view-resources").waitFor({state:"visible"});
                    const after=await snap(),calls=await p.evaluate(()=>window.restoreMethods());
                    const expectedEntries=before.entries.map(e=>e.key===detail.key?{key:e.key,url:latest.href}:e);
                    assert(JSON.stringify(after.entries)===JSON.stringify(expectedEntries)&&after.length===before.length,"local continuation rewrote another entry");
                    assert(calls.traverse===1&&JSON.stringify(calls.go)==="[1]"&&reads.length===count,"latest local choice issued extra restoration/read");
                    assert(await draft().inputValue()==="retain-unrestored-draft"&&!await feedback.isVisible(),"latest local choice lost draft or retained false error");
                } else if(mode==="local-failed") {
                    // The requested local presentation is still useful if
                    // the browser refuses to restore its original entry.
                    await p.locator('[data-detail-navigation] a[href="#node-view-resources"]').click();
                    await p.evaluate(()=>window.rejectRestoration());
                    await feedback.waitFor({state:"visible"});
                    await p.locator("#node-view-resources").waitFor({state:"visible"});
                    assert(!await draft().isVisible(),"local selection was lost on failed restoration");
                    const stranded=await snap();
                    await p.locator('[data-detail-navigation] a[href="#node-view-overview"]').click();
                    await draft().waitFor({state:"visible"});
                    assert(await feedback.isVisible()&&await draft().inputValue()==="retain-unrestored-draft"&&sameEntries(stranded,await snap())&&reads.length===count,"detached local navigation lost draft, warning or history");
                    const calls=await p.evaluate(()=>window.restoreMethods());
                    assert(calls.traverse===1&&JSON.stringify(calls.go)==="[1]","detached local navigation retried restoration");
                    await feedback.locator("button").click();
                    await at(before.url,true,before.key);
                    assert(!await feedback.isVisible()&&sameEntries(before,await snap())&&await draft().inputValue()==="retain-unrestored-draft"&&reads.length===count,"local recovery Retry did not restore only the original entry");
                } else if(mode==="disposed"||mode==="disposed-hidden") {
                    // A new real browser entry made from the list disposes
                    // the forward Node entries, not merely their JS metadata.
                    await p.evaluate(()=>history.pushState(null,"",location.pathname+"?lang="+document.documentElement.lang+"&fixture-branch=1"));
                    const branched=await snap();
                    assert(!branched.entries.some(e=>e.key===detail.key)&&branched.entries.some(e=>e.key===original.key),"fixture did not dispose the retained entry");
                    await p.evaluate(()=>window.rejectRestoration());
                    await feedback.waitFor({state:"visible"});
                    const expected=await p.evaluate(()=>document.body.dataset.navRestoreMissing);
                    assert((await feedback.textContent()).trim()===expected,"missing entry was not reported precisely");
                    assert(await feedback.locator("button").count()===0,"retry advertised an already disposed entry");
                    assert(await draft().inputValue()==="retain-unrestored-draft"&&sameEntries(branched,await snap())&&reads.length===count,"disposed restoration changed the draft/history");
                    assert((await p.evaluate(()=>window.restoreMethods())).go.length===0,"disposed entry triggered an offset");
                    if(mode==="disposed-hidden") {
                        assert(!await draft().isVisible(),"disposed fixture unexpectedly revealed metadata");
                        // Real local links must still render their sections
                        // in the authorized retained DOM, with no URL writes.
                        await p.locator('[data-detail-navigation] a[href="#node-view-overview"]').click();
                        assert(await draft().isVisible(),"HIDDEN_DRAFT: local Overview is inaccessible after entry disposal");
                        assert(await feedback.isVisible()&&await draft().inputValue()==="retain-unrestored-draft"&&sameEntries(branched,await snap())&&reads.length===count,"detached Overview lost draft, warning or history");
                        await p.locator('main a[href="#node-metadata"]').click();
                        assert(await p.locator("#node-metadata").evaluate(e=>document.activeElement===e),"detached nested anchor did not focus retained metadata");
                        assert(sameEntries(branched,await snap())&&await feedback.isVisible(),"detached nested anchor rewrote history or hid warning");
                        if(human) assert(await p.locator('a[href="/settings"],form[action$="/revoke"]').count()===0,"Owner controls in retained Human view");
                        const form=p.locator("#node-metadata form");
                        const fields=await form.evaluate(e=>Array.from(new FormData(e)));
                        assert(await form.getAttribute("action")===node+"/metadata","metadata action lost its authority scope");
                        await form.locator('button.primary').click();
                        await p.waitForURL(base+node+"/metadata");
                        assert(submitted?.method==="POST"&&submitted?.type==="document"&&JSON.stringify(Array.from(new URLSearchParams(submitted.data)))===JSON.stringify(fields),"detached save did not use original native form submission");
                        assert(reads.length===count+1,"detached save caused an unexpected request");
                    } else {
                        // An explicit subsequent route can still leave the
                        // retained draft after confirmation through native GET.
                        const menu=p.locator('#navigation a[href="'+list+'"]');
                        p.once("dialog",d=>d.accept());
                        await menu.click();
                        await p.waitForFunction(path=>location.pathname===path&&!!document.querySelector("[data-node-inventory]")&&!document.getElementById("node-metadata"),list);
                        assert(reads.at(-1).type==="document","detached continuation did not use native GET");
                    }
                } else {
                    // The fallback was either canceled by the actual
                    // browser navigate event or produced no traversal event.
                    await feedback.waitFor({state:"visible",timeout:8000});
                    const expected=await p.evaluate(()=>document.body.dataset.navRestoreError);
                    assert((await feedback.textContent()).trim()===expected+" "+await feedback.locator("button").textContent(),"failed restore was not reported precisely");
                    const stranded=await snap();
                    assert(stranded.key===original.key&&stranded.url===original.url&&stranded.detail&&sameEntries(before,stranded),"failed fallback rewrote destination or draft view");
                    assert(await draft().inputValue()==="retain-unrestored-draft"&&reads.length===count,"failed fallback discarded draft or read");
                    const calls=await p.evaluate(()=>window.restoreMethods());
                    assert(calls.traverse===1&&JSON.stringify(calls.go)==="[1]","failed fallback looped");
                    // Exercise the document lifecycle handlers without
                    // claiming a real browser-cache restoration occurred.
                    await p.evaluate(()=>{
                        dispatchEvent(new PageTransitionEvent("pagehide",{persisted:true}));
                        dispatchEvent(new PageTransitionEvent("pageshow",{persisted:true}));
                    });
                    await feedback.waitFor({state:"visible"});
                    assert(await draft().inputValue()==="retain-unrestored-draft"&&sameEntries(stranded,await snap()),"restored document hid mismatch or lost draft");
                    await feedback.locator("button").click();
                    await at(detail.url,true,detail.key);
                    assert(!await feedback.isVisible()&&sameEntries(before,await snap())&&await draft().inputValue()==="retain-unrestored-draft"&&reads.length===count,"retry did not restore exact draft entry");
                    await draft().fill(await draft().evaluate(e=>e.defaultValue));
                    await p.evaluate(()=>history.back());
                    await at(original.url,false,original.key);
                    await p.evaluate(()=>history.forward());
                    await at(detail.url,true,detail.key);
                    await p.evaluate(()=>history.forward());
                    await at(fragment.url,true,fragment.key);
                }
                if(human) assert(await p.locator('a[href="/settings"],form[action$="/revoke"]').count()===0,"Owner controls in Human view");
                assert(errors.length===0,"restoration failure page errors: "+errors.join("; "));
                console.log("RESTORATION_FAILURE_PASS",JSON.stringify({mode,human,lang}));
                cases++;
            } finally { await context.close(); }
        }
    }
    return {cases,modes,errors:0};
}
