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
    const fragments=await validateFragmentNavigationBrowser(page,base);
    const foreign=await validateForeignHistoryBrowser(page,base);
    return {documentReadsBeforeAuth:documentRequests.length,partialReads:reads.length,helper,activeTabNoRequest:true,localSelectionNoRequest:true,history:true,dirtyDraft:true,retry:true,staleResponse:true,authFallback:true,fragments,foreign,errors:0};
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
            await p.locator('main a[href="'+node+'#node-metadata"]').click();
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
    for(const legacy of [false,true]) for(const human of [false,true]) for(const lang of ["en","fa"]) {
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
            await p.locator('main a[href="'+node+'#node-metadata"]').click();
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
            console.log("FOREIGN_HISTORY_PASS",JSON.stringify({legacy,human,lang,cancelReads:0,retryReads:retryReads.length,entries:afterCancel.length}));
            cases++;
        } finally { await context.close(); }
    }
    return {cases,exactBrowserEntries:true,nativeFallback:true,errors:0};
}
