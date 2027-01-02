// Exercise the actual disposable TestNativeHumanPanel listener and synthetic
// accounts. No production URL, real credentials or native engine effects.
export async function validateHumanPanelBrowser(page, base) {
    page.setDefaultTimeout(8000);
    const errors = [];
    page.on("pageerror", error => errors.push(String(error)));
    const assert = (ok, message) => { if (!ok) throw Error(message); };
    const login = async (user, password) => {
        await page.goto(base+"/login?lang=en");
        await page.locator('form[action="/login"] input[name=owner]').fill(user);
        await page.locator('form[action="/login"] input[name=password]').fill(password);
        await page.locator('form[action="/login"] button').click();
        await page.locator("main .page-head, main h1").first().waitFor();
        assert(new URL(page.url()).pathname!=="/login","fixture login failed");
    };
    const logout = async () => {
        const account = page.locator("#navigation .owner-label");
        if (!await account.isVisible()) await page.locator("#nav-toggle").click();
        if (!await account.evaluate(el => el.open)) await account.locator("summary").click();
        await account.locator('form[action="/logout"] button').click();
        await page.waitForURL("**/login");
    };
    // Use a separate signed-in context for each mode, including a browser
    // with scripting genuinely disabled. Read back the persisted record in
    // another page after each implicit action and after each explicit save.
    const serviceEnter = async human => {
        const root=human?"/human/services":"/connectivity/services";
        const id="fixture-service-b-two", url=base+root+"/edit?id="+id;
        const state=await page.context().storageState();
        for (const scripts of [true,false]) {
            const context=await page.context().browser().newContext({storageState:state,javaScriptEnabled:scripts});
            try {
                const p=await context.newPage(), read=await context.newPage();
                const form=()=>p.locator('form[action="'+root+'/save"]');
                let posts=0;
                p.on("request", r=>{if(r.method()==="POST" && new URL(r.url()).pathname===root+"/save") posts++;});
                for (const lang of ["en","fa"]) {
                    await p.goto(url+"&lang="+lang);
                    const revision=Number(await form().locator('[name=expected_revision]').inputValue());
                    const savedName=await form().locator('[name=service_name]').inputValue();
                    const savedAddress=await form().locator('[name=endpoint_address]').first().inputValue();
                    const counts=await Promise.all(["endpoint_id","binding_selection","path_run_id"].map(field=>form().locator('[name='+field+']').count()));
                    const name=`Enter ${human?"human":"owner"} ${scripts?"js":"ssr"} ${lang}`;
                    const address=`enter-${human?"human":"owner"}-${scripts?"js":"ssr"}-${lang}.invalid`;
                    await form().locator('[name=service_name]').fill(name);
                    await form().locator('[name=endpoint_address]').first().fill(address);
                    const role=lang==="en"?"ingress":"destination";
                    await form().locator('[name=endpoint_role]').first().selectOption(role);
                    if (scripts) assert((await form().locator("[data-preview-"+role+"]").innerText()).includes(
                        await form().locator("[name=endpoint_id]").first().inputValue()),"service role preview missing");
                    const postCount=posts;
                    const enter=async selector=>{
                        if (scripts) await form().locator(selector).press("Enter");
                        else await Promise.all([p.waitForNavigation(),form().locator(selector).press("Enter")]);
                        assert(await form().locator('[name=service_name]').inputValue()===name &&
                            await form().locator('[name=endpoint_address]').first().inputValue()===address &&
                            Number(await form().locator('[name=expected_revision]').inputValue())===revision,
                            "Enter lost service draft");
                        const currentCounts=await Promise.all(["endpoint_id","binding_selection","path_run_id"].map(field=>form().locator('[name='+field+']').count()));
                        assert(currentCounts.every((count,i)=>count===counts[i]),"Enter changed draft rows");
                        await read.goto(url+"&lang="+lang);
                        const persisted=read.locator('form[action="'+root+'/save"]');
                        assert(Number(await persisted.locator('[name=expected_revision]').inputValue())===revision &&
                            await persisted.locator('[name=service_name]').inputValue()===savedName &&
                            await persisted.locator('[name=endpoint_address]').first().inputValue()===savedAddress,
                            "Enter persisted service draft");
                    };
                    await enter('[name=service_name]');
                    await enter('[name=endpoint_address]');
                    for (const [selector,value] of scripts
                        ? [["[data-binding-node]","fixture-node-b"],["[data-binding-search]","visible-one"]]
                        : [['[name=draft_node]',"fixture-node-b"],['[name=draft_search]',"visible-one"]]) {
                        await form().locator(selector).fill(value);
                        if (scripts) {
                            const response=p.waitForResponse(r=>r.url().includes(root+"/binding-options") && r.request().method()==="GET");
                            await enter(selector);
                            assert((await response).ok(),"scripted binding lookup failed");
                            await form().locator("[data-binding-option]").first().waitFor();
                        } else {
                            await enter(selector);
                            assert(await form().locator('[name=binding_option]').count()===1,"SSR binding lookup failed");
                        }
                        const options=await form().locator(scripts?"[data-binding-results]":'[name=binding_option]').innerText();
                        assert(options.includes("fixture-node-b") && !options.includes("fixture-node-a") &&
                            (value!=="visible-one" || (options.includes("visible-one") && !options.includes("visible-two"))),
                            "binding lookup ignored its filters");
                        assert(await form().locator(scripts?"[data-binding-node]":'[name=draft_node]').inputValue()==="fixture-node-b",
                            "binding lookup lost node filter");
                    }
                    if (scripts) assert(posts===postCount,"scripted Enter submitted service");
                    const save=form().locator('button[name=draft_action][value=save]');
                    if (lang==="en") {
                        await save.focus();
                        await Promise.all([p.waitForNavigation(),save.press("Enter")]);
                    } else await Promise.all([p.waitForNavigation(),save.click()]);
                    await read.goto(url+"&lang="+lang);
                    const persisted=read.locator('form[action="'+root+'/save"]');
                    assert(Number(await persisted.locator('[name=expected_revision]').inputValue())===revision+1 &&
                        await persisted.locator('[name=service_name]').inputValue()===name &&
                        await persisted.locator('[name=endpoint_role]').first().inputValue()===role &&
                        await persisted.locator('[name=endpoint_address]').first().inputValue()===address,
                        "explicit service save missing from readback");
                }
            } finally { await context.close(); }
        }
        // Restore the sortable fixture values for the other catalog checks.
        await page.goto(url+"&lang=en");
        const form=page.locator('form[action="'+root+'/save"]');
        await form.locator('[name=service_name]').fill(id);
        await form.locator('[name=endpoint_address]').first().fill("example.invalid");
        await Promise.all([page.waitForNavigation(),form.locator('button[name=draft_action][value=save]').click()]);
    };
    const matrix = [];
    const check = async (paths) => {
        for (const lang of ["en","fa"]) for (const theme of ["light","dark"]) {
            await page.evaluate(t => localStorage.setItem("nodrix-theme",t), theme);
            await page.emulateMedia({colorScheme:theme});
            for (const [width,height] of [[1440,900],[768,1024],[390,844]]) {
                await page.setViewportSize({width,height});
                for (const path of paths) {
                    const target = new URL(base+path); target.searchParams.set("lang",lang);
                    const response = await page.goto(target.href);
                    await page.locator("main").waitFor();
                    await page.evaluate(async () => { await document.fonts.ready; });
                    const actual = await page.evaluate(() => ({
                        dir:document.documentElement.dir,
                        scroll:document.documentElement.scrollWidth,
                        theme:document.documentElement.dataset.theme,
                        font:document.fonts.check("14px Vazirmatn"),
                        current:document.querySelectorAll('#navigation nav [aria-current="page"]').length,
                        currentTabs:[...document.querySelectorAll("main nav.tabs:not([data-detail-navigation])")].map(nav=>nav.querySelectorAll('[aria-current="page"]').length),
                        detailViews:[...document.querySelectorAll("main [data-detail-views]")].map(root=>({
                            initial:root.dataset.detailInitial,
                            active:[...root.querySelectorAll(':scope > [data-detail-navigation] [aria-current="location"]')].map(a=>a.hash.slice(1)),
                            visible:[...root.querySelectorAll(":scope > [data-detail-panel]:not([hidden])")].map(panel=>panel.id),
                            panels:[...root.querySelectorAll(":scope > [data-detail-panel]")].map(panel=>panel.id)
                        }))
                    }));
                    assert(response.status()===200 && actual.scroll<=width+1 &&
                        actual.dir===(lang==="fa"?"rtl":"ltr") &&
                        actual.theme===theme && (lang!=="fa"||actual.font) &&
                        actual.current===1 && actual.currentTabs.every(n=>n===1) &&
                        actual.detailViews.every(view=>view.initial==="all"
                            ? view.active.length===0 && view.visible.length===view.panels.length
                            : view.active.length===1 && view.active[0]===view.initial &&
                              view.visible.length===1 && view.visible[0]===view.initial) &&
                        (path!=="/connectivity"||actual.currentTabs.length===2), JSON.stringify({path,lang,theme,width,actual,status:response.status()}));
                    assert(await page.locator("#panel-error").count()===0,"unexpected error on populated route");
                    matrix.push({path,lang,theme,width,scroll:actual.scroll});
                }
            }
        }
    };
    await login("fixture-owner","synthetic-panel-test-password-only");
    for (const lang of ["en","fa"]) {
        const path = "/connectivity/path-qualification";
        await page.goto(base+path+"/new?lang="+lang);
        const form = page.locator('form[action="'+path+'/preview"]');
        for (const side of ["a","b"]) {
            const picker = form.locator("[data-single-node-picker]").filter({has:page.locator("input[name=node_"+side+"]")});
            await picker.locator("[data-node-search]").focus();
            const more = picker.locator("[data-node-more]");
            await more.waitFor();
            const target = picker.locator('[data-node-choice="fixture-node-'+side+'"]');
            assert(!await target.count(),"path endpoint unexpectedly on first page");
            if (side==="b") await more.press("Enter");
            else await picker.locator("[data-node-search]").fill("save-only-current-label");
            await target.press("Enter");
            assert(await picker.locator("input[name]").inputValue()==="fixture-node-"+side,"wrong path node");
        }
        await form.locator("[name=mode]").selectOption("forward");
        await form.locator("[name=f_sender_address]").fill("192.0.2.1");
        await form.locator("[name=f_receiver_address]").fill("192.0.2.2");
        await form.locator("button.primary").click();
        const intent = JSON.parse(await page.locator('form[action="'+path+'/submit"] input[name=prepared]').inputValue());
        const dir = intent.intent.directions[0];
        assert(dir.sender.node==="fixture-node-a" && dir.receiver.node==="fixture-node-b","signed path preview changed endpoints");
    }
    await serviceEnter(false);
    await check(["/settings/users","/settings/users/operator-b","/connectivity","/connectivity/services","/connectivity/services/edit?id=fixture-service-b-one","/connectivity/connections","/connectivity/connections/group/fixture-conn-b-one"]);
    await page.goto(base+"/connectivity?lang=en");
    assert(await page.locator('form[action="/connectivity/inspect"]').count()>0,"shared state view lost Owner inspection action");
    for (const path of ["/settings/management","/connectivity/services"]) {
        await page.goto(base+path+"?lang=en");
        for (const width of [801,1049]) {
            await page.setViewportSize({width,height:900});
            const fits=await page.locator("main table[data-adaptive]").evaluate(table=>{
                const wrap=table.closest(".table-wrap");
                const rows=[...table.tBodies[0].rows];
                return rows.length>0 && wrap.scrollWidth<=wrap.clientWidth+1 && rows.every(row=>{
                    const cells=[...row.cells].filter(td=>td.hasAttribute("data-label"));
                    const values=cells.map(td=>td.firstElementChild).filter(el=>el?.offsetWidth)
                        .map(el=>el.getBoundingClientRect().left);
                    return values.length>=2 && Math.max(...values)-Math.min(...values)<=1 &&
                        cells.every(td=>td.scrollWidth<=td.clientWidth+1);
                });
            });
            assert(fits,"tablet table alignment "+path+" "+width);
        }
    }
    await page.goto(base+"/settings/users?lang=en");
    await page.locator('a[href="#add-user"]').click();
    await page.locator("#add-user [data-repeat-add]").click();
    const scope = page.locator("#add-user input[name=grant_node]").last();
    const options = page.locator("#grant-options");
    const operation = page.locator("#add-user input[name=grant_operation]").last();
    const resource = page.locator("#add-user input[name=grant_resource]").last();
    assert(await operation.inputValue()==="" && await scope.inputValue()==="" && await resource.inputValue()==="","new grant not blank");
    await operation.click();
    await options.locator('[data-value="resources"]').click();
    await scope.click();
    const nextNodes=page.locator("[data-grant-menu] button:not([role=option])");
    await nextNodes.click();
    await options.locator("[aria-selected=true]").waitFor();
    assert(await scope.inputValue()==="" && await options.locator("[aria-selected=true]").count()===1,"paging changed a grant without selection");
    await scope.fill("fixture-node-b");
    await options.locator('[data-value="fixture-node-b"]').waitFor();
    assert(await scope.inputValue()==="fixture-node-b","node suggestion changed a grant");
    await scope.press("ArrowDown");
    await scope.press("Enter");
    await resource.fill("visible-one");
    await options.locator('[data-value="address:visible-one"]').click();
    const values=await scope.evaluate(el=>Array.from(new FormData(el.form)).filter(([k])=>k.startsWith("grant_")).map(([,v])=>v));
    assert(JSON.stringify(values)===JSON.stringify(["resources","fixture-node-b","address:visible-one",""]),"chosen grant differs from submitted scope");
    await page.goto(base+"/settings/users/operator-b?lang=fa");
    const rows = page.locator("[data-repeat-list] [data-repeat-row]");
    const initial = await rows.count();
    await page.locator("[data-repeat-add]").click();
    assert(await rows.count()===initial+1,"add grant row");
    assert(await rows.last().locator("input").first().evaluate(e=>document.activeElement===e),"add grant focus");
    await rows.last().locator("[data-repeat-remove]").click();
    assert(await rows.count()===initial,"remove grant row");
    assert(await page.locator("[data-repeat-add]").evaluate(e=>document.activeElement===e),"remove grant focus");
    await logout();

    await login("operator-b","fixture-human-password-only");
    await serviceEnter(true);
    await page.setViewportSize({width:1024,height:720});
    await page.goto(base+"/human/settings?lang=en");
    const addConnection=page.locator('form:has(input[name=kind][value=connection]):has(input[name=action][value=issue])');
    const connectionID="browser-fixture-link";
    await addConnection.locator('input[name=id]').fill(connectionID);
    await addConnection.locator('select[name=channel]').selectOption("api");
    await addConnection.locator("button").click();
    const firstCredential=page.locator("#human-credential");
    await firstCredential.waitFor();
    assert(await firstCredential.evaluate(e=>e.readOnly&&!e.hasAttribute("name")),"credential became a submitted or editable field");
    const firstSecret=await firstCredential.inputValue();
    assert(firstSecret.length>0,"missing privately prepared fixture credential");
    await page.locator('a[lang=fa]').click();
    await page.locator('html[lang="fa"][dir="rtl"]').waitFor();
    assert(await page.locator("#human-credential").count()===0,"language navigation redisplayed credential");
    const firstReview=page.locator("#operation-preview");
    await firstReview.locator('input[name=confirm]').check();
    await firstReview.locator("button").click();
    await page.waitForURL("**/human/settings");
    const connectionRecord=()=>page.locator("details.record").filter({hasText:connectionID});
    assert(await connectionRecord().count()===1,"prepared connection not recorded");
    assert(await connectionRecord().locator("summary .status").evaluate(e=>e.classList.contains("s-active")),"effective state not active");
    assert(!(await page.locator("main").innerText()).includes(firstSecret),"secret present in readback");
    await check(["/human/settings","/human/nodes","/human/nodes/fixture-node-b",
        "/human/resources","/human/jobs","/human/jobs/fixture-job-b-visible-one",
        "/human/services","/human/services/edit?id=fixture-service-b-one","/human/connections","/human/connections/group/fixture-conn-b-one","/human/connections/group/fixture-conn-b-one?revision=1"]);
    const readMain=()=>page.locator("main").innerText();
    // Routed tabs select a page; the in-page detail links select a location.
    // Exercise real operator navigation instead of reading hidden panels as
    // if all sections were simultaneously visible.
    const openConnectionSection=async section=>{
        const id="connection-view-"+section;
        const link=page.locator('[data-detail-navigation] a[href="#'+id+'"]');
        const panel=page.locator("#"+id);
        await link.click();
        await panel.waitFor({state:"visible"});
        assert(await link.getAttribute("aria-current")==="location" &&
            await page.locator("[data-detail-panel]:visible").count()===1,
            "incorrect current connection section "+section);
        return panel.innerText();
    };
    assert(!(await readMain()).includes("fixture-node-a"),"foreign node in own detail");
    // Real populated tables, actual filter form, scoped cursor navigation,
    // exact detail and denial. No native engine is running in the fixture.
    await page.setViewportSize({width:390,height:844});
    for (const [path,first,second,filter] of [
        ["/human/resources","address:visible-one","address:visible-two","engine=address"],
        ["/human/jobs","fixture-job-b-visible-two","fixture-job-b-visible-one","q=visible"]
    ]) {
        await page.goto(base+path+"?lang=en&limit=1&"+filter);
        const table=page.locator("main table");
        const revealJobID=async()=>{
            if(path!=="/human/jobs")return;
            const disclosure=table.locator("tbody tr[data-operation-row] td details");
            assert(await disclosure.count()===1 && !await disclosure.evaluate(d=>d.open),"job ID not folded");
            await disclosure.locator("summary").click();
            assert(await disclosure.locator(":scope > bdi.mono").isVisible(),"job ID inaccessible");
        };
        await revealJobID();
        assert((await table.innerText()).includes(first)&&!(await table.innerText()).includes(second),"wrong first scoped row");
        const continuation=page.locator('main a[href*="cursor="]');
        assert(await continuation.count()===1,"missing scoped pagination");
        await continuation.click();
        await page.waitForFunction(()=>!document.querySelector("main[aria-busy=true]"));
        await revealJobID();
        assert((await table.innerText()).includes(second)&&!(await table.innerText()).includes(first),"wrong second scoped row");
        assert(!(await table.innerText()).includes("fixture-node-a")&&!(await table.innerText()).includes("hidden"),"foreign row in scoped table");
        assert(await page.locator('main a[href*="cursor="]').count()===0,"unexpected extra page");
        await page.goto(base+path+"?lang=fa");
        const form=page.locator("main form.inline-form");
        await form.locator('input[name=q]').fill("visible-one");
        await form.locator("button").click();
        await page.waitForFunction(()=>!document.querySelector("main[aria-busy=true]"));
        await revealJobID();
        const rows=await table.innerText();
        assert(rows.includes("visible-one")&&!rows.includes("visible-two")&&!rows.includes("hidden"),"search did not filter authorized records");
    }
    await page.goto(base+"/human/resources?lang=en");
    const verifiedRow=page.locator("main tbody tr").filter({hasText:"address:visible-one"});
    const pendingRow=page.locator("main tbody tr").filter({hasText:"address:visible-two"});
    assert((await verifiedRow.locator('td[data-label="Controller verified intent"] .status').innerText())==="Present","verified retained intent missing");
    assert((await verifiedRow.locator('td[data-label="Returned local state"]').innerText()).includes("No handback recorded"),"authority handback inferred from Controller intent");
    assert((await pendingRow.locator('td[data-label="Controller verified intent"]').innerText()).includes("Not observed"),"pending admission presented as verified intent");
    assert(await page.locator('main form[method="post"],main a[href^="/connectivity/"]').count()===0,"Owner action exposed in human state display");
    await page.goto(base+"/human/jobs?lang=en");
    await page.locator('main a[href="/human/jobs/fixture-job-b-visible-one"]').click();
    await page.waitForFunction(()=>!document.querySelector("main[aria-busy=true]"));
    assert((await readMain()).includes("fixture-job-b-visible-one"),"exact authorized detail missing");
    assert((await readMain()).includes("address:visible-one")&&(await readMain()).includes("Agent receipt")&&(await page.locator("[data-job-evidence] p").filter({hasText:/^Receipt observation · Present$/}).count())===1,"receipt evidence not rendered");
    assert(!(await readMain()).includes("synthetic retained fixture"),"raw receipt detail rendered");
    for (const path of ["/human/jobs/fixture-job-a-visible-one","/human/jobs/fixture-job-b-visible-two"]) {
        const result=await page.goto(base+path+"?lang=en");
        assert(result.status()===403&&!(await readMain()).includes("fixture-job-"),"denied detail exposed a record");
    }
    // The logical catalog changes only versioned management records.
    // Exercise the shared form, current revision and stale draft recovery.
    await page.goto(base+"/human/services?lang=en&limit=1");
    assert((await page.locator("main table").innerText()).includes("fixture-service-b-one"),"scoped service first page");
    await page.locator('main a[href*="cursor="]').click();
    await page.waitForFunction(()=>!document.querySelector("main[aria-busy=true]"));
    assert((await page.locator("main table").innerText()).includes("fixture-service-b-two"),"scoped service continuation");
    assert(!(await page.locator("main table").innerText()).includes("fixture-service-a-one"),"foreign service list");
    const serviceURL=base+"/human/services/edit?id=fixture-service-b-one&lang=en";
    for (const lang of ["en","fa"]) {
        const editURL=base+"/human/services/edit?id=fixture-service-b-one&lang="+lang;
        await page.goto(editURL);
        const form=page.locator('form[action="/human/services/save"]');
        const picker=form.locator("[data-service-binding-picker]");
        await form.locator('input[name=service_name]').fill("Unsaved picker draft");
        for (const [selector,value] of [["[data-binding-node]","fixture-node-b"],["[data-binding-search]","visible-one"]]) {
            await picker.locator(selector).fill(value);
            const response=page.waitForResponse(r=>r.url().includes("/human/services/binding-options") && r.request().method()==="GET");
            await picker.locator(selector).press("Enter");
            assert((await response).ok(),"binding lookup failed");
            await picker.locator("[data-binding-option]").first().waitFor();
            assert(await picker.locator("[data-binding-option]").count()>0,"binding lookup returned no options");
            assert(await form.locator('input[name=service_name]').inputValue()==="Unsaved picker draft","lookup lost draft");
            assert(await form.locator('input[name=expected_revision]').inputValue()==="1","lookup changed expected revision");
            const check=await page.context().newPage();
            try {
                await check.goto(editURL);
                assert(await check.locator('form[action="/human/services/save"] input[name=expected_revision]').inputValue()==="1","lookup saved revision");
                assert(await check.locator('form[action="/human/services/save"] input[name=service_name]').inputValue()!=="Unsaved picker draft","lookup persisted draft");
            } finally { await check.close(); }
        }
    }
    await page.goto(serviceURL);
    const serviceForm=page.locator('form[action="/human/services/save"]');
    assert(await serviceForm.count()===1,"service editor not available");
    const other=await page.context().newPage();
    try {
        await other.goto(serviceURL);
        const otherForm=other.locator('form[action="/human/services/save"]');
        await otherForm.locator('input[name=service_name]').fill("Browser current logical fixture");
        await otherForm.locator('button.primary').click();
        await other.waitForURL("**/human/services/edit?id=fixture-service-b-one");
        assert((await other.locator("#operation-notice").innerText()).includes("Service revision saved."),"service save not confirmed");
        await serviceForm.locator('input[name=service_name]').fill("Browser stale logical draft");
        await serviceForm.locator('button.primary').click();
        assert(await page.locator("#panel-error").count()===1,"stale service revision not reported");
        assert(await serviceForm.locator('input[name=service_name]').inputValue()==="Browser stale logical draft","stale draft lost");
        assert((await readMain()).includes("Browser current logical fixture"),"current service readback lost");
        await page.locator('button[lang=fa]').click();
        assert(await page.locator("html").getAttribute("dir")==="rtl","catalog language not changed");
        assert(await serviceForm.locator('input[name=service_name]').inputValue()==="Browser stale logical draft","draft lost on locale switch");
    } finally { await other.close(); }
    await page.goto(serviceURL+"&revision=1");
    assert(await serviceForm.count()===0,"historical revision editable");
    const foreignService=await page.goto(base+"/human/services/edit?id=fixture-service-cross&lang=en");
    assert(foreignService.status()===403&&!(await readMain()).includes("fixture-node-a"),"foreign service dependencies rendered");
    await page.goto(base+"/human/resources?lang=en");
    await page.locator('main a[href^="/human/services?attach="]').first().click();
    await page.waitForFunction(()=>!document.querySelector("main[aria-busy=true]"));
    await page.locator('main a.primary[href^="/human/services/edit"]').click();
    await page.waitForFunction(()=>!document.querySelector("main[aria-busy=true]"));
    assert(await serviceForm.locator('input[name=binding_selection]').count()===1,"contextual exact binding lost");
    await serviceForm.locator('input[name=service_id]').fill("fixture-service-new-operator-b");
    await serviceForm.locator('input[name=service_name]').fill("Browser new logical fixture");
    await serviceForm.locator('button.primary').click();
    await page.waitForURL("**/human/services/edit?id=fixture-service-new-operator-b");
    assert((await readMain()).includes("fixture-job-b-visible-one"),"new service binding not recorded");
    // Current and historical connection membership share the Owner's
    // evidence renderer, without exposing Owner-only controls.
    await page.goto(base+"/human/connections?lang=en&limit=1");
    assert((await page.locator("main table").innerText()).includes("fixture-conn-b-one"),"scoped connection first page");
    await page.locator('main a[href*="cursor="]').click();
    await page.waitForFunction(()=>!document.querySelector("main[aria-busy=true]"));
    assert((await page.locator("main table").innerText()).includes("fixture-conn-b-two"),"scoped connection second page");
    await page.goto(base+"/human/connections/group/fixture-conn-b-one?lang=en");
    assert((await readMain()).includes("2 / 2"),"current connection revision");
    assert(await page.locator('main form[method=post], main a[href^="/connectivity/"], main a[href^="/operations/"]').count()===0,"Owner action exposed");
    await openConnectionSection("members");
    await page.locator('main input[name=revision]').fill("1");
    await page.locator('main form.inline-form button').click();
    await page.waitForFunction(()=>!document.querySelector("main[aria-busy=true]"));
    assert((await readMain()).includes("fixture-conn-b-one original")&&(await readMain()).includes("1 / 2"),"historical connection revision");
    await page.locator('a[lang=fa]').click();
    await page.locator('html[lang="fa"][dir="rtl"]').waitFor();
    assert((await readMain()).includes("fixture-conn-b-one original"),"history lost on locale change");
    const deniedConnection=await page.goto(base+"/human/connections/group/fixture-conn-cross?lang=en");
    assert(deniedConnection.status()===403&&!(await readMain()).includes("fixture-node-a"),"foreign connection evidence rendered");
    // Exercise mobile navigation and actual form review/confirmation, not
    // merely synthetic markup. Only the fixture's human settings are changed.
    await page.setViewportSize({width:390,height:844});
    await page.goto(base+"/human/settings?lang=en");
    await page.locator("#nav-toggle").click();
    assert(await page.locator("#nav-toggle").getAttribute("aria-expanded")==="true","mobile menu did not expand");
    await page.locator('nav a[href="/human/nodes"]').click();
    await page.waitForURL("**/human/nodes");
    await page.goto(base+"/human/settings?lang=en");
    const channels = page.locator('form:has(input[name=kind][value=channels])');
    await channels.locator('input[name=api_enabled]').uncheck();
    await channels.locator("button").click();
    const review = page.locator("#operation-preview");
    await review.waitFor();
    assert(await review.locator('input[name=confirm][required]').count()===1,"explicit confirmation missing");
    const revision = await review.locator('input[name=prepared]').inputValue();
    await review.locator('input[name=confirm]').check();
    await review.locator("button").click();
    await page.waitForURL("**/human/settings");
    assert(!await channels.locator('input[name=api_enabled]').isChecked(),"channel change not reflected");
    assert(await channels.locator('input[name=mcp_enabled]').isChecked(),"unselected channel changed");
    await page.goto(base+"/human/settings?lang=en&prepared="+encodeURIComponent(revision));
    assert((await page.locator("#operation-preview").innerText()).includes("This exact change was recorded."),"recorded review not distinguished");
    assert(await page.locator('#operation-preview input[name=confirm]').count()===0,"recorded review offers repeat confirmation");
    await page.goto(base+"/human/settings?lang=en");
    await channels.locator('input[name=api_enabled]').check();
    await channels.locator("button").click();
    await review.locator('input[name=confirm]').check();
    await review.locator("button").click();
    await page.waitForURL("**/human/settings");
    assert(await channels.locator('input[name=api_enabled]').isChecked(),"channel re-enable not reflected");
    // Exercise the existing connection edit/rotate/revoke forms against the
    // disposable fixture. Never print either synthetic bearer value.
    const openConnection=async () => {
        const record=connectionRecord();
        if (!await record.evaluate(e=>e.open)) await record.locator("summary").click();
        return record.locator("form");
    };
    let connection=await openConnection();
    await connection.locator('select[name=action]').selectOption("issue");
    await connection.locator("button").click();
    const nextSecret=await page.locator("#human-credential").inputValue();
    assert(nextSecret.length>0&&nextSecret!==firstSecret,"rotation did not prepare a different credential");
    await review.locator('input[name=confirm]').check();
    await review.locator("button").click();
    await page.waitForURL("**/human/settings");
    connection=await openConnection();
    await connection.locator('select[name=action]').selectOption("edit");
    await connection.locator('select[name=access_expiry_mode]').selectOption("date");
    await connection.locator('input[name=expires_at]').fill("2020-01-01T00:00:00Z");
    await connection.locator("button").click();
    await review.locator('input[name=confirm]').check();
    await review.locator("button").click();
    await page.waitForURL("**/human/settings");
    assert(await connectionRecord().locator("summary .status").evaluate(e=>e.classList.contains("s-expired")),"expiry readback");
    connection=await openConnection();
    await connection.locator('select[name=action]').selectOption("revoke");
    await connection.locator("button").click();
    await review.locator('input[name=confirm]').check();
    await review.locator("button").click();
    await page.waitForURL("**/human/settings");
    assert(await connectionRecord().locator("summary .status").evaluate(e=>e.classList.contains("s-revoked")),"revocation readback");
    assert(!(await page.locator("main").innerText()).includes(nextSecret),"rotated secret present in readback");
    await logout();
    await login("fixture-owner","synthetic-panel-test-password-only");
    await page.goto(base+"/settings/users/operator-b?lang=fa");
    assert(await connectionRecord().locator("summary .status").evaluate(e=>e.classList.contains("s-revoked")),"owner readback disagrees");
    // A save-only operator may have an exact previously prepared document,
    // even though the current independent detail operation is not granted.
    // Submit only synthetic fixture inputs, through an ordinary browser POST.
    await logout();
    await login("operator-c","fixture-human-password-only");
    await page.setViewportSize({width:390,height:844});
    await page.goto(base+"/human/services/edit?lang=en");
    const writer=await page.locator('form[action="/human/services/save"] input[name=writer_generation]').inputValue();
    const csrf=await page.locator('form[action="/logout"] input[name=csrf]').inputValue();
    const submitPrepared=async (path, fields) => {
        const [response]=await Promise.all([
            page.waitForNavigation(),
            page.evaluate(({path,fields})=>{
                const form=document.createElement("form");
                form.method="post"; form.action=path;
                for (const [name,value] of Object.entries(fields)) {
                    const input=document.createElement("input");
                    input.type="hidden"; input.name=name; input.value=value;
                    form.append(input);
                }
                document.body.append(form);
                form.requestSubmit();
            },{path,fields:{...fields,csrf,writer_generation:writer,expected_revision:"1"}})
        ]);
        assert(response.status()===409,"prepared stale catalog request was not rejected");
    };
    const checkDraft=async (path, field, attempted, current) => {
        const form=page.locator('form[action="'+path+'"]');
        assert(await form.count()===1,"save-only draft form missing");
        assert(await form.locator('[name="'+field+'"]').inputValue()===attempted,"attempted value lost");
        assert(await form.locator('input[name=expected_revision]').inputValue()==="1","expected revision advanced");
        assert(!(await readMain()).includes(current),"unauthorized current observation");
        assert((await page.locator("#panel-error").innerText()).includes("Current record could not be read"),"missing readback limitation");
        const response=await Promise.all([page.waitForNavigation(),page.locator('button[lang=fa]').click()]);
        assert(response[0].status()===409&&await page.locator("html").getAttribute("dir")==="rtl","save-only locale recovery failed");
        assert(await form.locator('[name="'+field+'"]').inputValue()===attempted,"localized draft lost");
        assert(await form.locator('input[name=expected_revision]').inputValue()==="1","localized revision advanced");
        assert(!(await readMain()).includes(current),"localized unauthorized observation");
        assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),"save-only draft overflow");
    };
    await submitPrepared("/human/services/save?lang=en",{service_id:"fixture-save-only",service_name:"Browser stale save-only service",existing:"yes"});
    await checkDraft("/human/services/save","service_name","Browser stale save-only service","Save-only current service");
    await submitPrepared("/human/nodes/fixture-node-a/metadata?lang=en",{group_id:"browser-stale-save-only",label_key:"browser",label_value:"Browser stale metadata"});
    await checkDraft("/human/nodes/fixture-node-a/metadata","group_id","browser-stale-save-only","save-only-current-label");
    await logout();
    await login("operator-d","fixture-human-password-only");
    const workflow="/human/connections/workflow/fixture-reviewed-connection";
    await check(["/human/connections",workflow]);
    await page.goto(base+workflow+"?lang=en");
    assert((await openConnectionSection("history")).includes("fixture-reviewed-stage") &&
        (await openConnectionSection("members")).includes("Native runtime"),"complete authorized read missing");
    assert(await page.locator('main form[method=post],main a[href^="/operations/"],main a[href^="/connectivity/"]').count()===0,"Owner control in human workflow history");
    await logout();
    await login("operator-e","fixture-human-password-only");
    await page.goto(base+workflow+"?lang=en");
    assert((await openConnectionSection("history")).includes("fixture-reviewed-stage") &&
        (await openConnectionSection("members")).includes("Read unavailable") &&
        !(await page.locator("main").textContent()).includes("Native runtime"),"independent history read");
    await openConnectionSection("history");
    await page.locator('a[lang=fa]').click();
    await page.locator('html[lang="fa"][dir="rtl"]').waitFor();
    assert((await openConnectionSection("history")).includes("fixture-reviewed-stage")&&await page.locator("html").getAttribute("dir")==="rtl","localized independent history");
    await logout();
    await login("operator-f","fixture-human-password-only");
    await page.goto(base+workflow+"?lang=en");
    assert((await openConnectionSection("members")).includes("Native runtime") &&
        (await openConnectionSection("history")).includes("Read unavailable") &&
        !(await page.locator("main").textContent()).includes("fixture-reviewed-stage"),"independent member evidence");
    await logout();
    await login("fixture-owner","synthetic-panel-test-password-only");
    assert(errors.length===0,JSON.stringify(errors));
    await page.setViewportSize({width:1024,height:720});
    await page.goto(base+"/settings/users/operator-b?lang=fa");
    return {matrixCount:matrix.length,noOverflow:matrix.every(v=>v.scroll<=v.width+1),repeatRowsAndFocus:true,mobileNavigation:true,channelReviewReadback:true,recordedReview:true,populatedLinkedConnection:true,populatedScopedResourcesJobs:true,scopedPaginationSearchDetail:true,independentRetainedStates:true,ownerActionsPreserved:true,logicalCatalog:true,logicalCatalogDraftRecovery:true,saveOnlyDraftRecovery:true,contextualLogicalAssociation:true,scopedConnectionCatalog:true,independentWorkflowHistory:true,linkedIssueRotationExpiryRevocation:true,ownerReadback:true,secretNotRepeated:true,errors};
}
