// Actual embedded presentation fixture; no login, database, secret or POST.
export async function validateAccessBrowser(page, base) {
    page.setDefaultTimeout(5000);
    const states=["list","empty","detail","issue","language","revoke"];
    const errors=[];
    page.on("pageerror",error=>errors.push(String(error)));
    const matrix=[];
    for (const lang of ["en","fa"]) for (const theme of ["light","dark"]) {
        await page.goto(base+"?lang="+lang+"&state=list");
        await page.evaluate(t=>localStorage.setItem("nodrix-theme",t),theme);
        await page.emulateMedia({colorScheme:theme});
        for(const [width,height] of [[1440,900],[768,1024],[390,844]]) {
            await page.setViewportSize({width,height});
            for(const state of states) {
                const response=await page.goto(base+"?lang="+lang+"&state="+state);
                await page.locator("main").waitFor();
                await page.evaluate(()=>document.fonts.ready);
                const actual=await page.evaluate(()=>({dir:document.documentElement.dir,scroll:document.documentElement.scrollWidth,theme:document.documentElement.dataset.theme,font:document.fonts.check("14px Vazirmatn")}));
                if(response.status()!==200||actual.scroll>width+1||actual.dir!==(lang==="fa"?"rtl":"ltr")||actual.theme!==theme||(lang==="fa"&&!actual.font))
                    throw Error(JSON.stringify({state,lang,theme,width,actual,status:response.status()}));
                const bearer=page.locator("#access-credential");
                if(await bearer.count()!==(state==="issue"?1:0))throw Error("unexpected credential visibility");
                if(state==="issue"&&await bearer.evaluate(e=>e.hasAttribute("name")||!e.readOnly))throw Error("credential is a submitted field or editable");
                if(state==="issue"||state==="language"||state==="revoke") {
                    if(await page.locator('input[name=confirm][required]').count()!==1)throw Error("explicit confirmation absent");
                }
                matrix.push({state,lang,theme,width,scroll:actual.scroll});
            }
        }
    }
    await page.setViewportSize({width:390,height:844});
    await page.goto(base+"?lang=fa&state=detail");
    if(await page.locator("#api-endpoint").inputValue()!=="https://localhost:9443/v1/api" ||
        await page.locator("#mcp-endpoint").inputValue()!=="https://localhost:9443/mcp")
        throw Error("bound endpoints missing");
    const test=page.locator("#test-permissions");
    await test.locator("summary").click();
    await test.locator("[name=test_operation]").click();
    await page.locator('#grant-options [data-value="nodes"]').click();
    if(!await test.locator("[name=test_action]").evaluate(e=>e.readOnly))throw Error("incorrect test scope");
    await test.locator("summary").click();
    const picker=page.locator("[data-expiry-picker] input");
    const exact=page.locator("input[name=expires_at]");
    await page.locator('[name=access_expiry_mode]').selectOption("date");
    await picker.fill("2027-01-02T03:04");
    await picker.blur();
    if(await exact.inputValue()!=="2027-01-02T03:04:00Z")throw Error("UTC picker changed instant");
    const offset="2027-01-02T06:34:00+03:30";
    await exact.fill(offset);
    if(await exact.inputValue()!==offset || !(await picker.inputValue()).startsWith("2027-01-02T03:04"))
        throw Error("exact offset lost");
    const rows=page.locator("[data-repeat-row]");
    const initial=await rows.count();
    await page.locator("[data-repeat-add]").click();
    if(await rows.count()!==initial+1||!await rows.last().locator("input").first().evaluate(e=>document.activeElement===e))throw Error("add row / focus failed");
    // Exercise the actual choices in a dynamic row, not just the data source.
    const options=page.locator("#grant-options");
    const operation=rows.last().locator("[name=grant_operation]");
    const node=rows.last().locator("[name=grant_node]");
    const resource=rows.last().locator("[name=grant_resource]");
    const action=rows.last().locator("[name=grant_action]");
    const chooseOperation=async value=>{
        await operation.click();
        await options.locator('[data-value="'+value+'"]').click();
    };
    const offered=async()=>options.locator("[role=option]").evaluateAll(os=>os.map(o=>o.dataset.value));
    await chooseOperation("instance_lifecycle_preview");
    await action.click();
    if((await offered()).join()!=="start,stop,restart,detach,adopt,remove,*")throw Error("wrong lifecycle actions");
    await options.locator('[data-value="restart"]').click();
    if(await action.inputValue()!=="restart")throw Error("native action selection failed");
    await chooseOperation("creation_pair_preview");
    await action.click();
    if(await action.inputValue()!==""||(await offered()).join()!==",ensure,*")throw Error("stale or invalid pair action");
    await options.locator('[data-value="*"]').click();
    await chooseOperation("operation_preview");
    if(await action.inputValue()!=="")throw Error("wildcard inherited by another operation");
    await action.fill("config");
    await action.press("ArrowDown");
    await action.press("Enter");
    if(await action.inputValue()!=="configuration_apply")throw Error("filtered action keyboard selection failed");
    await chooseOperation("nodes");
    if(!await action.evaluate(a=>a.readOnly&&a.value===""&&new FormData(a.form).getAll("grant_action").length===a.form.querySelectorAll("[name=grant_operation]").length))
        throw Error("actionless row lost alignment");
    await operation.fill("future_command");
    await operation.press("Tab");
    await action.fill("future_action");
    await action.press("Escape");
    if(await action.inputValue()!=="future_action")throw Error("manual action lost");
    await operation.click();
    await options.locator('[data-value="recovery_backup"]').click();
    await node.fill("manual-id");
    await page.waitForFunction(()=>{const m=document.querySelector("[data-grant-menu]");return m.querySelector("[role=status]").textContent===m.dataset.failed;});
    await node.press("Escape");
    await resource.click();
    const catalog=options.locator('[data-value^="backup_catalog:"]');
    await catalog.waitFor();
    if(!await catalog.evaluate(el=>el.scrollHeight<=el.clientHeight+1 && el.scrollWidth<=el.clientWidth+1))
        throw Error("long grant choice clipped");
    await catalog.click();
    if(await operation.inputValue()!=="recovery_backup"||await node.inputValue()!=="manual-id"||
        await resource.inputValue()!=="backup_catalog:"+"a".repeat(64)||
        await rows.first().locator("[name=grant_operation]").inputValue()!=="nodes")
        throw Error("grant picker changed an unrelated field or lost exact input");
    await operation.fill("nodes");
    await operation.press("ArrowDown");
    await operation.press("Enter");
    if(await operation.inputValue()!=="nodes"||await options.isVisible())throw Error("keyboard choice did not commit");
    await operation.click();
    await operation.press("Escape");
    if(await options.isVisible()||await operation.inputValue()!=="nodes")throw Error("escape changed a grant");
    await node.click();
    await options.locator('[data-value="*"]').click();
    if(await node.inputValue()!=="*"||await resource.inputValue()!=="backup_catalog:"+"a".repeat(64))
        throw Error("explicit wildcard escaped its field");
    await page.route("**/connectivity/connections/node-options*",route=>route.fulfill({json:{items:["node-7"],names:{"node-7":"Edge"}}}),{times:1});
    await node.fill("Edge");
    const named=options.locator('[data-value="node-7"]');
    await named.waitFor();
    if(!await named.evaluate(e=>e.textContent.includes("Edge") && e.textContent.includes("node-7")))throw Error("node identity missing");
    await named.click();
    if(await node.inputValue()!=="node-7")throw Error("name submitted instead of ID");
    await node.fill("*");
    await node.press("Escape");
    // A late reply for another row must never populate the current list.
    // Hold one synthetic read past cancellation, even if the transport
    // normally discards aborted responses. Wait for its microtasks to run.
    await page.evaluate(()=>{
        const original=window.fetch;
        window.fetch=(url,init)=>{
            window.fetch=original;
            if(new URL(url,location.href).pathname!=="/connectivity/connections/node-options")
                throw Error("unexpected grant read");
            return new Promise(resolve=>{
                window.finishNodeRead=()=>{
                    if(!init.signal.aborted) throw Error("old grant read not cancelled");
                    resolve(Response.json({items:["stale-node"]}));
                };
            });
        };
    });
    await node.click();
    await page.waitForFunction(()=>typeof window.finishNodeRead==="function");
    await rows.first().locator("[name=grant_operation]").click();
    await options.locator('[data-value="nodes"]').waitFor();
    await page.evaluate(async()=>{
        window.finishNodeRead();
        delete window.finishNodeRead;
        await new Promise(resolve=>requestAnimationFrame(resolve));
    });
    if(await options.locator('[data-value="stale-node"]').count()||await node.inputValue()!=="*")
        throw Error("stale suggestion crossed grant rows");
    await rows.first().locator("[name=grant_operation]").press("Escape");
    await rows.last().locator("[data-repeat-remove]").click();
    if(await rows.count()!==initial||!await page.locator("[data-repeat-add]").evaluate(e=>document.activeElement===e))throw Error("remove row / focus failed");
    if(errors.length)throw Error(JSON.stringify(errors));
    await page.setViewportSize({width:1024,height:720});
    await page.goto(base+"?lang=fa&state=detail");
    return {matrixCount:matrix.length,noOverflow:matrix.every(v=>v.scroll<=v.width+1),repeatRows:true,explicitConfirmation:true,secretNotSubmitted:true,errors};
}
