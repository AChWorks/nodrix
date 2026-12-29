// Read-only previews against the caller's isolated fixture; never confirm.
export async function validateConnectionKeyboardBrowser(page, base, path, nodes) {
    const state=await page.context().storageState();
    const errors=[];
    const check=(ok,msg)=>{if(!ok)throw Error(msg);};
    for(const scripts of [true,false]){
        const context=await page.context().browser().newContext({storageState:state,javaScriptEnabled:scripts});
        const p=await context.newPage();
        p.setDefaultTimeout(8000);
        p.on("pageerror",e=>errors.push(String(e)));
        try {
            for(const lang of ["en","fa"])for(const transfer of ["backhaul:tcp","frp"]){
                const query=new URLSearchParams({lang,workflow_id:`keyboard-${scripts}-${lang}-${transfer.replace(":","-")}`,node_a:nodes[0],node_b:nodes[1],connectivity:"new",mode:"gre",transfer});
                await p.goto(base+path+"/new?"+query);
                const form=p.locator("[data-connection-selection]");
                const field=name=>form.locator(`[name="${name}"]`);
                await field("name").fill(`Keyboard ${lang}`);
                for(const [name,value] of Object.entries({underlay_a:"192.0.2.11",underlay_b:"192.0.2.12",prefix_a:"10.211.0.1/30",prefix_b:"10.211.0.2/30",control_port:"26941",credential_a:"fixture",credential_b:"fixture"}))
                    await field(name).fill(value);
                const kind=transfer==="frp"?"proxy":"mapping";
                const first=kind==="proxy"?"proxy_name":"entry";
                const fillRow=async(i,n)=>{
                    if(kind==="proxy"){
                        await field("proxy_name").nth(i).fill("proxy-"+n);
                        await field("proxy_backend").nth(i).fill(`127.0.0.1:${18880+n}`);
                        await field("proxy_port").nth(i).fill(String(26940+n));
                    }else{
                        await field("entry").nth(i).fill(`192.0.2.11:${26940+n}`);
                        await field("backend").nth(i).fill(`127.0.0.1:${18880+n}`);
                    }
                };
                await fillRow(0,1);
                if(!scripts) check(!await form.locator("[data-repeat-add]").first().isVisible(),"script-only control visible without script");
                if(scripts) await form.locator("[data-repeat-add]").first().click();
                else await Promise.all([p.waitForNavigation(),form.locator(`[name=row_action][value="${kind}:add"]`).click()]);
                check(await field(first).count()===2,"add did not retain and append rows");
                await fillRow(1,2);
                // Enter in an ordinary text field, with no click on Review.
                await Promise.all([p.waitForNavigation(),field("name").press("Enter")]);
                check(await p.locator('input[name=prepared]').count()===1,"Enter did not open native review");
                const back=p.locator(`form[action="${path}/preview"].compact-form`);
                await Promise.all([p.waitForNavigation(),back.locator("button").click()]);
                check(await field(first).count()===2,"back to edit lost rows");
                check((await field(first).nth(1).inputValue())===(kind==="proxy"?"proxy-2":"192.0.2.11:26942"),"second row changed");
                if(scripts) await form.locator("[data-repeat-remove]").first().click();
                else await Promise.all([p.waitForNavigation(),form.locator(`[name=row_action][value="${kind}:remove:0"]`).click()]);
                check(await field(first).count()===1,"remove did not retain one row");
                check((await field(first).first().inputValue())===(kind==="proxy"?"proxy-2":"192.0.2.11:26942"),"remove changed remaining row");
                // A staged path uses a fixed destination outside the picker.
                // The interactive preview and goal controls must still initialize.
                await Promise.all([p.waitForNavigation(),form.locator('[name=path_action][value="add"]').click()]);
                check(await field("node_b").getAttribute("readonly")!==null && await field("node_b").inputValue()===nodes[1],"shared destination changed");
                if(scripts){
                    check(await form.locator("[data-link-goals]").isVisible(),"staged path goals unavailable");
                    check(await form.locator("[data-intent-b]").textContent()===nodes[1],"fixed destination absent from preview");
                    await form.locator('[data-link-goal="direct"]').click();
                    check(await form.locator("[data-link-engine-required]").isVisible(),"incomplete engine selection expected");
                }
                await Promise.all([p.waitForNavigation(),form.locator('[name=path_action][value="discard"]').click()]);
                check(await field("name").inputValue()===`Keyboard ${lang}`,"discard lost previous path");
                await field("connectivity").selectOption("direct");
                if(scripts) {
                    await form.evaluate(f=>f.requestSubmit());
                    check(await form.locator("[data-link-conflict]").isVisible(),"path change bypassed type conflict");
                    await form.locator("[data-link-change]").click();
                    await Promise.all([p.waitForNavigation(),form.evaluate(f=>f.requestSubmit())]);
                }
                else await Promise.all([p.waitForNavigation(),field("name").press("Enter")]);
                check(await p.locator('input[name=prepared]').count()===0,"changed selection opened review");
                check(await field("name").inputValue()===`Keyboard ${lang}`,"changed selection lost draft");
                await Promise.all([p.waitForNavigation(),form.locator('button[formaction$="/suggest"]').first().click()]);
                check(await p.locator('input[name=prepared]').count()===0 && await field("name").inputValue()===`Keyboard ${lang}`,"explicit reconfigure lost draft or opened review");
            }
        } finally {
            await context.close();
        }
    }
    check(errors.length===0,JSON.stringify(errors));
    return {ownerOrHuman:path,englishPersian:true,scriptAndNoScript:true,implicitReview:true,rowsAndBack:true,changedGuard:true,errors};
}
