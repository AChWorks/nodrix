// Private operational-workspace.sh browser fixture only.
export async function validateFRPBrowser(page, base) {
    page.setDefaultTimeout(5000);
    await page.goto(base+"/login");
    await page.locator('input[name=owner]').fill("fixture-owner");
    await page.locator('input[name=password]').fill("synthetic-panel-test-password-only");
    await page.locator('form[action="/login"] button').click();
    await page.waitForURL(u => !u.pathname.endsWith("/login"));
    const serverForm="/operations/new?engine=frp&node=fixture-frp-server";
    const stlForm="/operations/new?engine=stl&node=fixture-frp-server";
    const connectivity="/connectivity?engine=frp&node=fixture-frp-server&lang=en";
    await page.goto(base+connectivity);
    const doctor=await page.locator('a[href^="/connectivity/diagnosis?"]').first().getAttribute("href");
    await page.goto(base+doctor);
    const choice=await page.locator('a[href^="/connectivity/diagnosis/frp?"]').first().getAttribute("href");
    await page.goto(base+choice);
    const other=await page.locator('a[href*="other="]').first().getAttribute("href");
    await page.goto(base+other);
    await page.locator('select[name=proxy]').selectOption("web");
    await page.locator('form[action="/connectivity/diagnosis/frp"] button[type=submit], form[action="/connectivity/diagnosis/frp"] button.primary').click();
    await page.waitForURL(u=>u.searchParams.get("proxy")==="web");
    const result=page.url();
    if (!(await page.locator("main").innerText()).includes("Historical / offline registration")) throw Error("missing historical FRP report");
    const matrix=[];
    for (const lang of ["en","fa"]) for (const theme of ["light","dark"]) {
        await page.evaluate(t=>localStorage.setItem("nodrix-theme",t),theme);
        await page.emulateMedia({colorScheme:theme});
        for (const [width,height] of [[1440,900],[768,1024],[390,844]]) {
            await page.setViewportSize({width,height});
            for(const route of [serverForm,result,stlForm]){
                const u=new URL(route,base);u.searchParams.set("lang",lang);
                const response=await page.goto(u.toString());
                await page.locator("main").waitFor();
                await page.evaluate(()=>document.fonts.ready);
                if(route===serverForm) await page.locator('select[name=role]').selectOption("client");
                if(route===stlForm) await page.locator('select[name=backend]').selectOption("gre-fou");
                const actual=await page.evaluate(()=>({dir:document.documentElement.dir,scroll:document.documentElement.scrollWidth,theme:document.documentElement.dataset.theme,font:document.fonts.check("14px Vazirmatn")}));
                if(response.status()!==200||actual.scroll>width+1||actual.dir!==(lang==="fa"?"rtl":"ltr")||actual.theme!==theme||(lang==="fa"&&!actual.font))
                    throw Error(JSON.stringify({route:u.pathname,lang,theme,width,actual,status:response.status()}));
                matrix.push({route:u.pathname,lang,theme,width,scroll:actual.scroll});
            }
        }
    }
    await page.setViewportSize({width:1024,height:720});
    await page.goto(base+serverForm+"&lang=en");
    const role=page.locator('select[name=role]');
    const server=page.locator('[data-operation-when="role:server"]');
    const client=page.locator('[data-operation-when="role:client"]');
    if(!await server.isVisible()||await client.isVisible()||await client.locator('input[name=frp_server]').isEnabled())throw Error("initial FRP role");
    await server.locator("[data-repeat-add]").click();
    if(await server.locator("[data-repeat-row]").count()!==2)throw Error("range add");
    await server.locator("[data-repeat-remove]").last().click();
    await role.selectOption("client");
    if(await server.isVisible()||!await client.isVisible()||await server.locator('input[name=frp_control]').isEnabled())throw Error("role switch");
    await client.locator("[data-repeat-add]").click();
    if(await client.locator("[data-repeat-row]").count()!==2)throw Error("proxy add");
    await client.locator('input[name=frp_proxy_name]').first().fill("browser-web");
    await client.locator('input[name=frp_proxy_name]').last().fill("browser-dns");
    await client.locator("[data-repeat-remove]").last().click();
    if(await client.locator('input[name=frp_proxy_name]').first().inputValue()!=="browser-web")throw Error("proxy removal lost sibling");
    await page.goto(base+stlForm+"&lang=en");
    const udp=page.locator('input[name=udp_port]');
    if(await udp.isVisible()||await udp.isEnabled())throw Error("GRE shows FOU port");
    await page.locator('select[name=backend]').selectOption("gre-fou");
    if(!await udp.isVisible()||!await udp.isEnabled()||!await udp.evaluate(e=>e.required))throw Error("FOU port hidden");
    await udp.fill("55347");
    await page.locator('select[name=backend]').selectOption("ipip");
    if(await udp.isVisible()||await udp.isEnabled())throw Error("IPIP retained active FOU port");
    await page.goto(result);
    return {matrix,roleSwitch:true,rangeRows:true,proxyRows:true,fouPort:true,result};
}
