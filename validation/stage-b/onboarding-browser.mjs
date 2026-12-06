// Presentation-only synthetic fixture: no forms are submitted, no host
// credentials are entered, no controller, network or SSH effects.
export async function validateOnboardingBrowser(page, base) {
    page.setDefaultTimeout(5000);
    const states=["onboarding_new","onboarding_previewed","onboarding_prepared","onboarding_submitted","onboarding_observation_unconfirmed","onboarding_native_verified"];
    const errors=[];
    page.on("pageerror",error=>errors.push(String(error)));
    const matrix=[];
    for (const lang of ["en","fa"]) for (const theme of ["light","dark"]) {
        await page.goto(base+"?lang="+lang+"&state=onboarding_new");
        await page.evaluate(t=>localStorage.setItem("nodrix-theme",t),theme);
        await page.emulateMedia({colorScheme:theme});
        for (const [width,height] of [[1440,900],[768,1024],[390,844]]) {
            await page.setViewportSize({width,height});
            for (const state of states) {
                const u=new URL(base);
                u.searchParams.set("lang",lang);
                u.searchParams.set("state",state);
                const response=await page.goto(u.toString());
                await page.locator("main").waitFor();
                await page.evaluate(()=>document.fonts.ready);
                const actual=await page.evaluate(()=>({dir:document.documentElement.dir,scroll:document.documentElement.scrollWidth,theme:document.documentElement.dataset.theme,font:document.fonts.check("14px Vazirmatn")}));
                if(response.status()!==200||actual.scroll>width+1||actual.dir!==(lang==="fa"?"rtl":"ltr")||actual.theme!==theme||(lang==="fa"&&!actual.font))
                    throw Error(JSON.stringify({state,lang,theme,width,actual,status:response.status()}));
                if(state==="onboarding_native_verified" && await page.locator('input[name=action][value=submit],input[name=action][value=connect]').count()) throw Error("verified state contains install action");
                matrix.push({state,lang,theme,width,scroll:actual.scroll});
            }
        }
    }
    await page.setViewportSize({width:390,height:844});
    await page.goto(base+"?lang=fa&state=onboarding_new");
    const target=page.locator('select[name=target_mode]'),jump=page.locator('select[name=jump_mode]');
    const tp=page.locator('input[name=target_password]'),tk=page.locator('textarea[name=target_key]'),js=page.locator('select[name=jump_saved]'),jp=page.locator('input[name=jump_password]');
    if(!await tp.isVisible()||await tk.isVisible()||await tk.isEnabled())throw Error("initial target form state");
    await target.selectOption("key");
    await jump.selectOption("saved");
    if(await tp.isVisible()||await tp.isEnabled()||!await tk.isVisible()||!await tk.isEnabled()||await jp.isVisible()||await jp.isEnabled()||!await js.isVisible())throw Error("independent conditional auth fields");
    const fields=await target.evaluate(e=>Array.from(new FormData(e.form).keys()));
    if(fields.includes("target_password")||fields.includes("jump_password")||fields.includes("jump_key")||!fields.includes("target_key")||!fields.includes("jump_saved"))throw Error("inactive field included in form");
    if(errors.length)throw Error(JSON.stringify(errors));
    await page.setViewportSize({width:1024,height:720});
    await page.goto(base+"?lang=fa&state=onboarding_new");
    return {matrixCount:matrix.length, noOverflow:matrix.every(v=>v.scroll<=v.width+1),authSelection:true,verifiedState:true,errors};
}
