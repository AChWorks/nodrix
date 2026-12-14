// Presentation-only synthetic fixture: no forms are submitted, no host
// credentials are entered, no controller, network or SSH effects.
export async function validateOnboardingBrowser(page, base) {
    page.setDefaultTimeout(5000);
    const states=["onboarding_new","onboarding_previewed","onboarding_prepared","onboarding_submitted","onboarding_observation_unconfirmed","onboarding_native_verified","create","onboarding_identity_preparing","onboarding_identity_requested","external","onboarding_identity_finalizing","onboarding_identity_finalized"];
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
                if(state==="external" && await page.locator('textarea[name=certificate]').count()!==1)throw Error("missing public certificate response");
                if((state.startsWith("onboarding_identity_")||state==="external") && await page.locator('input[name=action][value=preview]').count()!==(state==="onboarding_identity_finalized"?1:0))throw Error("native preview exposed out of order");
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
    await page.goto(base+"?lang=fa&state=create");
    const route=page.locator('select[name=jump_enabled]'),issuer=page.locator('select[name=issuer_mode]');
    const jumpAddress=page.locator('input[name=jump_address]'),expiry=page.locator('input[name=certificate_expiry]');
    if(await jumpAddress.isVisible()||await jumpAddress.isEnabled()||await expiry.isVisible()||await expiry.isEnabled())throw Error("inactive profile fields");
    await route.selectOption("yes"); await issuer.selectOption("dedicated");
    if(!await jumpAddress.isVisible()||!await jumpAddress.isEnabled()||!await expiry.isVisible()||!await expiry.isEnabled())throw Error("active profile fields");
    if(!await jumpAddress.evaluate(e=>e.required)||!await expiry.evaluate(e=>e.required))throw Error("conditional fields not required");
    await route.selectOption("no"); await issuer.selectOption("manual");
    const profileFields=await route.evaluate(e=>Array.from(new FormData(e.form).keys()));
    if(profileFields.includes("jump_address")||profileFields.includes("certificate_expiry"))throw Error("inactive profile fields included");
    const expiryMode=page.locator('select[name=registration_expiry_mode]');
    const expiryDate=page.locator('input[name=registration_expiry]');
    if(await expiryMode.inputValue()!=="never"||await expiryDate.isVisible()||await expiryDate.isEnabled())throw Error("expiry default differs");
    await expiryMode.selectOption("date");
    if(!await expiryDate.isVisible()||!await expiryDate.isEnabled()||!await expiryDate.evaluate(e=>e.required))throw Error("finite expiry control missing");
    await expiryDate.fill("2027-01-01T12:30");
    await expiryMode.selectOption("never");
    if(await expiryDate.isEnabled()||(await expiryMode.evaluate(e=>new FormData(e.form).has("registration_expiry"))))throw Error("inactive date submitted");
    if(errors.length)throw Error(JSON.stringify(errors));
    await page.setViewportSize({width:1024,height:720});
    await page.goto(base+"?lang=fa&state=create");
    return {matrixCount:matrix.length, noOverflow:matrix.every(v=>v.scroll<=v.width+1),authSelection:true,profileSelection:true,verifiedState:true,errors};
}

// Independent ordinary SSH and command views. Only the synthetic browser
// response is intercepted; actual owner/CSRF, SSH, PostgreSQL and retry
// contracts are qualified separately by the backend integration fixture.
export async function validateIndependentSSHBrowser(page, base) {
    page.setDefaultTimeout(5000);
    const errors=[];
    const onError=e=>errors.push(String(e));
    page.on("pageerror",onError);
    const fp="SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const requests=[];
    const pattern="**/node-onboarding/ssh/peer";
    const reply=async route=>{
        const data=Object.fromEntries(new URLSearchParams(route.request().postData()||""));
        requests.push(data);
        const peer={address:data[data.peer+"_host"]+":"+data[data.peer+"_port"],user:data[data.peer+"_user"],host_key_sha256:fp};
        await route.fulfill({json:data.action==="observe"?{observation:{peer,algorithm:"ssh-ed25519",observed_at:"2026-12-14T03:20:00Z"}}:{credentials:[{id:"fixture-saved",revision:"fixture-revision",peer}]}});
    };
    await page.route(pattern,reply);
    try {
        const matrix=[];
        for(const lang of ["en","fa"]) for(const theme of ["light","dark"]) for(const width of [1440,768,390,320]){
            await page.setViewportSize({width,height:900});
            await page.goto(base+"?lang="+lang+"&state=independent-ssh");
            await page.evaluate(t=>{localStorage.setItem("nodrix-theme",t);document.documentElement.dataset.theme=t;},theme);
            await page.evaluate(()=>document.fonts.ready);
            if(await page.locator("[data-ssh-selection]").count()!==1) throw Error("missing ordinary SSH form");
            const actual=await page.evaluate(()=>({width:document.documentElement.scrollWidth,dir:document.documentElement.dir}));
            if(actual.width>width+1||actual.dir!==(lang==="fa"?"rtl":"ltr"))throw Error(JSON.stringify({lang,width,actual}));
            if(await page.locator("[name=target_port]").inputValue()!=="22")throw Error("default port missing");
            matrix.push({lang,theme,width});
        }
        const existing=[];
        for(const lang of ["en","fa"])for(const theme of ["light","dark"])for(const width of [1440,768,390,320]){
            await page.setViewportSize({width,height:900});
            await page.goto(base+"?lang="+lang+"&state=existing-agent");
            await page.evaluate(t=>{localStorage.setItem("nodrix-theme",t);document.documentElement.dataset.theme=t;},theme);
            await page.evaluate(()=>document.fonts.ready);
            const actual=await page.evaluate(()=>({width:document.documentElement.scrollWidth,dir:document.documentElement.dir}));
            if(actual.width>width+1||actual.dir!==(lang==="fa"?"rtl":"ltr")||!await page.locator('[name=registration_document]').isVisible())throw Error("existing Agent view differs "+JSON.stringify(actual));
            const manual=page.locator('details').filter({has:page.locator('input[name=registration_input][value=manual]')});
            await manual.locator("summary").click();
            const mode=manual.locator('[name=registration_expiry_mode]');
            const date=manual.locator('[name=expires_at]');
            if(await mode.inputValue()!=="never"||await date.isEnabled())throw Error("manual expiry default");
            await mode.selectOption("date");
            if(!await date.isVisible()||!await date.evaluate(e=>e.required))throw Error("manual finite selection");
            existing.push({lang,theme,width});
        }
        await page.goto(base+"?lang=fa&state=independent-ssh");
        const target=page.locator('[data-ssh-peer=target]');
        const pin=page.locator('[name=target_host_key]');
        await page.locator('[name=target_host]').fill("127.0.0.1");
        await page.locator('[name=target_port]').fill("2222");
        await page.locator('[name=target_user]').fill("fixture");
        await page.locator('[name=target_password]').fill("synthetic-target-password");
        await target.locator('[data-ssh-observe]').click();
        await target.locator('[data-ssh-use-key]').waitFor({state:"visible"});
        if(await pin.inputValue()!==""||requests.at(-1).target_password!==undefined||requests.at(-1).target_port!=="2222")throw Error("observation selected trust or sent unrelated data");
        await target.locator('[data-ssh-use-key]').click();
        if(await pin.inputValue()!==fp)throw Error("explicit selection failed");
        await target.locator('[data-ssh-find-saved]').click();
        await page.waitForFunction(()=>document.querySelector('[name=target_saved]').options.length===2);
        await page.locator('[name=target_mode]').selectOption("saved");
        await page.locator('[name=target_saved]').selectOption("fixture-saved:fixture-revision");
        await page.locator('[name=target_user]').fill("different");
        if(await page.locator('[name=target_saved]').inputValue()!==""||await page.locator('[name=target_saved] option').count()!==1)throw Error("stale saved selection");
        await page.locator('[name=target_user]').fill("fixture");
        await page.locator('[name=jump_enabled]').selectOption("yes");
        await page.locator('[name=jump_host]').fill("127.0.0.1");
        await page.locator('[name=jump_port]').fill("2223");
        await page.locator('[name=jump_user]').fill("fixture-jump");
        await page.locator('[name=jump_host_key]').fill(fp);
        await page.locator('[name=jump_password]').fill("synthetic-jump-password");
        await target.locator('[data-ssh-observe]').click();
        await target.locator('[data-ssh-use-key]').waitFor({state:"visible"});
        const last=requests.at(-1);
        if(last.jump_password!=="synthetic-jump-password"||last.target_password!==undefined||last.target_saved!==undefined)throw Error("incorrect jump-only credential scope");
        await page.locator('[name=jump_port]').fill("2224");
        if(await target.locator('[data-ssh-use-key]').isVisible())throw Error("stale observation available");

        await page.context().grantPermissions(["clipboard-read","clipboard-write"],{origin:base});
        await page.goto(base+"?lang=fa&state=independent-command");
        const command=page.locator("#join-command");
        const expected=await command.inputValue();
        await page.locator('[data-copy-target=join-command]').click();
        await page.waitForFunction(()=>document.querySelector('[data-copy-field] [data-copy-status]').textContent==="کپی شد");
        if(await page.evaluate(()=>navigator.clipboard.readText())!==expected)throw Error("clipboard differs from selected exact command");
        await page.evaluate(()=>Object.defineProperty(navigator,"clipboard",{configurable:true,value:{writeText:()=>Promise.reject(new Error("fixture clipboard unavailable"))}}));
        await page.locator('[data-copy-target=join-command]').click();
        await page.waitForFunction(()=>{const e=document.querySelector("#join-command");return e.selectionStart===0&&e.selectionEnd===e.value.length;});
        if(errors.length)throw Error(JSON.stringify(errors));
        return {matrixCount:matrix.length,existingAgentMatrix:existing.length,expirySelection:true,explicitTrust:true,splitEndpoint:true,staleCredentialReset:true,jumpOnly:true,staleObservationInvalidated:true,clipboardExact:true,manualCopyFallback:true,errors};
    } finally {
        await page.unroute(pattern,reply);
        await page.context().clearPermissions();
        page.off("pageerror",onError);
    }
}
