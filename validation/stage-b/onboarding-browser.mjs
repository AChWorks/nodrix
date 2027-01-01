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
        // Leaving the completed direct endpoint automatically observes the key;
        // it still must not trust it or submit unrelated authentication data.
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
        // A live refresh of a creation POST reads the exact saved
        // selection. Reject context drift and retain the original command.
        const statusPattern="**/node-onboarding/command/fixture-install?lang=fa";
        let refreshed=0;
        const status=async route=>{
            if(route.request().method()!=="GET")throw Error("status update submitted a form");
            const lang=refreshed++===0?"en":"fa";
            const response=await page.request.get(base+"?lang="+lang+"&state=independent-command-pending");
            await route.fulfill({response});
        };
        await page.route(statusPattern,status);
        try {
            await command.focus();
            const refresh=()=>page.evaluate(()=>document.dispatchEvent(new Event("visibilitychange")));
            await refresh();
            await page.locator("[data-check-error]").waitFor({state:"visible"});
            await refresh();
            await page.locator("[data-connection-live] li strong").waitFor();
            if(refreshed!==2||await page.locator("[data-check-error]").isVisible()||
                await command.inputValue()!==expected||!await command.evaluate(el=>el===document.activeElement))
                throw Error("status refresh replaced command, lost focus or accepted wrong language");
        } finally {
            await page.unroute(statusPattern,status);
        }
        await page.locator('[data-copy-target=join-command]').click();
        await page.waitForFunction(()=>document.querySelector('[data-copy-field] [data-copy-status]').textContent==="کپی شد");
        if(await page.evaluate(()=>navigator.clipboard.readText())!==expected)throw Error("clipboard differs from selected exact command");
        await page.evaluate(()=>Object.defineProperty(navigator,"clipboard",{configurable:true,value:{writeText:()=>Promise.reject(new Error("fixture clipboard unavailable"))}}));
        await page.locator('[data-copy-target=join-command]').click();
        await page.waitForFunction(()=>{const e=document.querySelector("#join-command");return e.selectionStart===0&&e.selectionEnd===e.value.length;});
        if(errors.length)throw Error(JSON.stringify(errors));
        return {matrixCount:matrix.length,existingAgentMatrix:existing.length,expirySelection:true,automaticDirectObservation:true,explicitTrust:true,splitEndpoint:true,staleCredentialReset:true,jumpOnly:true,staleObservationInvalidated:true,clipboardExact:true,liveEnrollment:true,manualCopyFallback:true,errors};
    } finally {
        await page.unroute(pattern,reply);
        await page.context().clearPermissions();
        page.off("pageerror",onError);
    }
}

// Only intercepted synthetic responses, never an actual host install.
// Verify the scoped live POST presentation and failure/recovery semantics;
// actual streaming bytes, authorization and exact retry are separate PG/SSH tests.
export async function validateSSHInstallationProgressBrowser(page,base) {
    const errors=[];
    const onError=e=>errors.push(String(e));
    page.on("pageerror",onError);
    const postPattern="**/node-onboarding/ssh?*";
    const retryPattern="**/node-onboarding/ssh/fixture-install?*";
    const progressPattern="**/node-onboarding/ssh/fixture-install/progress?*";
    const failureHTML=await (await page.request.get(base+"?lang=en&state=independent-ssh-result")).text();
    const fp="SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let posts=0, polls=0, posted, postedPath, gate, release;
    let mode="failure";
    const post=async route=>{
        if(route.request().method()!=="POST"){await route.abort();return;}
        posts++;
        postedPath=new URL(route.request().url()).pathname;
        posted=Object.fromEntries(new URLSearchParams(route.request().postData()||""));
        if(mode==="lost"){await route.abort();return;}
        await gate;
        await route.fulfill({status:422,contentType:"text/html",body:failureHTML});
    };
    const progress=async route=>{
        if(route.request().method()!=="GET")throw Error("progress request not read-only");
        polls++;
        await route.fulfill({json:{Attempt:1,State:"Started; final result unconfirmed",Stage:"Receiving Agent",Source:"Verified Controller-local release via SSH",UnavailableSource:"Selected HTTPS mirror · Receiving installer (22)",ObservedAt:"2026-12-14T03:00:02Z",Elapsed:"2s",Progress:{Stage:"artifact_acquire",Source:"controller_local",UnavailableSource:"mirror",UnavailableStage:"launcher_acquire",AcquisitionExit:22,LauncherBytes:4096,ExpectedLauncherBytes:4096,ArtifactBytes:524288,ExpectedArtifactBytes:1048576,SSHReadBytes:1500,SSHWrittenBytes:1200}}});
    };
    await page.route(postPattern,post);
    await page.route(retryPattern,post);
    await page.route(progressPattern,progress);
    async function setup(){
        await page.goto(base+"?lang=en&state=independent-ssh-live");
        await page.locator('[name=target_host]').fill("127.0.0.1");
        await page.locator('[name=target_user]').fill("fixture");
        await page.locator('[name=target_host_key]').fill(fp);
        await page.locator('[name=target_password]').fill("synthetic-operation-secret");
        await page.locator('[name=confirm]').check();
        await page.locator('[data-ssh-install-progress] button[type=submit]').click();
    }
    try{
        gate=new Promise(resolve=>{release=resolve;});
        await page.setViewportSize({width:390,height:844});
        await setup();
        await page.waitForFunction(()=>document.querySelector('[data-progress-artifact]')?.textContent==="524,288 B / 1,048,576 B");
        if(posts!==1||polls<1||posted.target_password!=="synthetic-operation-secret"||posted.confirm!=="yes"||posted.operation!=="fixture-install"||posted.jump_password!==undefined)throw Error("live request scope or duplicate effect");
        if(!await page.locator('[data-ssh-install-progress] button[type=submit]').isDisabled()||await page.locator('[data-progress-elapsed]').textContent()!=="2s"||await page.locator('[data-progress-source]').textContent()!=="Verified Controller-local release via SSH"||await page.locator('[data-progress-unavailable-source]').textContent()!=="Selected HTTPS mirror · Receiving installer (22)")throw Error("progress, source or duplicate suppression differs");
        const progressWidth=await page.evaluate(()=>document.documentElement.scrollWidth);
        if(progressWidth>391)throw Error("live progress horizontal overflow");
        release();
        await page.waitForURL("**/node-onboarding/ssh/fixture-install?lang=en");
        await page.locator("#panel-error").waitFor();
        if(!await page.getByText("Verified Controller-local release via SSH",{exact:true}).isVisible()||!await page.getByText("Selected HTTPS mirror · Receiving installer (22)",{exact:true}).isVisible())throw Error("retained source evidence missing");
        if(await page.locator('[name=invitation]').inputValue()!=="synthetic-retained-invitation"||await page.locator('[name=action][value=ssh-install]').count()!==1||await page.locator('[name=target_password]').inputValue()!=="")throw Error("retained failure or native retry input differs");
        if(posts!==1)throw Error("failure replayed installation");
        // A named hidden action must not shadow the native form URL.
        // Exercise the actual retained Retry button after view adoption.
        const retry=page.locator('form[data-ssh-install-progress]:has(input[name=invitation])');
        await retry.locator('[name=target_password]').fill("synthetic-retry-secret");
        await retry.locator('[name=confirm]').check();
        const retryResponse=page.waitForResponse(r=>r.request().method()==="POST"&&new URL(r.url()).pathname==="/node-onboarding/ssh/fixture-install");
        await retry.locator('button[type=submit]').click();
        await retryResponse;
        await page.waitForFunction(()=>{const e=document.querySelector('form[data-ssh-install-progress] input[name=invitation]');return e&&!e.disabled;});
        if(posts!==2||postedPath!=="/node-onboarding/ssh/fixture-install"||posted.action!=="ssh-install"||posted.invitation!=="synthetic-retained-invitation"||posted.target_password!=="synthetic-retry-secret"||posted.confirm!=="yes")throw Error("retained retry destination or selection differs");

        // A failed response must never replay the mutation or discard
        // the exact receipt locator, even when no response HTML arrives.
        mode="lost";posts=0;
        await setup();
        await page.locator('[data-progress-receipt]').waitFor({state:"visible"});
        const unknown=await page.locator('[data-progress-status]').textContent();
        if(!unknown.includes("without a confirmed result")||posts!==1||
           await page.locator('[name=target_password]').inputValue()!==""||
           await page.locator('[data-progress-receipt]').getAttribute("href")!=="/node-onboarding/ssh/fixture-install")throw Error("lost POST response is not safely recoverable");
        const offline=[];
        for(const lang of ["en","fa"])for(const theme of ["light","dark"])for(const width of [1440,768,390,320])for(const state of ["independent-offline","independent-offline-issued"]){
            await page.setViewportSize({width,height:900});
            await page.goto(base+"?lang="+lang+"&state="+state);
            await page.evaluate(t=>{localStorage.setItem("nodrix-theme",t);document.documentElement.dataset.theme=t;},theme);
            await page.evaluate(()=>document.fonts.ready);
            const actual=await page.evaluate(()=>({width:document.documentElement.scrollWidth,dir:document.documentElement.dir}));
            if(actual.width>width+1||actual.dir!==(lang==="fa"?"rtl":"ltr")||
                await page.locator('a[download][href$="bundle.zip/download"]').count()!==1||
                await page.locator('a[download][href$="profile.json/download"]').count()!==1)throw Error("offline view differs "+JSON.stringify({state,width,actual}));
            if(state==="independent-offline"){
                if(await page.locator('input[type=file][name=request_file]').count()!==1||await page.locator('form[enctype="multipart/form-data"]').count()!==1)throw Error("native request upload absent");
                if(await page.locator('textarea[name=request]').isVisible())throw Error("manual paste must be secondary");
            }else if(await page.locator('a[download][href$="response.json/download"]').count()!==1||await page.locator('input[name=request_file]').count()!==0)throw Error("final response download state differs");
            offline.push({lang,theme,width,state});
        }
        // Qualify actual operator copy actions, not just rendered text.
        // Revisit only representative widths; the matrix above covers
        // the responsive presentation of both request/response states.
        const copied=[];
        await page.context().grantPermissions(["clipboard-read","clipboard-write"],{origin:base});
        for(const lang of ["en","fa"]){
            await page.setViewportSize({width:lang==="fa"?390:1280,height:900});
            await page.goto(base+"?lang="+lang+"&state=independent-offline-issued");
            for(const id of ["offline-prepare-command","offline-finish-command","offline-manual-prepare-command"]){
                const field=page.locator("#"+id);
                if(!await field.isVisible())await field.locator("xpath=ancestor::details[1]/summary").click();
                const value=await field.inputValue();
                if(!value.includes("--artifact")||!value.includes("/root/nodrix/nodrix-agent-fixture-install")||
                    (id==="offline-prepare-command"&&(!value.includes("unzip -n")||!value.includes("sha256sum -c SHA256SUMS"))))throw Error("local offline command differs: "+id);
                await page.locator('[data-copy-target="'+id+'"]').click();
                await page.waitForFunction(v=>navigator.clipboard.readText().then(actual=>actual===v),value);
                const status=field.locator("xpath=ancestor::*[@data-copy-field][1]").locator("[data-copy-status]");
                await status.filter({hasText:lang==="fa"?"کپی شد":"Copied"}).waitFor();
                copied.push({lang,id});
            }
            // Force a rejected Clipboard API call to verify the
            // normal manual-selection fallback, without device access.
            await page.evaluate(()=>Object.defineProperty(navigator,"clipboard",{configurable:true,value:{writeText:()=>Promise.reject(new Error("fixture clipboard unavailable"))}}));
            await page.locator('[data-copy-target="offline-finish-command"]').click();
            await page.waitForFunction(()=>{const e=document.querySelector("#offline-finish-command");return e.selectionStart===0&&e.selectionEnd===e.value.length;});
        }
        // A browser without JS still exposes both native file upload and
        // copyable readonly commands. The fixture never submits a real form.
        const nojs=await page.context().browser().newContext({javaScriptEnabled:false,viewport:{width:390,height:800}});
        try{
            const fallback=await nojs.newPage();
            await fallback.goto(base+"?lang=fa&state=independent-offline");
            const field=fallback.locator("#offline-prepare-command");
            if(!await field.isVisible()||await field.getAttribute("readonly")===null||
                await fallback.locator('[data-copy-target="offline-prepare-command"]').isVisible())throw Error("offline no-JS command fallback missing");
            const upload=fallback.locator('form[enctype="multipart/form-data"]');
            if(await upload.getAttribute("method")!=="post"||await upload.locator('input[type=file][required]').count()!==1)throw Error("native upload fallback missing");
            await fallback.goto(base+"?lang=fa&state=independent-offline-issued");
            if(!await fallback.locator("#offline-finish-command").isVisible())throw Error("offline finish fallback missing");
        }finally{await nojs.close();}
        if(errors.length)throw Error(JSON.stringify(errors));
        await page.setViewportSize({width:1024,height:720});
        await page.goto(base+"?lang=fa&state=independent-offline-issued");
        return {liveBytes:true,exactSinglePOST:true,retainedFailure:true,retainedRetryPOST:true,lostResponseRecovery:true,offlineMatrix:offline.length,offlineClipboard:copied.length,offlineManualCopyFallback:true,offlineNoJSFallback:true,errors};
    }finally{
        release?.();
        await page.unroute(postPattern,post);
        await page.unroute(retryPattern,post);
        await page.unroute(progressPattern,progress);
        await page.context().clearPermissions();
        page.off("pageerror",onError);
    }
}

export async function validatePreparedIdentityRecoveryBrowser(page,base) {
    const errors=[];
    const onError=e=>errors.push(String(e));
    page.on("pageerror",onError);
    let cases=0,copies=0;
    const states=["independent-recovery-command","independent-recovery-ssh","independent-recovery-command-issued","independent-recovery-ssh-enrolled-cancelled"];
    try {
        for(const lang of ["en","fa"])for(const theme of ["light","dark"])for(const width of [1440,768,390,320])for(const state of states) {
            await page.setViewportSize({width,height:900});
            await page.goto(base+"?lang="+lang+"&state="+state);
            await page.evaluate(t=>{localStorage.setItem("nodrix-theme",t);document.documentElement.dataset.theme=t;},theme);
            await page.evaluate(()=>document.fonts.ready);
            const recovery=page.locator("[data-identity-recovery]");
            if(await recovery.count()!==1)throw Error("missing recovery section");
            await recovery.locator(":scope > summary").click();
            const response=state.endsWith("issued")||state.endsWith("cancelled");
            const mode=state.includes("-ssh")?"ssh":"command";
            const expected="/node-onboarding/"+mode+"/fixture-install";
            if(response) {
                if(await recovery.locator('input[name=request_file]').count()!==0||
                   await recovery.locator('a[download][href$="response.json/download"]').getAttribute("href")!==expected+"/response.json/download"||
                   !(await recovery.locator("#recovery-finish-command").inputValue()).includes("nodrix enrollment finish"))throw Error("retained response differs");
                if(state.endsWith("cancelled")&&(await page.locator('[name=action][value=ssh-install]').count()!==0||await page.locator('button[name=action][value=cancel]').count()!==0||await page.locator('a[href="/nodes/fixture-node"]').count()!==1))throw Error("cancelled invitation obscures admitted node");
            } else {
                const upload=recovery.locator('form[enctype="multipart/form-data"]');
                if(await upload.getAttribute("action")!==expected||await upload.locator('input[name=request_file][required]').count()!==1||
                   await recovery.locator('textarea[name=request]').isVisible()||
                   !(await recovery.locator("#recovery-request-command").inputValue()).includes("nodrix enrollment request"))throw Error("public request path differs");
            }
            await recovery.locator(':scope > div > details').last().locator(':scope > summary').click();
            const local=await recovery.locator(response?"#recovery-local-finish-command":"#recovery-local-prepare-command").inputValue();
            if(!local.includes("sha256sum -c SHA256SUMS")||(response&&(!local.includes("enrollment finish")||local.includes("-finish-profile"))))throw Error("local recovery command must verify bytes and avoid reinstall");
            if(await recovery.locator('a[download][href$="bundle.zip/download"]').getAttribute("href")!==expected+"/bundle.zip/download")throw Error("local bundle scope differs");
            const layout=await page.evaluate(()=>({width:document.documentElement.scrollWidth,dir:document.documentElement.dir}));
            if(layout.width>width+1||layout.dir!==(lang==="fa"?"rtl":"ltr"))throw Error("recovery layout "+JSON.stringify({lang,theme,width,state,layout}));
            cases++;
        }
        await page.context().grantPermissions(["clipboard-read","clipboard-write"],{origin:base});
        for(const lang of ["en","fa"])for(const state of [states[0],states[2]]) {
            await page.setViewportSize({width:390,height:900});
            await page.goto(base+"?lang="+lang+"&state="+state);
            await page.locator("[data-identity-recovery] > summary").click();
            const id=state.endsWith("issued")?"recovery-finish-command":"recovery-request-command";
            const value=await page.locator("#"+id).inputValue();
            await page.locator('[data-copy-target="'+id+'"]').click();
            await page.waitForFunction(v=>navigator.clipboard.readText().then(actual=>actual===v),value);
            copies++;
        }
        if(errors.length)throw Error(JSON.stringify(errors));
        return {preparedRecoveryMatrix:cases,exactRecoveryClipboard:copies,errors};
    }finally {
        await page.context().clearPermissions();
        page.off("pageerror",onError);
    }
}

export async function validateConnectedSourceBrowser(page,base) {
    const errors=[];
    const onError=e=>errors.push(String(e));
    page.on("pageerror",onError);
    let cases=0,copies=0;
    try {
        for(const lang of ["en","fa"])for(const theme of ["light","dark"])for(const width of [1440,768,390,320]) {
            await page.setViewportSize({width,height:900});
            await page.goto(base+"?lang="+lang+"&state=independent-command");
            await page.evaluate(t=>{localStorage.setItem("nodrix-theme",t);document.documentElement.dataset.theme=t;},theme);
            await page.evaluate(()=>document.fonts.ready);
            const bundle=page.locator("#local-join-command");
            await bundle.locator("xpath=ancestor::details[1]/summary").click();
            if(!await page.locator('a[download][href="/node-onboarding/command/fixture-install/bundle.zip/download"]').isVisible())throw Error("connected bundle absent");
            const separate=page.locator("#local-join-files-command");
            await separate.locator("xpath=ancestor::details[1]/summary").click();
            const bundled=await bundle.inputValue();
            const files=await separate.inputValue();
            if(!bundled.includes("unzip -n")||!bundled.includes("sha256sum -c SHA256SUMS")||!bundled.includes(files)||
               !files.includes("sha256sum -c -")||!files.includes("--artifact ./nodrix-linux-amd64 -- -join fixture-invitation")||
               bundled.includes("-prepare-profile")||bundled.includes("-finish-profile"))throw Error("connected local source command differs");
            const actual=await page.evaluate(()=>({width:document.documentElement.scrollWidth,dir:document.documentElement.dir}));
            if(actual.width>width+1||actual.dir!==(lang==="fa"?"rtl":"ltr"))throw Error("connected local command layout "+JSON.stringify({lang,theme,width,actual}));
            cases++;
        }
        await page.context().grantPermissions(["clipboard-read","clipboard-write"],{origin:base});
        for(const lang of ["en","fa"]) {
            await page.setViewportSize({width:390,height:900});
            await page.goto(base+"?lang="+lang+"&state=independent-command");
            for(const id of ["local-join-command","local-join-files-command"]) {
                const field=page.locator("#"+id);
                await field.locator("xpath=ancestor::details[1]/summary").click();
                const value=await field.inputValue();
                await page.locator('[data-copy-target="'+id+'"]').click();
                await page.waitForFunction(v=>navigator.clipboard.readText().then(actual=>actual===v),value);
                copies++;
            }
        }
        if(errors.length)throw Error(JSON.stringify(errors));
        return {connectedLocalSourceMatrix:cases,exactLocalSourceClipboard:copies,errors};
    }finally {
        await page.context().clearPermissions();
        page.off("pageerror",onError);
    }
}
