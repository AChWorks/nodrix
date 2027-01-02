// Exercise only the local read-only panel fixture. Never submit credentials.
import {strict as assert} from "node:assert";

// The local navigation is still an ordinary list of authorized anchors.
// Expand overflowing rows by keyboard and touch, then change the width.
async function checkResponsiveViews(page, base, lang) {
    await page.setViewportSize({width:320,height:740});
    await page.goto(base+"/settings/access?lang="+lang);
    const nav=page.locator("[data-settings-navigation]");
    const toggle=nav.locator(".tabs-toggle");
    await toggle.waitFor();
    const inside=()=>nav.evaluate(n=>{
        const r=n.getBoundingClientRect();
        const t=n.querySelector(".tabs-toggle").getBoundingClientRect();
        const a=n.querySelector("[aria-current=page]").getBoundingClientRect();
        return a.left>=r.left-1 && a.right<=r.right+1 &&
            (a.right<=t.left+1 || a.left>=t.right-1);
    });
    await page.evaluate(()=>document.fonts.ready);
    await page.waitForFunction(()=>document.querySelector(".tabs-toggle:not([hidden])"));
    assert.ok(await inside(), "current tab obscured by toggle");
    await toggle.tap();
    assert.equal(await toggle.getAttribute("aria-expanded"),"true");
    assert.ok(await nav.evaluate(n=>n.scrollWidth<=n.clientWidth+1 && [...n.querySelectorAll("a")].every(a=>a.offsetWidth)));
    await toggle.press("Escape");
    assert.equal(await toggle.getAttribute("aria-expanded"),"false");
    assert.ok(await inside());
    await toggle.press("Enter");
    await page.setViewportSize({width:1440,height:900});
    await toggle.waitFor({state:"hidden"});
    assert.equal(await nav.locator("a").count(),6);

    // The public check's filter named "method" shadows form.method in DOM.
    // Submitting a read must preserve the page shell and chosen method.
    for (const view of ["observers","targets"]) {
        await page.goto(base+"/monitoring?view="+view+"&lang="+lang);
        const input=page.locator('main select[name=method]').first();
        await page.evaluate(()=>window.navigationMarker=true);
        await input.selectOption("ping");
        await input.evaluate(el=>el.form.requestSubmit());
        await page.waitForURL(u=>u.searchParams.get("method")==="ping" && u.searchParams.get("view")===view);
        assert.equal(await page.evaluate(()=>window.navigationMarker),true);
    }

    // The chart must show separate fills for separated sample runs. A
    // change in reporting population also ends a run, even at zero rate.
    await page.goto(base+"/?case=overview&lang="+lang);
    const plot=page.locator("[data-overview-traffic] .ov-plot");
    const data=await plot.evaluate(el=>{
        const end=Math.floor(Number(el.dataset.end)/60);
        el.dataset.points=[[end-5,1,0,2],[end-4,0,1,2],[end-2,1,2,2],[end-1,2,2,1],[end,0,2,1]].join(";");
        window.overviewPlot(el,15);
        return {fills:el.querySelectorAll("polygon").length,value:el.querySelector("output").textContent};
    });
    assert.equal(data.fills,4);
    assert.ok(data.value.endsWith(lang==="fa"?"1 نود":"1 node"));
    await plot.press("ArrowLeft");
    await plot.press("ArrowLeft");
    assert.ok((await plot.locator("output").textContent()).endsWith(lang==="fa"?"2 نود":"2 nodes"));
}

// A page can fit the viewport while two fields occupy the same pixels.
// Exercise the complete engine inventory form, including the page count.
export async function checkEngineFilters(page,base) {
    for (const lang of ["en","fa"]) {
        await page.goto(base+"?case=connectivity&lang="+lang);
        await page.evaluate(()=>document.fonts.ready);
        const form=page.locator(".nx-engine-list form.network-filters");
        assert.ok(await form.locator(".inventory-size").isVisible());
        for (const width of [320,360,390,480,600,601,800,1081,1440]) {
            await page.setViewportSize({width,height:850});
            const usable=await form.evaluate(f=>{
                const boxes=["[name=q]","[name=node]","button",".inventory-size",".clear-filters"]
                    .map(s=>f.querySelector(s).getBoundingClientRect());
                if (boxes[0].width<100 || boxes[1].width<90) return false;
                const outer=f.getBoundingClientRect();
                return boxes.every((b,i)=>b.width>0 && b.left>=outer.left-1 && b.right<=outer.right+1 &&
                    boxes.slice(i+1).every(c=>Math.min(b.right,c.right)-Math.max(b.left,c.left)<=1 ||
                        Math.min(b.bottom,c.bottom)-Math.max(b.top,c.top)<=1));
            });
            assert.ok(usable,"engine filters overlap or collapse at "+lang+" "+width);
        }
        await form.locator("[name=q]").fill("frp");
        await form.locator("[name=node]").fill("example");
        assert.deepEqual(await form.evaluate(f=>[...new FormData(f)].filter(([k])=>k==="q"||k==="node")),
            [["q","frp"],["node","example"]]);
    }
}

// Merely checking scrollWidth misses a capped workspace or a half-empty card.
// Measure the rail, main region and page-level surfaces independently.
async function checkWideWorkspace(page,base,lang) {
    const cases=["login","overview","node_add","onboarding_command_form","register",
        "native_actions","nodes","inventory_history","node_management","monitoring_collection","probe_definition_form",
        "settings_updates","human_nodes"];
    for (const name of cases) {
        await page.goto(base+"/?case="+name+"&lang="+lang);
        await page.evaluate(()=>document.fonts.ready);
        for(const width of [1920,2560]) {
            await page.setViewportSize({width,height:1080});
            const compact=width===2560 && name!=="login";
            if (compact) await page.locator("#nav-toggle").click();
            const result=await page.evaluate(()=>{
                const root=document.documentElement;
                const main=document.querySelector("main");
                const rail=document.querySelector("#navigation");
                const bounds=main.getBoundingClientRect();
                const padding=parseFloat(getComputedStyle(main).paddingInlineStart);
                const full=root.clientWidth-(rail?.offsetWidth||0);
                const panels=[...main.querySelectorAll(":scope > .card,:scope > .workspace-grid")];
                const methods=[...main.querySelectorAll(".method-choice")].map(a=>a.getBoundingClientRect());
                const header=document.querySelector(".node-methods h2")?.getBoundingClientRect();
                return {
                    overflow:root.scrollWidth>root.clientWidth+1,
                    capped:Math.abs(full-bounds.width)>1 || (!!rail && padding>36),
                    gutter:panels.some(el=>el.offsetWidth && Math.abs(el.offsetWidth-bounds.width+2*padding)>1),
                    emptyTrack:!!header && (methods.length!==4 ||
                        Math.abs(Math.min(...methods.map(a=>a.left))-header.left)>1 ||
                        Math.abs(Math.max(...methods.map(a=>a.right))-header.right)>1)
                };
            });
            assert.deepEqual(result,{overflow:false,capped:false,gutter:false,emptyTrack:false},[name,lang,width].join(" "));
            if (compact) await page.locator("#nav-toggle").click();
        }
        if (name==="nodes") {
            const ping=page.locator("td.nx-regions a");
            assert.equal(await ping.count(),2);
            const target=new URL(await ping.first().getAttribute("href"),base);
            assert.equal(target.searchParams.get("method"),"ping");
            assert.equal(target.searchParams.get("q"),"192.0.2.11");
            assert.ok(await page.locator(".node-evidence td[colspan]").first().evaluate(cell=>{
                const table=cell.closest("table");
                return cell.colSpan===table.tHead.rows[0].cells.length && cell.colSpan===table.tBodies[0].rows[0].cells.length;
            }));
        }
    }
}

export async function checkApprovedShell(browser, base) {
    await checkOverviewInteractions(browser,base);
    const errors=[];
    let runs=0;
    for (const lang of ["en","fa"]) for (const theme of ["light","dark"]) {
        const page = await browser.newPage({hasTouch:true, colorScheme:theme});
        page.setDefaultTimeout(5000);
        page.on("pageerror",e=>errors.push(e.message));
        try {
            const go = name => page.goto(base+"/?case="+name+"&lang="+lang);
            if (theme==="light") await checkWideWorkspace(page,base,lang);
            await go("login");
            for(const width of [320,390,768,1080,1440,1920]) {
                await page.setViewportSize({width,height:900});
                const input=page.locator("#user");
                await input.fill("");
                await input.blur();
                const pos=()=>page.locator("label[for=user]").evaluate(el=>el.getBoundingClientRect().top);
                await page.evaluate(()=>document.fonts.ready);
                const waitLabel=()=>page.locator("label[for=user]").evaluate(async el=>{
                    await Promise.allSettled(el.getAnimations().map(a=>a.finished));
                });
                await waitLabel();
                const rest=await pos();
                await input.focus();
                await waitLabel();
                assert.ok(await pos()<rest-8);
                await input.fill("operator");
                await input.blur();
                assert.ok(await pos()<rest-8);
                assert.equal(await page.locator("#pw").getAttribute("type"),"password");
                await page.locator("#eye").press("Space");
                assert.equal(await page.locator("#pw").getAttribute("type"),"text");
                await page.locator("#eye").press("Space");
                assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
                runs++;
            }
            await go("overview");
            assert.equal(await page.locator("#navigation nav > a").count(),11);
            assert.equal(await page.locator("#nx-directory section a").count(),40);
            await page.keyboard.press("Control+k");
            const search=page.locator("#nx-directory input");
            assert.ok(await search.evaluate(el=>document.activeElement===el));
            await search.fill("10.10.0.1");
            assert.equal(await page.locator(".nx-results a").count(),3);
            assert.equal(await page.locator(".nx-results a").first().getAttribute("href"),new URL("/nodes?q=10.10.0.1",base).href);
            await page.keyboard.press("Escape");
            assert.equal(await page.locator("#nx-directory").isVisible(),false);
            await page.locator("#nav-toggle").click();
            assert.equal(await page.locator("#nav-toggle").getAttribute("aria-expanded"),"false");
            await page.locator("#nav-toggle").click();
            await page.locator("[data-check-view=services]").click();
            await page.locator("[data-check-set=services] button[data-target]").first().click();
            assert.ok(await page.locator("[data-automatic-targets]").evaluate(el=>el.open));
            assert.ok(await page.locator("[data-automatic-targets] tbody tr").nth(1).evaluate(el=>document.activeElement===el));
            await page.keyboard.press("Escape");
            await page.locator(".nx-period [value='15']").click();
            assert.equal(await page.locator("[data-period]").first().inputValue(),"15");
            await page.locator("[data-view=services]").tap();
            assert.equal(await page.locator("[data-board=services] tbody tr:visible").count(),3);
            await page.locator("[data-board=services] th button").first().press("Enter");
            assert.equal(await page.locator("[data-board=services] th").first().getAttribute("aria-sort"),"ascending");
            await page.setViewportSize({width:390,height:844});
            await page.locator("#nav-toggle").tap();
            assert.ok(await page.locator("#navigation nav").isVisible());
            await page.keyboard.press("Escape");
            assert.equal(await page.locator("#navigation").isVisible(),false);
            await checkResponsiveViews(page,base,lang);
            if (lang==="en" && theme==="light") await checkEngineFilters(page,base);
            await go("human_nodes");
            await page.locator("[data-directory=all]").tap();
            const hrefs=await page.locator("#nx-directory a[href]").evaluateAll(xs=>xs.map(a=>a.pathname));
            assert.ok(hrefs.length && hrefs.every(path=>path.startsWith("/human/")));
        } finally { await page.close(); }
    }
    assert.deepEqual(errors,[]);
    return {runs,errors:errors.length};
}

// The last matching member must be discoverable before any paging. All reads
// here are isolated synthetic cases, with no access to a live installation.
export async function checkLargeOverview(page,base) {
    for(const lang of ["en","fa"]) {
        await page.setViewportSize({width:1440,height:910});
        await page.goto(base+"?case=overview&lang="+lang+"&inventory=300&regions=yes");
        await page.locator("[data-view=fleet]").click();
        const selected=page.locator(".ov-controls select").first();
        const visible=page.locator("[data-board=fleet] tbody tr:visible");
        for (const area of ["iran","other"]) {
            if (area==="other") await page.locator("[data-check-region]").click();
            const key=page.locator("[data-check-keys=fleet] [data-check-filter="+area+"-unmeasured]");
            await key.click();
            assert.equal(await visible.count(),1);
            assert.match(await visible.innerText(),/example-002/);
            await page.locator("[data-clear]").click();
        }
        for (const [filter,name] of [["iran-mixed","example-002"],["other-mixed","example-217"]]) {
            await selected.selectOption(filter);
            assert.equal(await visible.count(),1);
            assert.ok((await visible.innerText()).includes(name));
        }
        await selected.selectOption("");
        for(const [key,name] of [["ping","example-217"],["ping-other","example-002"]]) {
            await page.locator("[data-board=fleet] th[data-sort-key="+key+"] button").click();
            assert.ok((await visible.first().innerText()).includes(name));
        }
        await page.locator("[data-view=services]").click();
        await selected.selectOption("iran-stale");
        const service=page.locator("[data-board=services] tbody tr:visible");
        assert.equal(await service.count(),1);
        assert.match(await service.innerText(),/svc-1/);
        await selected.selectOption("");
        assert.equal(await page.locator("[data-window]").isVisible(),false);
        assert.equal(await service.count(),6);
        await page.locator("[data-ov-pages] button").last().click();
        assert.equal(await service.count(),1);
        assert.match(await service.innerText(),/svc-13/);
        assert.equal(await page.locator("[data-ov-range]").innerText(),"13–13");
        await page.locator("[data-ov-prev]").click();
        assert.equal(await service.count(),6);
        await page.setViewportSize({width:320,height:790});
        await page.locator("[data-ov-jump]").selectOption("0");
        assert.match(await service.first().innerText(),/svc-1/);
        await page.setViewportSize({width:1440,height:910});
        await page.goto(base+"?case=overview&lang="+lang+"&inventory=300");
        for(const tab of ["connections","fleet"]) {
            await page.locator("[data-view="+tab+"]").click();
            const board=page.locator("[data-board="+tab+"]");
            const count=()=>board.locator("tbody tr:visible").count();
            const search=page.locator(".ov-controls input[type=search]");
            const size=page.locator(".ov-controls select[data-window]");
            assert.equal(await count(),10);
            assert.equal(await board.locator("tbody tr").count(),300);
            const viewport=board.locator(".table-wrap").first();
            await page.locator("[data-ov-more]").click();
            assert.equal(await count(),20);
            assert.ok(await board.locator("tbody tr:visible").nth(10).locator("td:first-child a:focus").count());
            await board.locator("tbody tr:visible").last().locator("summary").first().evaluate(el=>el.focus({preventScroll:true}));
            await page.keyboard.press("Tab");
            assert.equal(await count(),30);
            assert.ok(await board.locator("tbody tr:visible").nth(20).locator("td:first-child a:focus").count());
            await page.keyboard.press("End");
            assert.equal(await count(),100);
            await page.keyboard.press("Home");
            assert.ok(await board.locator("tbody tr:visible").first().locator("td:first-child a:focus").count());
            await page.keyboard.press("End");
            await page.locator("[data-ov-top]").click();
            assert.equal(await viewport.evaluate(el=>el.scrollTop),0);
            for(const n of [30,50,100]) {
                await size.selectOption(String(n));
                assert.equal(await count(),n);
            }
            await page.locator("[data-ov-pages] button").last().click();
            assert.match(await board.locator("tbody tr:visible").first().innerText(),/example-201/);
            await page.locator("[data-ov-pages] button").first().click();
            await page.locator("[data-ov-next]").click();
            assert.equal(await count(),100);
            assert.match(await board.locator("tbody tr:visible").first().innerText(),/example-101/);
            for (const term of ["example-۳۰۰","example٣٠٠","example-300"]) {
                await search.fill(term);
                assert.equal(await count(),1);
            }
            await search.fill("012");
            assert.equal(await count(),1);
            assert.match(await board.locator("tbody tr:visible").first().innerText(),/example-012/);
            await search.fill("example-300");
            assert.equal(await count(),1);
            assert.equal(await page.locator("[data-ov-total]").innerText(),"1");
            assert.equal(await page.locator("[data-board-step] button:visible").count(),0);
            await search.fill("");
            const first=board.locator("thead button").first();
            await first.click();
            await first.click();
            assert.match(await board.locator("tbody tr:visible").first().innerText(),/example-300/);
            await page.setViewportSize({width:320,height:790});
            assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
            await page.setViewportSize({width:1440,height:910});
        }
    }
}

// Check destinations, restoration and evidence, including the absence of
// invented samples. A successful route load alone cannot establish parity.
export async function checkOverviewInteractions(browser,base) {
    for(const [lang,width] of [["fa",390],["en",1440]]) {
        const page=await browser.newPage({viewport:{width,height:900}});
        const errors=[];
        page.on("pageerror",e=>errors.push(e.message));
        page.setDefaultTimeout(5500);
        try {
            const url=base+"/?case=overview&lang="+lang;
            await page.goto(url);
            const root=page.locator("[data-network-overview]");
            const original=page.url();
            const click=sel=>root.locator(sel).first().click();
            const selected=async kind=>assert.ok(await root.locator('[data-board="'+kind+'"]').isVisible());
            for (const [stat,view] of [["tunnels","connections"],["nodes","fleet"]]) {
                await click("[data-overview-stat="+stat+"]");
                await selected(view);
            }
            await click("[data-overview-stat=delivery]");
            assert.ok(await page.locator(".ov-ring:focus").count());
            await click(".ov-meaning > summary");
            await click("dialog[open] [data-state-jump=failed]");
            await selected("connections");
            const visible=root.locator("[data-board=connections] tbody tr:visible");
            assert.equal(await visible.count(),1);
            await click(".ov-ring");
            assert.equal(await visible.count(),2);
            const strip=visible.first().locator("td > .ob-attempts");
            assert.match(await strip.getAttribute("aria-label"),/1\/2/);
            await visible.first().locator(".path-evidence summary").click();
            assert.ok(await visible.first().locator(".ob-info .ob-attempts small").isVisible());
            await visible.first().locator(".path-evidence summary").click();
            assert.equal(await root.locator("[data-engine-jump=stl]").getAttribute("href"),
                "/connectivity/connections?state=active&filter=engine-stl");
            await click("[data-engine-jump=stl]");
            assert.equal(await visible.count(),0);
            assert.equal(await root.locator("[data-board-filter]").inputValue(),"engine:stl");
            assert.ok(await root.locator("[data-empty]").isVisible());
            const updated=page.waitForResponse(r=>r.url()===original);
            await click("#customize-overview > summary");
            await click("[data-refresh]");
            await updated;
            await page.waitForFunction(()=>!document.querySelector("[data-refresh][aria-busy]"));
            await page.keyboard.press("Escape");
            assert.equal(await visible.count(),0);
            assert.equal(await root.locator("[data-board-filter]").inputValue(),"engine:stl");
            await click("[data-clear]");
            assert.equal(await visible.count(),2);
            await click("[data-overview-stat=ping]");
            assert.ok(await page.locator("[data-check-set=fleet] [data-target]:focus").count());
            assert.equal(page.url(),original);
            await click(".nx-create > summary");
            const dialog=page.locator("dialog[open]");
            assert.deepEqual(await dialog.locator("a").evaluateAll(links=>links.map(a=>a.pathname)),
                ["/node-onboarding","/connectivity/connections/new","/connectivity/services/edit","/connectivity/path-qualification/new"]);
            await page.keyboard.press("Escape");
            await click("#customize-overview > summary");
            await dialog.locator("[data-move=up]:visible").last().click();
            await dialog.locator("[data-widget=charts]").uncheck();
            await dialog.locator("button.primary").click();
            const verify=async()=>{
                assert.ok(await root.locator(".nx-widgets").isHidden());
                assert.ok(await root.locator(".ov-bottom + .ov-board").count());
                assert.ok(await root.locator(".nx-stats").isVisible());
            };
            await verify();
            await page.reload();
            await verify();
            await click("#customize-overview > summary");
            await dialog.locator("[data-reset-layout]").click();
            await dialog.locator("button.primary").click();
            assert.ok(await root.locator(".nx-widgets + .ov-board + .ov-bottom").isVisible());
            const read=page.waitForResponse(r=>r.url()===original);
            await click("#customize-overview > summary");
            await click("[data-refresh]");
            await read;
            await page.waitForFunction(()=>!document.querySelector("[data-refresh][aria-busy]"));
            await page.keyboard.press("Escape");
            assert.equal(await root.locator("[data-retry]:visible").count(),0);
            await click("[data-overview-stat=tunnels]");
            await selected("connections");
            await click("#customize-overview > summary");
            await dialog.locator("[data-widget=board]").uncheck();
            await dialog.locator("button.primary").click();
            await click(".ov-legend-list [data-state-jump=failed]");
            assert.equal(await visible.count(),1);
            await page.reload();
            assert.ok(await root.locator(".ov-board").isHidden());
            await click("#customize-overview > summary");
            await dialog.locator("[data-reset-layout]").click();
            await dialog.locator("button.primary").click();
            await page.goto(url+"&evidence=mixed");
            await click("[data-engine-jump=frp]");
            assert.equal(await visible.count(),1);
            await click("[data-exceptions]");
            assert.equal(await visible.count(),1);
            await click("[data-clear]");
            for (const term of ["12","edge-۱۲","edge12","edge\u200c۱۲","10.1.2.34"]) {
                await root.locator(".ob-search input").fill(term);
                assert.equal(await visible.count(),1);
                assert.match(await visible.innerText(),/edge-12/);
            }
            await visible.locator(".path-evidence summary").click();
            for (const [node,addr] of [["edge-a","192.0.2.1"],["edge-b","192.0.2.2"]]) {
                const detail=await visible.locator(".ob-info").innerText();
                assert.ok(detail.includes(node) && detail.includes(addr));
            }
            await click("[data-clear]");
            await click("[data-view=services]");
            const tunnels=root.locator("[data-board=services] tr:visible .ob-tunnel");
            assert.deepEqual(await tunnels.allTextContents(),["edge-12","west-03"]);
            const [first,second]=await tunnels.evaluateAll(links=>links.map(a=>a.getBoundingClientRect()));
            assert.ok(second.top>=first.bottom,"service tunnel links must occupy separate lines");
            await page.setViewportSize({width:568,height:320});
            await click("[data-view=fleet]");
            const fleet=root.locator("[data-board=fleet]");
            await fleet.locator("tbody tr:visible").last().locator(".path-evidence > summary").first().click();
            const scroll=fleet.locator(".table-wrap").first();
            await scroll.press("End");
            assert.ok(await scroll.evaluate(el=>{
                const link=document.activeElement, box=el.getBoundingClientRect(), rect=link.getBoundingClientRect();
                return link.matches("a.nx-identity") && rect.top>=box.top && rect.bottom<=box.bottom;
            }),"expanded inventory hides focused identity");
            await click("[data-view=services]");
            const firstLink=root.locator("[data-board=services] a.nx-identity").first();
            await firstLink.evaluate(link=>{
                link.focus({preventScroll:true});
                window.scrollBy(0,link.getBoundingClientRect().top-12);
            });
            await page.keyboard.press("Home");
            assert.ok(await firstLink.evaluate(link=>{
                const {top,left,width,height}=link.getBoundingClientRect();
                return link.contains(document.elementFromPoint(left+width/2,top+height/2));
            }),"top bar covers focused service");
            await page.setViewportSize({width,height:900});
            const timed=url+"&findings=2";
            await page.goto(timed);
            await click("[data-view=fleet]");
            await click("[data-board=fleet] .path-evidence summary");
            await click("[data-view=connections]");
            await page.evaluate(()=>document.activeElement.blur());
            const readback=await page.waitForResponse(r=>r.url()===timed);
            assert.ok(readback.ok());
            await page.goto(base+"/?case=overview_empty&lang="+lang);
            assert.equal(await page.locator(".ov-ring [data-tone]").count(),0);
            await click("[data-overview-stat=ping]");
            assert.equal(new URL(page.url()).searchParams.get("case"),"overview_empty");
            assert.deepEqual(errors,[]);
        } finally {await page.close();}
    }
}
