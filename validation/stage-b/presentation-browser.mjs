import {checkNodePickerRetry} from "./node-picker-retry.mjs";

// Shared presentation regression. Uses actual embedded assets and synthetic
// views only. The retry check intercepts the submit event before any Controller request.
export async function validatePanelPresentationBrowser(page, base, selection = {}) {
    const cases = await (await page.request.get(base + "/cases")).json();
    const errors = [];
    const failures = [];
    let views = 0;
    page.on("pageerror", error => errors.push(String(error)));
    const chosen = selection.names ? cases.filter(name => selection.names.includes(name)) : cases.filter((_, i) => i % (selection.parts || 1) === (selection.part || 0));
    const url = (name, lang) => base + "?case=" + encodeURIComponent(name) + "&lang=" + lang;
    for (const name of chosen) for (const lang of ["en", "fa"]) {
        await page.setViewportSize({width: 1440, height: 900});
        const response = await page.goto(url(name, lang), {waitUntil: "load"});
        if (!response.ok()) { failures.push({name, lang, status: response.status()}); continue; }
        await page.evaluate(() => document.fonts.ready);
        for (const theme of ["light", "dark"]) {
            await page.evaluate(t => document.documentElement.dataset.theme = t, theme);
            for (const width of [320, 390, 800, 1440]) {
                await page.setViewportSize({width, height: 900});
                const actual = await page.evaluate(() => {
                    const visible = el => {
                        const r = el.getBoundingClientRect(), s = getComputedStyle(el);
                        return r.width > 0 && r.height > 0 && s.visibility !== "hidden";
                    };
                    const unnamed = [...document.querySelectorAll("input:not([type=hidden]),select,textarea,button,a[href]")]
                        .filter(visible).filter(el => !(
                            el.getAttribute("aria-label")?.trim() ||
                            el.getAttribute("aria-labelledby")?.split(/\s+/).some(id => document.getElementById(id)?.textContent.trim()) ||
                            [...(el.labels || [])].some(l => l.textContent.trim()) ||
                            (["BUTTON","A"].includes(el.tagName) && el.textContent.trim()) || el.title ||
                            (["button","submit","reset"].includes(el.type) && el.value)
                        )).map(el => el.tagName + ":" + (el.name || el.id || ""));
                    // Measure actual chrome, not only the existence of a glyph.
                    // The leading edge follows the field direction (technical
                    // identifiers remain LTR in either locale).
                    const geometry = [];
                    for (const wrapper of document.querySelectorAll("main .select-control,main .suggestion-control")) {
                        if (!visible(wrapper)) continue;
                        const field = wrapper.querySelector("input,select"), glyph = wrapper.querySelector("svg.panel-icon");
                        if (!field || !glyph || !visible(field) || !visible(glyph)) continue;
                        const f = field.getBoundingClientRect(), g = glyph.getBoundingClientRect();
                        const fs = getComputedStyle(field), gs = getComputedStyle(glyph);
                        const select = field.tagName === "SELECT";
                        const leading = !select;
                        const left = leading === (fs.direction === "ltr");
                        const reserved = parseFloat(left ? fs.paddingLeft : fs.paddingRight);
                        const used = left ? g.right - f.left : f.right - g.left;
                        const centered = Math.abs((g.top + g.bottom - f.top - f.bottom) / 2);
                        if (reserved - used < 4 || centered > 2 || gs.pointerEvents !== "none" ||
                            g.left < f.left || g.right > f.right ||
                            fs.direction !== getComputedStyle(wrapper).direction)
                            geometry.push({control:field.name, select, reserved, used, centered, dir:fs.direction});
                    }
                    // Compare meaningful vertical relationships rather than
                    // imposing one universal gap on dense data or inline rows.
                    // Measure the rendered component, including wrapped labels.
                    const rootStyle=getComputedStyle(document.documentElement);
                    const size=key=>parseFloat(rootStyle.getPropertyValue(key));
                    const center=el=>{const r=el.getBoundingClientRect(); return r.top+r.height/2;};
                    for (const preview of document.querySelectorAll("[data-intent-preview]")) {
                        const diagram = preview.querySelector(".route-diagram");
                        if (!diagram || !visible(diagram) || !diagram.querySelector("[data-intent-a]") || !diagram.querySelector("[data-intent-b]"))
                            geometry.push({issue:"missing route preview"});
                    }
                    for (const route of document.querySelectorAll(".route-diagram")) {
                        if (!visible(route)) continue;
                        const icons = [...route.querySelectorAll(":scope > div > svg")];
                        if (icons.length !== 3 || icons.some(icon => !visible(icon) || Math.abs(center(icon)-center(icons[0])) > 1))
                            geometry.push({issue:"route icon alignment"});
                        for (const step of route.querySelectorAll(":scope > div:not(:last-child)")) {
                            const line = getComputedStyle(step, "::after");
                            const y = step.getBoundingClientRect().top + parseFloat(line.top);
                            if (!parseFloat(line.width) || !parseFloat(line.borderTopWidth) || !Number.isFinite(y) || Math.abs(y-center(step.firstElementChild)) > 1)
                                geometry.push({issue:"route connector alignment"});
                        }
                    }
                    for (const input of document.querySelectorAll("main label.check > input:is([type=checkbox],[type=radio])")) {
                        if (!visible(input)) continue;
                        const label=input.parentElement, firstLine=label.getBoundingClientRect().top+parseFloat(getComputedStyle(label).lineHeight)/2;
                        if (Math.abs(center(input)-firstLine)>1 || Math.abs(input.getBoundingClientRect().width-size("--check-size"))>1)
                            geometry.push({control:input.name,issue:"check first line",delta:center(input)-firstLine});
                    }
                    for (const icon of document.querySelectorAll("main :is(button,.button) > svg.panel-icon")) {
                        if (!visible(icon)) continue;
                        const action=icon.parentElement;
                        if (Math.abs(center(icon)-center(action))>1 || Math.abs(icon.getBoundingClientRect().width-size("--control-icon"))>1)
                            geometry.push({control:action.tagName,issue:"action icon",delta:center(icon)-center(action)});
                    }
                    for (const plot of document.querySelectorAll(".ov-plot svg,.capacity-trend svg")) {
                        if (!visible(plot)) continue;
                        const m=plot.getScreenCTM();
                        if (!m || Math.abs(m.a-m.d)>.01) geometry.push({issue:"distorted chart"});
                        const bounds=plot.viewBox.baseVal;
                        for(const text of plot.querySelectorAll(".capacity-trend-axis text")) {
                            const r=text.getBBox();
                            if(r.x<bounds.x-0.5 || r.x+r.width>bounds.x+bounds.width+0.5)
                                geometry.push({issue:"chart axis outside plot",x:r.x,label:text.textContent});
                        }
                        const keys=plot.closest(".summary-card")?.querySelectorAll(".ov-rates strong");
                        if (keys?.length===2) plot.querySelectorAll("path").forEach((line,i)=>{
                            if (!keys[i] || getComputedStyle(line).stroke!==getComputedStyle(keys[i]).color)
                                geometry.push({issue:"chart legend",i});
                        });
                    }
                    if (innerWidth <= 800) {
                        const actions = document.querySelectorAll("main a.back-link,main .summary-card .section-head a,main [data-node-summary] a,main .op-counts a,main a.context-link,main p > a[href^='/operations/'],main li > a[href^='#finding-']");
                        for (const link of actions) {
                            if (!visible(link)) continue;
                            const r = link.getBoundingClientRect();
                            if (Math.min(r.width, r.height) < size("--compact-control-height") - 1)
                                geometry.push({issue:"compact action target", label:link.textContent.trim(), width:r.width, height:r.height});
                        }
                    }
                    for (const link of document.querySelectorAll("main td > a[href]:has(+ details)")) {
                        if (!visible(link)) continue;
                        const r = link.getBoundingClientRect();
                        const summary = link.nextElementSibling.querySelector(":scope > summary");
                        const s = summary?.getBoundingClientRect();
                        // Compact tables can lay these controls side by side.
                        const overlap = s && Math.min(r.right, s.right) - Math.max(r.left, s.left) > 0.5 &&
                            Math.min(r.bottom, s.bottom) - Math.max(r.top, s.top) > 0.5;
                        if (Math.min(r.width, r.height) < 24 || (overlap && visible(summary)))
                            geometry.push({issue:"table link beside disclosure",width:r.width,height:r.height});
                    }
                    for (const link of document.querySelectorAll("a[href]")) {
                        if (visible(link) && getComputedStyle(link).textDecorationLine.includes("underline"))
                            geometry.push({issue:"underlined link", label:link.textContent.trim()});
                    }
                    for (const choice of document.querySelectorAll("a.method-choice")) {
                        if (!visible(choice)) continue;
                        const group = choice.parentElement;
                        const columns = getComputedStyle(group).gridTemplateColumns.split(" ").filter(t=>t!=="0px").length;
                        const available = choice.closest(".node-methods").querySelector("h2").offsetWidth;
                        const gap = parseFloat(getComputedStyle(group).columnGap);
                        if (getComputedStyle(choice).display !== "grid" || !Number.isFinite(gap) ||
                            Math.abs(choice.getBoundingClientRect().width * columns + gap * (columns-1) - available) > 1)
                            geometry.push({issue:"installation choice alignment"});
                    }
                    const contentFlow = [];
                    for (const parent of document.querySelectorAll("main .card:not(.metric,.summary-card),main .record:not([data-repeat-row],.section-head),main details[open]")) {
                        if (!visible(parent)) continue;
                        const children = [...parent.children].filter(visible);
                        for (let i = 1; i < children.length; i++) {
                            const a = children[i-1], b = children[i];
                            const ar = a.getBoundingClientRect(), br = b.getBoundingClientRect();
                            if (!a.matches("h1,h2,h3,p,.section-head,form,.table-wrap,.workspace-grid,dl") ||
                                !b.matches("p,.sub,h3,.button,.context-actions,form,.table-wrap,.workspace-grid,details,dl") ||
                                b.matches(".empty,.record") || a.matches(".empty,.record") ||
                                br.top < ar.top + 1 || Math.min(ar.right,br.right) <= Math.max(ar.left,br.left))
                                continue;
                            const gap = br.top-ar.bottom;
                            const isRelated = a.matches("h1,h2,h3,p,.section-head") && b.matches("p:not(.alert),small.sub");
                            const minimum = isRelated ? 4 : 8;
                            if (gap < minimum-1) contentFlow.push({before:a.tagName+"."+a.className, after:b.tagName+"."+b.className, gap, minimum});
                        }
                    }
                    const fieldHelp = [];
                    for (const help of document.querySelectorAll("main .field-help")) {
                        if (!visible(help)) continue;
                        const group=help.closest(".field,.field-group");
                        if (!group) {
                            fieldHelp.push({id:help.id,text:help.textContent.trim(),issue:"missing field group"});
                            continue;
                        }
                        const previous=[...group.children].filter(e=>e!==help&&visible(e)).at(-1);
                        const controls=[...group.querySelectorAll("input:not([type=hidden]),select,textarea,summary[aria-describedby]")].filter(visible);
                        const gap=previous ? help.getBoundingClientRect().top-previous.getBoundingClientRect().bottom : -1;
                        if (!help.id || !controls.some(c=>(c.getAttribute("aria-describedby")||"").split(/\s+/).includes(help.id)) || gap<0 || gap>8)
                            fieldHelp.push({id:help.id,gap,controls:controls.length});
                    }
                    const duplicateIDs=[...document.querySelectorAll("[id]")].map(e=>e.id).filter((id,i,ids)=>id && ids.indexOf(id)!==i);
                    const plot=document.querySelector("[data-link-rate-chart]");
                    const ingress=plot?.querySelector(".rate-key.ingress"), egress=plot?.querySelector(".rate-key.egress");
                    const indistinctSeries=!!(ingress&&egress&&getComputedStyle(ingress).backgroundColor===getComputedStyle(egress).borderTopColor);
                    const backLinks=[...document.querySelectorAll("main .back-link")].filter(visible).filter(a=>{
                        const icon=a.querySelector("svg.panel-icon");
                        return !icon || getComputedStyle(a).textDecorationLine.includes("underline") ||
                            (document.documentElement.dir==="rtl" ? getComputedStyle(icon).transform!=="none" : getComputedStyle(icon).transform==="none");
                    }).map(a=>a.getAttribute("href"));
                    return {scroll: document.documentElement.scrollWidth,
                        dir: document.documentElement.dir, lang: document.documentElement.lang,
                        theme: document.documentElement.dataset.theme, title: document.title,
                        font: document.fonts.check("14px Vazirmatn"),
                        headings: [...document.querySelectorAll("main h1")].filter(visible).length,
                        unnamed, geometry, contentFlow, fieldHelp, backLinks, duplicateIDs, indistinctSeries};
                });
                views++;
                if (actual.scroll > width + 1 || actual.dir !== (lang === "fa" ? "rtl" : "ltr") ||
                    actual.lang !== lang || actual.theme !== theme || actual.headings !== 1 ||
                    actual.unnamed.length || actual.geometry.length || actual.contentFlow.length || actual.fieldHelp.length || actual.backLinks.length || actual.duplicateIDs.length || actual.indistinctSeries ||
                    (lang === "fa" && !actual.font))
                    failures.push({name,lang,theme,width,actual});
            }
        }
        for (const selector of ["aside nav a", "main nav.tabs a", ".fleet-tiles a", ".section-head > a", "main td a", "main p a"]) {
            const nav = page.locator(selector).first();
            if (await nav.isVisible()) {
                await nav.hover();
                if (await nav.evaluate(el => getComputedStyle(el).textDecorationLine.includes("underline")))
                    failures.push({name,lang,issue:"navigation hover underline"});
            }
        }
    }
    if (!selection.part && !selection.names) await validatePanelControlInk(page,base);
    // Exercise the shared navigation and disclosure controls in both languages.
    if (!selection.part && !selection.names) for (const lang of ["en","fa"]) {
        await page.goto(url("restore",lang));
        const archive=page.locator("#upload-archive");
        if (await archive.evaluate(el=>el.open)) failures.push({lang,issue:"upload expanded before selection"});
        await archive.locator("summary").click();
        await archive.locator('form[enctype="multipart/form-data"] input[type=file]').waitFor();
        await page.goto(url("monitoring_retention",lang));
        await page.locator("#retention-settings > summary").click();
        const duration = page.locator("[data-duration-options]").filter({has:page.locator("input[name=max_age]")});
        const preset = duration.locator("select"), custom = duration.locator("input");
        if (await preset.inputValue() !== "720h" || await custom.isVisible())
            failures.push({lang,issue:"whole-hour retention must match a preset"});
        await preset.selectOption("custom");
        await custom.fill("90h");
        await preset.selectOption("168h");
        const submittedAge = await preset.evaluate(el=>new FormData(el.form).getAll("max_age"));
        await preset.selectOption("custom");
        if (submittedAge.join(",")!=="168h" || await custom.inputValue()!=="90h")
            failures.push({lang,issue:"duration submission or custom value lost"});
        for (const kind of ["monitoring_fleet","human_monitoring_fleet"]) {
            await page.goto(url(kind,lang));
            const form = page.locator("#monitoring-fleet form.network-filters");
            const names = await form.evaluate(el=>Array.from(new FormData(el).keys()).sort().join(","));
            if (names!=="contact,group,q" || await page.locator("[data-fleet-metric]").count()!==3)
                failures.push({kind,lang,issue:"exact node and fleet filters must be separate"});
            const continuity = await page.locator("[data-fleet-traffic] .ov-plot").evaluate(el=>{
                const end = Math.floor(Number(el.dataset.end)/60);
                el.dataset.points = [[end-4,0,2,2],[end-3,1,3,2],[end-1,2,4,2],[end,1,2,1]].join(";");
                window.overviewPlot(el,15);
                return [...el.querySelectorAll("path")].map(path=>path.getAttribute("d").replace(/[^ML]/g,"")).join(",");
            });
            if (continuity!=="MLMM,MLMM") failures.push({kind,lang,issue:"chart crossed a gap or changed coverage"});
            const record = page.locator(".fleet-record").first();
            await page.locator("[data-monitoring-row] [data-node-toggle]").first().press("Enter");
            if (!await record.locator("h3").first().isVisible())
                failures.push({kind,lang,issue:"collection details unavailable"});
        }
        await checkNodePickerRetry(page, base, lang);
        if (lang==="en") {
            await checkInventoryRefresh(page, base);
            await checkShellRefresh(page.context().browser(), base);
            await checkOverviewRateOrder(page, base);
            await checkOverviewColumnOrder(page,base);
            await checkOverviewDensity(page, base);
            await checkOverviewReturn(page.context().browser(),base);
        }
        await page.setViewportSize({width:1024,height:720});
        await page.goto(url("overview",lang));
        // Findings and the four summaries precede traffic and Check-Host.
        // Detailed lifecycle evidence remains reachable below the board.
        await page.setViewportSize({width:1440,height:900});
        const tiles=page.locator("[data-overview-connections] [data-lifecycle]");
        if (await tiles.count()!==2 || await tiles.first().getAttribute("href")!=="/connectivity/connections/group/fixture" ||
            await tiles.last().getAttribute("data-lifecycle")!=="unknown" || !(await tiles.last().getAttribute("aria-label"))?.includes("Workflow"))
            failures.push({lang,issue:"recorded connection lifecycle preview"});
        await page.locator("[data-view=fleet]").click();
        const overview = await page.evaluate(() => {
            const chart = document.querySelector("[data-overview-traffic]");
            const contact = document.querySelector("[data-automatic-checks]");
            const capacity = document.querySelector("[data-overview-node-capacity]");
            const rect = el => el.getBoundingClientRect();
            return {weighted: rect(contact).width > rect(chart).width && Math.abs(rect(chart).top-rect(contact).top) < 2,
                inOrder: rect(document.querySelector("[data-overview-findings]")).bottom <= rect(document.querySelector(".nx-stats")).top &&
                    rect(document.querySelector(".nx-stats")).bottom <= Math.min(rect(chart).top,rect(contact).top) &&
                    Math.max(rect(chart).bottom,rect(contact).bottom) <= rect(capacity).top,
                chartValues: !!document.querySelector("#overview-link-traffic .chart-values summary"),
                navGroups: document.querySelectorAll("#navigation .nav-caption").length,
                memoryMeters:capacity.querySelectorAll("td[data-memory] meter").length,
                diskMeters:capacity.querySelectorAll("td[data-disk] meter").length};
        });
        if (!overview.weighted || !overview.inOrder || !overview.chartValues || overview.navGroups!==3 || overview.memoryMeters!==1 || overview.diskMeters!==1)
            failures.push({lang,issue:"overview evidence hierarchy",overview});
        await page.locator(".chart-values summary").click();
        if (!await page.locator(".chart-values tbody tr").first().isVisible())
            failures.push({lang,issue:"chart keyboard-readable data equivalent"});
        await page.setViewportSize({width:390,height:844});
        const exceptions = page.locator(".ov-tools [data-exceptions]");
        await exceptions.click();
        await page.locator("[data-view=connections]").click();
        if (await exceptions.getAttribute("aria-pressed") !== "false")
            failures.push({lang, issue:"node filter leaked into connections"});
        for (const view of ["connections","fleet","services"]) {
            await page.locator("[data-view="+view+"]").click();
            if (view==="fleet" && await exceptions.getAttribute("aria-pressed") !== "true")
                failures.push({lang,issue:"node filter not restored"});
            await page.locator(".ov-tools [data-clear]").click();
            if (await page.locator("[data-board="+view+"] .table-wrap").evaluate(el=>el.scrollWidth>el.clientWidth+1))
                failures.push({lang,view,issue:"mobile overview table overflow"});
        }
        const stacked = await page.evaluate(() => {
            const c=document.querySelector("[data-overview-traffic]").getBoundingClientRect();
            const d=document.querySelector("[data-automatic-checks]").getBoundingClientRect();
            return c.top>=d.bottom && Math.abs(c.width-d.width)<2;
        });
        if(!stacked) failures.push({lang,issue:"narrow overview layout"});
        await page.goto(url("overview_empty",lang));
        if(await page.locator("[data-link-rate-chart], [data-overview-node-capacity], .overview-distribution").count())
            failures.push({lang,issue:"empty overview fabricated chart or measurements"});
        await page.goto(url("operations",lang));
        const counts=await page.locator("[data-page-operation-summary] a").evaluateAll(links=>links.map(a=>
            [a.pathname,new URL(a.href).searchParams.get("state"),a.querySelector("bdi")?.textContent]));
        if(JSON.stringify(counts)!==JSON.stringify([["/operations","uncertain","2"],["/operations","verified","1"]]) || !await page.locator("[data-page-operation-summary]").isVisible())
            failures.push({lang,issue:"current filtered page counts",counts});
        await page.goto(url("operations_empty",lang));
        if(await page.locator("[data-page-operation-summary]").count()) failures.push({lang,issue:"empty operations summary"});
        for (const width of [1024,1440]) {
            await page.setViewportSize({width,height:720});
            await page.goto(url("overview",lang));
            const summaryCards = await page.locator(".nx-stats > a").evaluateAll(xs => xs.map(x => {
                const r=x.getBoundingClientRect();
                return {top:Math.round(r.top),bottom:Math.round(r.bottom),width:r.width,
                    overflow:x.scrollWidth>x.clientWidth+1};
            }));
            if (summaryCards.length!==4 || summaryCards.some(x=>x.top!==summaryCards[0].top || x.overflow) ||
                await page.evaluate(()=>document.documentElement.scrollWidth>document.documentElement.clientWidth+1))
                failures.push({lang,width,issue:"overview desktop KPI row or overflow",summaryCards});
        }
        await page.setViewportSize({width:390,height:844});
        const narrowCards = await page.locator(".nx-stats > a").evaluateAll(xs => xs.map(x => {
            const r=x.getBoundingClientRect();
            return {top:r.top,bottom:r.bottom,overflow:x.scrollWidth>x.clientWidth+1};
        }));
        if (narrowCards.length!==4 || narrowCards.some((x,i)=>x.overflow || x.top!==narrowCards[i-i%2].top || (i>=2 && x.top<narrowCards[i-2].bottom-1)) ||
            await page.evaluate(()=>document.documentElement.scrollWidth>document.documentElement.clientWidth+1))
            failures.push({lang,issue:"overview narrow KPI reflow or overflow",narrowCards});
        if (await page.locator("#navigation nav a svg.panel-icon").count() !== 11)
            failures.push({lang,issue:"owner navigation icon consistency"});
        // Check wide data composition and task-focused form bounds.
        await page.setViewportSize({width:2400,height:1000});
        await page.goto(url("overview",lang));
        const wide = await page.locator("main").evaluate(el => ({
            width:el.getBoundingClientRect().width,
            sidebar:document.querySelector("aside").getBoundingClientRect().width
        }));
        if (wide.width < 2400-wide.sidebar-2)
            failures.push({lang,issue:"wide data workspace is artificially constrained",wide});
        const language = await page.locator(".language-switch").evaluate(el => ({
            controls:el.querySelectorAll("[lang]").length,
            selected:el.querySelectorAll("[aria-current=true],[aria-pressed=true]").length,
            label:el.getAttribute("aria-label")
        }));
        if (language.controls!==2 || language.selected!==1 || !language.label)
            failures.push({lang,issue:"language switch semantics",language});
        await page.goto(url("connections_populated",lang));
        for (const width of [801,1024,1050,1280,1440]) {
            await page.setViewportSize({width,height:900});
            const fits=await page.locator("main .network-list td .chip:visible").evaluateAll(chips=>{
                const engine=chips.find(el=>el.textContent==="Backhaul");
                if (!engine) return false;
                const text=document.createRange();
                text.selectNodeContents(engine.querySelector("bdi") || engine);
                const wrap=engine.closest(".table-wrap");
                return text.getClientRects().length===1 && engine.scrollWidth<=engine.clientWidth+1 &&
                    wrap.scrollWidth<=wrap.clientWidth+1;
            });
            if (!fits) failures.push({lang,width,issue:"engine label split or overflowing"});
        }
        // The six canonical tabs are independent of General's status cards.
        const destinations = ["/settings", "/settings/updates", "/settings/alerts",
            "/settings/management", "/settings/users", "/settings/access"];
        for (const width of [390,1440,2400]) {
            await page.setViewportSize({width,height:900});
            for (const active of destinations) {
                const response=await page.goto(base+active+"?lang="+lang);
                if(!response.ok()) failures.push({active,lang,width,issue:"settings route",status:response.status()});
                await page.evaluate(()=>document.fonts.ready);
                const settings=await page.locator("[data-settings-navigation]").evaluateAll(es=>es.map(nav=>({
                    paths:[...nav.querySelectorAll("a")].map(a=>a.getAttribute("href")),
                    current:[...nav.querySelectorAll('[aria-current="page"]')].map(a=>a.getAttribute("href")),
                    gap:nav.nextElementSibling.getBoundingClientRect().top-nav.getBoundingClientRect().bottom,
                    scroll:document.documentElement.scrollWidth
                })));
                if(settings.length!==1||JSON.stringify(settings[0].paths)!==JSON.stringify(destinations)||
                    JSON.stringify(settings[0].current)!==JSON.stringify([active])||settings[0].gap<8||settings[0].scroll>width+1)
                    failures.push({active,lang,width,issue:"settings navigation and spacing",settings});
                if (active==="/settings") {
                    const local=page.locator("[data-settings-theme]");
                    const toggle=page.locator("#theme");
                    const readTheme=async()=>{
                        const result=await page.evaluate(()=>{
                            const selected=document.documentElement.dataset.theme;
                            const dark=selected ? selected==="dark" : matchMedia("(prefers-color-scheme: dark)").matches;
                            const icons=[...document.querySelectorAll("#theme,[data-settings-theme]")].map(btn=>
                                [...btn.querySelectorAll(".icon-sun,.icon-moon")].filter(g=>getComputedStyle(g).display!=="none")
                                    .map(g=>g.getAttribute("class")).join(" "));
                            return {dark,icons};
                        });
                        if(result.icons.length!==2 || result.icons.some(icon=>icon!==(result.dark?"icon-sun":"icon-moon")))
                            failures.push({lang,width,issue:"theme icons",result});
                        return result.dark;
                    };
                    const before=await readTheme();
                    await local.click();
                    if (await readTheme()===before) failures.push({lang,width,issue:"settings theme"});
                    await toggle.click();
                    if (await readTheme()!==before) failures.push({lang,width,issue:"shared theme"});
                    const cards=await page.locator("[data-daily-status] a").evaluateAll(ls=>ls.map(a=>a.getAttribute("href")));
                    if(JSON.stringify(cards)!==JSON.stringify(["/settings/updates","/settings/alerts","/settings/access"]) ||
                        await page.locator('main a[href^="/settings"]').count()!==destinations.length+cards.length)
                        failures.push({lang,width,issue:"missing or duplicate settings links",cards});
                }
                if (active==="/settings/users" && width>=1440) {
                    const y=await page.locator('input[name=account],#account-password').evaluateAll(fields=>
                        fields.slice(0,2).map(el=>el.getBoundingClientRect().top));
                    if (y.length!==2 || Math.abs(y[0]-y[1])>1)
                        failures.push({lang,width,issue:"account fields alignment",y});
                }
            }
        }
        await page.setViewportSize({width:2400,height:1000});
        await page.goto(url("node_add",lang));
        const cards=await page.locator(".node-methods a.method-choice").evaluateAll(es=>es.map(el=>{
            const c=el.getBoundingClientRect();
            return {href:el.pathname, left:c.left, right:c.right, bottom:c.bottom, top:c.top, width:c.width, height:c.height};
        }));
        if(cards.length!==4||new Set(cards.map(c=>c.href)).size!==4||cards.some((c,i)=>c.height<44||c.width>1200||cards.slice(0,i).some(prev=>Math.max(c.top-prev.bottom,c.left-prev.right,prev.left-c.right)<8)))
            failures.push({lang,issue:"onboarding method links or spacing",cards});
        await page.goto(url("storage",lang));
        if(!await page.locator("main").getByText("9.17 MB",{exact:true}).first().isVisible() || !await page.locator("main").getByText("9172659 B",{exact:true}).first().isVisible())
            failures.push({lang,issue:"adaptive storage size or exact byte evidence missing"});
        await page.setViewportSize({width:390,height:844});
        await page.goto(url("nodes",lang));
        for(const selector of ["[data-node-inventory] tbody a[data-inventory-open]","[data-node-inventory] [data-contact-state]"]) {
            const box=await page.locator(selector).first().boundingBox();
            if(!box || box.y+box.height>844) failures.push({lang,issue:"first node below mobile fold",selector,box});
        }
        await page.goto(url("onboarding_command_form",lang));
        const options=page.locator("[data-install-options]");
        if(await options.evaluate(el=>el.open)) failures.push({lang,issue:"unexpected advanced install options"});
        await options.locator("summary").click();
        await options.locator("[name=certificate_expiry_mode]").selectOption("date");
        await options.locator("[name=certificate_expiry]").fill("2027-01-02T03:04");
        await options.locator("summary").click();
        if(!(await options.locator("summary").innerText()).includes("2027-01-02T03:04"))
            failures.push({lang,issue:"collapsed certificate choice"});
        await page.goto(url("connection_new",lang));
        const endpointHelp = await page.evaluate(() => {
            const help = document.getElementById("connection-endpoint-help");
            return {text: help?.textContent.trim(), controls: ["server_side","server_host","control_port"].map(name => {
                const el = document.querySelector(`[name="${name}"]`);
                return !!el && (el.getAttribute("aria-describedby") || "").split(/\s+/).includes(help?.id);
            })};
        });
        if (!endpointHelp.text || endpointHelp.controls.some(ok => !ok))
            failures.push({lang,issue:"narrow connection endpoint help association",endpointHelp});
        const field = page.locator("main label:visible:has(input:visible:not([type=hidden]):not([type=checkbox]))").first();
        if (await field.count()) {
            const weights = await field.evaluate(el => [Number(getComputedStyle(el).fontWeight),Number(getComputedStyle(el.querySelector("input")).fontWeight)]);
            if (weights[1] >= weights[0]) failures.push({lang,issue:"label/value hierarchy",weights});
        }
        // Check the native select's visual wrapper, end inset and keyboard
        // semantics without replacing or intercepting the native control.
        const suggestions = await page.locator("[data-node-picker] input[name]").evaluateAll(es=>es.map(el=>({
            name:el.name,
            editable:!el.readOnly&&!el.disabled, single:el.closest("[data-node-picker]").hasAttribute("data-single-node-picker"), hidden:el.hidden,
            disclosure:!!el.closest("[data-node-picker]").querySelector("details:not([hidden]) summary, [role=combobox]:not([hidden])"),
            described:!!document.getElementById(el.getAttribute("aria-describedby")),
            labelled:!!el.labels?.length
        })));
        if(JSON.stringify(suggestions.map(x=>x.name).sort())!==JSON.stringify(["credential_a","credential_b","node_a","node_b"])||
            suggestions.some(x=>!x.editable||!x.disclosure||!x.described||!x.labelled||(x.single!==x.hidden)))
            failures.push({lang,issue:"searchable node and credential selection semantics",suggestions});
        const picker = page.locator("[data-node-picker]").first();
        const selected = picker.locator("input[name]");
        const search = picker.locator("[data-node-search]");
        const choices = picker.locator("[data-node-choice]");
        const previousNode = await selected.inputValue();
        await search.focus();
        await choices.first().waitFor();
        if (await choices.count()!==25 || !await search.evaluate(el=>document.activeElement===el))
            failures.push({lang,issue:"node picker initial page/focus"});
        await picker.locator("[data-node-more]").click();
        await choices.nth(49).waitFor();
        await picker.locator("[data-node-more]").click();
        await choices.nth(60).waitFor();
        if (await choices.count()!==61 || await picker.locator("[data-node-more]").isVisible())
            failures.push({lang,issue:"node picker incomplete pagination"});
        await search.fill("fixture-picker-060");
        await picker.locator('[data-node-choice="fixture-picker-060"]').waitFor();
        if (await choices.count()!==1 || await selected.inputValue()!==previousNode)
            failures.push({lang,issue:"node search changed selection or kept stale results"});
        await search.press("Escape");
        if (await search.getAttribute("aria-expanded")!=="false" || !await search.evaluate(el=>document.activeElement===el))
            failures.push({lang,issue:"node picker Escape/focus"});
        await search.click();
        await choices.first().waitFor();
        await search.fill("fixture-no-match");
        await page.waitForFunction(()=>{const s=document.querySelector("[data-node-status]");return s.textContent===s.closest("[data-node-picker]").dataset.empty;});
        await search.fill("fixture-error");
        await page.waitForFunction(()=>{const s=document.querySelector("[data-node-status]");return s.textContent===s.closest("[data-node-picker]").dataset.failed;});
        await search.fill("fixture-picker-060");
        await picker.locator('[data-node-choice="fixture-picker-060"]').waitFor();
        await search.press("ArrowDown");
        if (!await search.evaluate(e=>document.getElementById(e.getAttribute("aria-activedescendant"))?.dataset.nodeChoice==="fixture-picker-060"))
            failures.push({lang,issue:"keyboard did not highlight filtered node"});
        await search.press("Enter");
        if (await selected.inputValue()!=="fixture-picker-060" || await search.getAttribute("aria-expanded")!=="false" ||
            !await search.evaluate(el=>document.activeElement===el) ||
            await page.locator("[data-connection-configuration]").isVisible())
            failures.push({lang,issue:"node choice did not update draft/focus"});
        await search.click();
        await search.fill(previousNode);
        await picker.locator("[data-node-manual]").click();
        if (!await page.locator("[data-connection-configuration]").isVisible())
            failures.push({lang,issue:"manual node restoration failed"});
        const select = page.locator("select[name=connectivity]");
        const selectStyle = await select.evaluate(el => {
            const w = el.parentElement, c = getComputedStyle(w.querySelector("svg.panel-icon")), s = getComputedStyle(el);
            return {wrapper:w.classList.contains("select-control"), inset:parseFloat(c.insetInlineEnd),
                pointer:c.pointerEvents, padding:parseFloat(s.paddingInlineEnd), appearance:s.appearance};
        });
        if (!selectStyle.wrapper || selectStyle.inset < 12 || selectStyle.padding < 32 ||
            selectStyle.pointer !== "none" || selectStyle.appearance !== "none")
            failures.push({lang,issue:"native select affordance geometry",selectStyle});
        await select.focus();
        if (!await select.evaluate(el => document.activeElement === el && getComputedStyle(el).outlineStyle !== "none"))
            failures.push({lang,issue:"native select keyboard focus"});
        await page.goto(url("node",lang));
        const metadata=page.locator("#node-metadata");
        if (!await metadata.evaluate(el=>el.open)) await metadata.locator("summary").click();
        for (const width of [390,1024]) {
            await page.setViewportSize({width,height:900});
            for (const add of await metadata.locator("[data-repeat-add]").all()) {
                const rows=add.locator("xpath=..").locator("[data-repeat-row]");
                const count=await rows.count();
                await add.click();
                const row=rows.last(), remove=row.locator("[data-repeat-remove]");
                const aligned=await row.evaluate(el=>{
                    const button=el.querySelector("[data-repeat-remove]").getBoundingClientRect();
                    const fields=[...el.querySelectorAll("input,textarea")].map(f=>f.getBoundingClientRect());
                    if (innerWidth<=800) return button.top-Math.max(...fields.map(f=>f.bottom))>=12;
                    return fields.every(f=>Math.abs(f.top-button.top)<2 && Math.abs(f.height-button.height)<2 &&
                        Math.max(button.left-f.right,f.left-button.right)>=12);
                });
                await remove.click();
                if (!aligned || await rows.count()!==count || !await add.evaluate(el=>document.activeElement===el))
                    failures.push({lang,width,issue:"metadata row spacing, alignment or removal"});
            }
        }
        for (const section of ["resources","network"]) {
            await page.locator('[data-detail-navigation] a[href="#node-view-'+section+'"]').click();
            const panel=page.locator("#node-view-"+section);
            const report=panel.locator(".node-report");
            await report.locator("summary").click();
            if (!await report.locator("p").first().isVisible()) failures.push({lang,section,issue:"missing report details"});
            await report.locator("summary").click();
            for (const width of [1440,390]) {
                await page.setViewportSize({width,height:900});
                const ok=await panel.evaluate((el,section)=>{
                    if (document.documentElement.scrollWidth>innerWidth+1) return false;
                    if (section==="network") {
                        const table=el.querySelector(".node-addresses");
                        return table?.textContent.includes("IPv4") && table.textContent.includes("IPv6");
                    }
                    const cards=[...el.querySelectorAll(".node-readings .capacity-reading")].map(c=>c.getBoundingClientRect());
                    return cards.length===4 && cards.every(c=>innerWidth<500 ? c.left===cards[0].left :
                        c.top===cards[0].top && c.height===cards[0].height);
                },section);
                if (!ok) failures.push({lang,width,section,issue:"node readings or address layout"});
            }
        }
        await page.locator('[data-detail-navigation] a[href="#node-view-connections"]').click();
        const connections=page.locator("#node-view-connections");
        const routes=connections.locator("[data-node-connection]");
        if (await routes.count()!==1 || await connections.locator("[data-node-service]").count()!==1 ||
            (await connections.innerText()).includes("fixture-link"))
            failures.push({lang,issue:"duplicate route or visible technical ID"});
        await routes.first().locator("summary").click();
        if (!(await routes.first().innerText()).includes("fixture-link")) failures.push({lang,issue:"missing connection ID"});
        for (const kind of ["monitoring_runtime","human_monitoring_runtime"]) {
            await page.goto(url(kind,lang));
            if (await page.locator("[data-gauge]").count()!==2 || await page.locator('[data-gauge="swap_used"]').count() ||
                await page.locator(".sample-table").count()!==2) failures.push({kind,lang,issue:"gauges or history"});
            if (await page.locator(".sample-history[open]").count()) failures.push({lang,kind,issue:"raw history should start collapsed"});
            await page.locator(".sample-history > summary").click();
            await page.locator(".mt-history > summary").click();
            for (const table of await page.locator(".sample-table").all()) {
                const details=table.locator("details").first();
                await details.locator("summary").click();
                if (await table.locator("tbody tr").count()!==5 || !await details.evaluate(el=>el.open) ||
                    await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth+1))
                    failures.push({lang,kind,issue:"sample disclosure or horizontal overflow"});
            }
        }
        const sheet=page.locator("dialog.admin-dialog[open]");
        for (const [view,id] of [["account_inventory","add-user"],["schedules","new-schedule"],
            ["backup_destinations","new-destination"],["settings_alerts","add-channel"]]) {
            await page.goto(url(view,lang));
            const trigger=page.locator('a[data-admin-open][href="#'+id+'"]');
            const editor=page.locator("#"+id);
            if (await editor.isVisible() || !await trigger.isVisible())
                failures.push({lang,view,issue:"editor stacked below catalog or trigger hidden"});
            await trigger.press("Enter");
            await sheet.waitFor();
            if (!await editor.isVisible() || await sheet.evaluate(d=>d.scrollWidth>d.clientWidth+1))
                failures.push({lang,view,issue:"inaccessible or overflowing editor"});
            await page.keyboard.press("Escape");
            await sheet.waitFor({state:"detached"});
            if (!await trigger.evaluate(el=>document.activeElement===el))
                failures.push({lang,view,issue:"editor did not return focus"});
            await page.goto(url(view,lang)+"#"+id);
            await editor.waitFor();
            if (!await editor.evaluate(el=>el.open))
                failures.push({lang,view,issue:"direct editor link"});
        }
        await page.goto(url("settings_access",lang));
        const addClient=page.locator('a[data-admin-open][href="#add-client"]');
        for (const width of [390,1024]) {
            await page.setViewportSize({width,height:720});
            const summary=page.locator("[data-grant-summary]").first();
            if (!await summary.count()) failures.push({lang,width,issue:"missing scoped grant summary"});
            else {
                if (!await summary.evaluate(el=>el.open)) await summary.locator("summary").click();
                const scope=await summary.innerText();
                if (!scope.includes("fixture-node") || await page.evaluate(()=>document.documentElement.scrollWidth)>width+1)
                    failures.push({lang,width,issue:"grant summary scope or responsive overflow"});
            }
            if (await page.locator("#add-client").isVisible())
                failures.push({lang,width,issue:"blank client editor should start closed"});
            await addClient.click();
            await sheet.waitFor();
            for (const theme of ["light","dark"]) {
                await page.evaluate(t=>document.documentElement.dataset.theme=t,theme);
                const grant = sheet.locator("[data-repeat-row]").first();
                const geometry = await grant.evaluate(row => {
                    const fields=[...row.querySelectorAll("input:not([type=hidden])")].filter(x=>x.getClientRects().length);
                    const remove=row.querySelector("[data-repeat-remove]"), list=row.closest("[data-repeat-list]");
                    const add=list.parentElement.querySelector("[data-repeat-add]");
                    const rr=remove.getBoundingClientRect(), rb=row.getBoundingClientRect(), ab=add.getBoundingClientRect();
                    return {gap:rr.top-Math.max(...fields.map(x=>x.getBoundingClientRect().bottom)),
                        addGap:ab.top-list.getBoundingClientRect().bottom, border:getComputedStyle(row).borderTopWidth,
                        removeHeight:rr.height, icon:!!remove.querySelector("svg"), rowWidth:rb.width};
                });
                if (geometry.gap < 12 || geometry.addGap < 8 || parseFloat(geometry.border) < 1 ||
                    geometry.removeHeight < 36 || !geometry.icon)
                    failures.push({lang,width,theme,issue:"editable grant row spacing",geometry});
            }
            await sheet.locator('input[name="id"]').fill("draft-client");
            await sheet.locator("header button").click();
            await sheet.waitFor({state:"detached"});
        }
        await addClient.press("Enter");
        if (await sheet.locator('input[name="id"]').inputValue()!=="draft-client")
            failures.push({lang,issue:"client draft lost after closing editor"});
        const rowCount=await page.locator("[data-repeat-row]").count();
        await page.locator("[data-repeat-add]").click();
        if (await page.locator("[data-repeat-row]").count() !== rowCount+1 ||
            !await page.locator("[data-repeat-row]").last().locator("input").first().evaluate(el=>document.activeElement===el))
            failures.push({lang,issue:"adding grant row loses focus or row"});
        await page.locator("[data-repeat-remove]").last().click();
        if (await page.locator("[data-repeat-row]").count() !== rowCount)
            failures.push({lang,issue:"removing grant row does not restore count"});
        await sheet.locator("header button").click();
        await sheet.waitFor({state:"detached"});
        await page.locator('a[href="#test-permissions"]').click();
        await page.locator('#test-permissions [name="test_operation"]').waitFor();
        if (await page.locator('#add-client input[name="id"]').inputValue()!=="draft-client")
            failures.push({lang,issue:"test permissions lost existing draft"});
        await page.setViewportSize({width:390,height:844});
        await validateConnectionIntent(page,base,lang);
        await page.goto(url("connection_new",lang));
        // Actual form controls, not snapshots: preserve draft data across
        // changes and never expose stale connection configuration.
        const selectionForm = page.locator("[data-connection-selection]");
        const networkPath = selectionForm.locator("select[name=connectivity]");
        const stlMode = selectionForm.locator("select[name=mode]");
        const configured = page.locator("[data-connection-configuration]");
        const selectionNotice = page.locator("[data-selection-changed]");
        const transfer=selectionForm.locator("select[name=transfer]");
        const initialTransfer=await transfer.inputValue();
        const side=configured.locator("select[name=server_side]");
        const originalSide=await side.inputValue();
        const mapped=()=>configured.locator("p [data-map-node]").allTextContents();
        const original=await mapped();
        await side.selectOption(originalSide==="a"?"b":"a");
        const changed=await mapped();
        if(original.length!==3||original[0]===original[1]||original[0]!==changed[1]||original[1]!==changed[0]||changed[1]!==changed[2])
            failures.push({lang,issue:"server and client attribution",original,changed});
        await side.selectOption(originalSide);
        for(const [goal,path,forward] of [["logical","direct",false],["direct","direct",true],["private","new",false],["existing","existing",false],["composed","new",true]]) {
            const button=selectionForm.locator('[data-link-goal="'+goal+'"]');
            await button.click();
            if(await button.getAttribute("aria-pressed")!=="true" || await networkPath.inputValue()!==path ||
               await transfer.inputValue()!==(forward?initialTransfer:"none"))
                failures.push({lang,issue:"goal or preserved transfer",goal});
        }
        const initialPath = await networkPath.inputValue();
        const initialMode = await stlMode.inputValue();
        await networkPath.selectOption("direct");
        if (await stlMode.isVisible() || await configured.isVisible() || !await selectionNotice.isVisible())
            failures.push({lang,issue:"direct path still shows link mode or stale draft"});
        await networkPath.selectOption("existing");
        if (await stlMode.isVisible()) failures.push({lang,issue:"reuse path shows new-link mode"});
        await networkPath.selectOption(initialPath);
        if (!await stlMode.isVisible() || await stlMode.inputValue() !== initialMode ||
            !await configured.isVisible() || await selectionNotice.isVisible())
            failures.push({lang,issue:"restoring path does not recover original draft"});
        await page.goto(url("path_new",lang));
        const directions = page.locator("select[name=mode]");
        const forward = page.locator('fieldset[data-display-when="mode:both,forward"]');
        const reverse = page.locator('fieldset[data-display-when="mode:both,reverse"]');
        await directions.selectOption("both");
        await reverse.locator("input[name=r_duration]").fill("9");
        await directions.selectOption("forward");
        if (!await forward.isVisible() || await reverse.isVisible()) failures.push({lang,issue:"forward path form visibility"});
        await directions.selectOption("reverse");
        if (await forward.isVisible() || !await reverse.isVisible() || await reverse.locator("input[name=r_duration]").inputValue() !== "9")
            failures.push({lang,issue:"reverse path form or retained input"});
        await directions.selectOption("both");
        if (!await forward.isVisible() || !await reverse.isVisible()) failures.push({lang,issue:"both direction form visibility"});
        await page.setViewportSize({width:1024,height:720});
        await page.locator("main button.primary").last().scrollIntoViewIfNeeded();
        const menu = page.locator("#nav-toggle");
        if (!await menu.isVisible() || !await menu.evaluate(el=>el.getBoundingClientRect().top>=0))
            failures.push({lang,issue:"tablet navigation lost while scrolling"});
        await menu.click();
        if (!await page.locator("#nav-drawer #navigation").isVisible()) failures.push({lang,issue:"tablet drawer unreachable"});
        await page.keyboard.press("Escape");
        await page.setViewportSize({width:1440,height:720});
        await page.locator("main button.primary").last().scrollIntoViewIfNeeded();
        const sidebar = await page.locator("#navigation").evaluate(el => ({top:el.getBoundingClientRect().top,position:getComputedStyle(el).position, width:el.clientWidth}));
        if (sidebar.top < 0 || !sidebar.width || sidebar.position !== "fixed") failures.push({lang,issue:"desktop navigation lost while scrolling",sidebar});
        await page.goto(url("probe_definition_form",lang));
        const protocol = page.locator("select[name=probe_kind]");
        if (await protocol.count()) {
            await protocol.selectOption("https");
            const host = page.locator("input[name=probe_host]"), path = page.locator("input[name=probe_http_path]"), port = page.locator("input[name=probe_port]"), dns = page.locator("input[name=probe_dns_query]");
            await path.fill("/status");
            await protocol.selectOption("icmp");
            if (await host.isVisible() || await path.isVisible() || await port.isVisible() || !await path.isDisabled() || !await port.isDisabled())
                failures.push({lang,issue:"ICMP shows or submits inapplicable fields"});
            await protocol.selectOption("dns");
            if (!await host.isVisible() || !await dns.isVisible() || !await port.isVisible() || await path.isVisible())
                failures.push({lang,issue:"DNS field visibility"});
            await protocol.selectOption("https");
            if (!await path.isVisible() || await path.isDisabled() || await path.inputValue() !== "/status" || await dns.isVisible())
                failures.push({lang,issue:"HTTP draft input not restored"});
        } else failures.push({lang,issue:"probe fixture missing protocol selection"});
        await page.setViewportSize({width:390,height:844});
        await page.goto(url("backup",lang));
        const theme = page.locator("#theme");
        const before = await page.locator("html").getAttribute("data-theme");
        await theme.click();
        const after = await page.locator("html").getAttribute("data-theme");
        await page.reload();
        if (!after || before === after || await page.locator("html").getAttribute("data-theme") !== after)
            failures.push({lang,issue:"theme selection not retained"});
        const nav = page.locator("#nav-toggle");
        await nav.focus();
        await nav.press("Enter");
        if (await nav.getAttribute("aria-expanded") !== "true" || !await page.locator("#navigation nav a").first().isVisible())
            failures.push({lang,issue:"keyboard navigation opening"});
        await page.locator("#nav-drawer [data-close-nav]").press("Enter");
        if (await nav.getAttribute("aria-expanded") !== "false")
            failures.push({lang,issue:"keyboard navigation closing"});
        const heading = await page.locator("main h2").first().innerText();
        const details = page.locator("main details.technical-details").first();
        if (/^[a-f0-9]{32,}$/i.test(heading.trim()) || await details.getAttribute("open") !== null)
            failures.push({lang,issue:"technical identifier in primary heading"});
        await details.locator("summary").click();
        if (!await details.locator("dd").first().isVisible() || !await details.textContent().then(s => s.includes("a".repeat(32))))
            failures.push({lang,issue:"retained backup identifier unavailable"});
        await page.goto(url("plan",lang));
        const apply = page.locator("form[action$='/apply']");
        if (await apply.count() !== 1 || await apply.locator("input[name=confirm][required]").count() !== 1)
            failures.push({lang,issue:"restore confirmation lost"});
        // Technical evidence rows must remain present and disclosed on demand,
        // rather than pushing the action beneath all expanded tables.
        const tables = page.locator("main details:has(table)");
        if (!await tables.count() || await tables.first().getAttribute("open") !== null)
            failures.push({lang,issue:"restore evidence missing or expanded by default"});
        else {
            await tables.first().locator("summary").first().click();
            if (!await tables.first().locator("table").isVisible())
                failures.push({lang,issue:"restore evidence cannot be disclosed"});
        }
        await page.goto(url("service_edit",lang));
        const serviceDraft = page.locator("[data-service-draft]");
        const endpointPreview = serviceDraft.locator("[data-preview-endpoints]");
        const bindingPreview = serviceDraft.locator("[data-preview-bindings]");
        const dependencies = serviceDraft.locator("[data-preview-dependencies]");
        const pathPreview = serviceDraft.locator("[data-preview-paths]");
        for (const width of [1440,390]) {
            await page.setViewportSize({width,height:900});
            const diagram = await dependencies.evaluate(el => {
                const group=el.querySelector(".service-dependency-group");
                const link=group?.querySelector(".service-dependency-links > .service-dependency-node");
                const style=link && getComputedStyle(link,"::before");
                return {groups:el.querySelectorAll(".service-dependency-group[role=listitem]").length,
                    lists:el.querySelectorAll(".service-dependency-links[role=list]").length,
                    nodes:el.querySelectorAll(".service-dependency-links > [role=listitem]").length,
                    line:style?.borderTopStyle, width:style?.width,
                    overflow:document.documentElement.scrollWidth>document.documentElement.clientWidth+1,
                    text:el.textContent};
            });
            if (diagram.groups!==1 || diagram.lists!==1 || diagram.nodes!==1 || diagram.line!=="solid" ||
                parseFloat(diagram.width)<=0 || diagram.overflow ||
                !diagram.text.includes("fixture-node") || !diagram.text.includes("entry · example.test:443 · tcp"))
                failures.push({lang,width,issue:"service dependency diagram",diagram});
        }
        const protocols=serviceDraft.locator("[name=endpoint_protocol]");
        const addEndpoint=serviceDraft.locator("fieldset:has([name=endpoint_protocol]) [data-repeat-add]").first();
        for (const added of [false,true]) {
            if (added) await addEndpoint.click();
            const protocol=protocols.last();
            await protocol.fill("u");
            await protocol.press("ArrowDown");
            await protocol.press("Enter");
            if (await protocol.inputValue()!=="udp" || await protocol.getAttribute("aria-expanded")!=="false" ||
                !(await endpointPreview.textContent()).includes("udp"))
                failures.push({lang,added,issue:"service protocol keyboard choice"});
            await protocol.click();
            await page.locator('#grant-options [data-value="tcp"]').click();
            if (added) await protocol.locator("xpath=ancestor::*[@data-repeat-row]").locator("[data-repeat-remove]").click();
        }
        await serviceDraft.locator('[name=endpoint_address]').first().fill("<img src=x>");
        await serviceDraft.locator('[name=binding_endpoints]').first().fill("entry revised");
        await serviceDraft.locator('[name=path_run_id]').first().fill("draft-run");
        if (!(await endpointPreview.textContent()).includes("<img src=x>") ||
            await endpointPreview.locator("img").count() ||
            !(await bindingPreview.textContent()).includes("entry revised") ||
            !(await pathPreview.textContent()).includes("draft-run"))
            failures.push({lang,issue:"service draft preview not updated safely"});
        if (!(await dependencies.textContent()).includes("<img src=x>") ||
            await dependencies.locator("img").count() ||
            !(await dependencies.textContent()).includes("revised") ||
            await dependencies.locator(".service-dependency-links > [role=listitem]").count() !== 2)
            failures.push({lang,issue:"service dependency associations not updated safely"});
        await serviceDraft.locator('[name=binding_endpoints]').first().fill("");
        if (await dependencies.locator(".service-dependency-links > [role=listitem]").count() !== 1 ||
            !(await dependencies.textContent()).includes(await serviceDraft.locator("[data-service-preview]").getAttribute("data-service-wide")))
            failures.push({lang,issue:"service-wide dependency diagram"});
        await serviceDraft.locator('[name=binding_endpoints]').first().fill("entry revised");
        const endpointFields = serviceDraft.locator("fieldset").filter({has:page.locator("[name=endpoint_id]")});
        await endpointFields.locator("[data-repeat-add]").click();
        await endpointFields.locator("[name=endpoint_id]").last().fill("second");
        if (!(await endpointPreview.textContent()).includes("second"))
            failures.push({lang,issue:"service preview missing added endpoint"});
        await endpointFields.locator("[data-repeat-row]").last().locator("[data-repeat-remove]").click();
        if ((await endpointPreview.textContent()).includes("second") ||
            await serviceDraft.locator('[name=csrf]').inputValue() !== "fixture-csrf")
            failures.push({lang,issue:"service preview removal or CSRF"});
        const bindingOptions = /\/connectivity\/services\/binding-options(?:\?.*)?$/;
        const centralA = {id:"",node:"node-picker-a",resource:"frp:picker-a",source:"central",operation_id:"op-a",fence:1,epoch:"fixture",writer_generation:"fixture"};
        const returnedA = {...centralA,source:"returned",operation_id:"op-returned",fence:2};
        const fixtureOptions = async route => {
            const next = new URL(route.request().url()).searchParams.has("cursor");
            await route.fulfill({status:200,contentType:"application/json",body:JSON.stringify({
                items:next?[{...centralA,node:"node-picker-b",resource:"frp:picker-b",operation_id:"op-b"}]:[centralA,returnedA,{...centralA,fence:2}],
                ...(next?{}:{next_cursor:"next-page"})
            })});
        };
        await page.route(bindingOptions, fixtureOptions);
        const bindingPicker = serviceDraft.locator("[data-service-binding-picker]");
        const optionA = bindingPicker.locator(".record").filter({hasText:"node-picker-a · frp:picker-a · central · op-a"}).locator("[data-binding-option]");
        const optionCentral = optionA.first();
        const optionNewFence = optionA.last();
        const optionReturned = bindingPicker.locator(".record").filter({hasText:"node-picker-a · frp:picker-a · returned · op-returned"}).locator("[data-binding-option]");
        const optionB = bindingPicker.locator(".record").filter({hasText:"node-picker-b · frp:picker-b · central · op-b"}).locator("[data-binding-option]");
        const bindingRows = serviceDraft.locator("[data-service-binding-list] [data-repeat-row]");
        const addedA = bindingRows.filter({hasText:"node-picker-a · frp:picker-a"});
        const addedB = bindingRows.filter({hasText:"node-picker-b · frp:picker-b"});
        await bindingPicker.locator("[data-binding-find]").click();
        let draftPosts = 0;
        const countDraftPosts = request => { if (request.method() === "POST" && /\/connectivity\/services\/save/.test(request.url())) draftPosts++; };
        page.on("request", countDraftPosts);
        await optionCentral.click();
        await addedA.locator('[name=binding_endpoints]').fill("entry revised");
        if (!await optionCentral.isDisabled() || await optionReturned.isDisabled() || await optionNewFence.isDisabled() ||
            (await optionReturned.textContent()) !== await bindingPicker.getAttribute("data-replace") || await addedA.count() !== 1)
            failures.push({lang,issue:"first-page binding duplicate protection"});
        const revisionBeforeReplacement = await serviceDraft.locator('[name=expected_revision]').inputValue();
        await optionReturned.click();
        const submitted = await serviceDraft.evaluate(form => {
            const values = new FormData(form);
            return {selections:values.getAll("binding_selection").map(JSON.parse), endpoints:values.getAll("binding_endpoints")};
        });
        const replacedIndex = submitted.selections.findIndex(value => value.node === returnedA.node && value.resource === returnedA.resource);
        if (await addedA.count() !== 1 || replacedIndex < 0 ||
            JSON.stringify(submitted.selections[replacedIndex]) !== JSON.stringify(returnedA) ||
            submitted.endpoints[replacedIndex] !== "entry revised" ||
            !await optionReturned.isDisabled() || await optionCentral.isDisabled() ||
            !(await dependencies.textContent()).includes("returned · op-returned") ||
            await serviceDraft.locator('[name=expected_revision]').inputValue() !== revisionBeforeReplacement || draftPosts !== 0)
            failures.push({lang,issue:"binding replacement lost exact selection, endpoints or draft-only state"});
        await optionCentral.click();
        if (await addedA.locator('[name=binding_endpoints]').inputValue() !== "entry revised" || !await optionCentral.isDisabled())
            failures.push({lang,issue:"reverse binding replacement lost endpoints"});
        await bindingPicker.locator("[data-binding-more]").click();
        await optionB.click();
        if (!(await bindingPreview.textContent()).includes("frp:picker-a") ||
            !(await bindingPreview.textContent()).includes("frp:picker-b") ||
            await serviceDraft.locator('[name=endpoint_address]').first().inputValue() !== "<img src=x>")
            failures.push({lang,issue:"service picker lost draft or paginated bindings"});
        if (!await optionCentral.isDisabled() || !await optionB.isDisabled() ||
            await addedA.count() !== 1 || await addedB.count() !== 1)
            failures.push({lang,issue:"paginated binding duplicate protection"});
        await addedA.locator("[data-repeat-remove]").click();
        if (await optionCentral.isDisabled() || !await optionB.isDisabled() ||
            await addedA.count() !== 0 || await addedB.count() !== 1)
            failures.push({lang,issue:"removed binding selection state"});
        await optionCentral.click();
        if (!await optionCentral.isDisabled() || !await optionB.isDisabled() ||
            await addedA.count() !== 1 || await addedB.count() !== 1)
            failures.push({lang,issue:"reselected binding duplicate protection"});
        await bindingPicker.locator("[data-binding-find]").click();
        await optionCentral.waitFor();
        if (!await optionCentral.isDisabled() || await addedA.count() !== 1 || await addedB.count() !== 1)
            failures.push({lang,issue:"binding duplicate protection after lookup"});
        for (let i=await bindingRows.count(); i>0; i--) await bindingRows.first().locator("[data-repeat-remove]").click();
        if (await dependencies.locator(".service-dependency-group").count() ||
            !(await dependencies.textContent()).includes(await serviceDraft.locator("[data-service-preview]").getAttribute("data-empty")))
            failures.push({lang,issue:"empty service dependency diagram"});
        page.off("request", countDraftPosts);
        await page.unroute(bindingOptions, fixtureOptions);
    }
    if (!selection.part && !selection.names) {
        await validateStorageComparisonBrowser(page, base);
        await validateDetailOrganizationBrowser(page, base);
        await validateNativeEngineFormsBrowser(page, base);
    }
    if (failures.length || errors.length)
        throw Error(JSON.stringify({views, cases:chosen.length, failures:failures.slice(0,30), failureCount:failures.length, errors}));
    return {views,cases:chosen.length,errors:0,failures:0};
}

// Storage bars compare observed values, not capacity. Exercise real layout
// and a sampled Chromium-painted fill, not merely equal numeric maxima.
export async function validateStorageComparisonBrowser(page, base) {
    const cases = [
        {name:"storage", database:[9172659,null], backup:[3000000,4000000,0,0,null,null], max:[9172659,4000000], partial:true, dbUnobserved:[0,2]},
        {name:"storage_empty", database:[null], backup:[null,null], max:[0,0], partial:true, dbUnobserved:[1]},
        {name:"storage_zero", database:[0,null], backup:[0,0,0,0], max:[0,0], partial:false, dbUnobserved:[0,1]},
        {name:"storage_comparison", database:[10000000,2500000], backup:[3000000,4000000,0,0,null,null,5000000,1000000], max:[10000000,5000000], partial:true, dbUnobserved:[0,2]},
    ];
    const unknown = {en:"Not observed", fa:"مشاهده نشده"};
    const scale = {
        en:"Full bar = largest observed value in this table (not disk capacity or utilization):",
        fa:"نوار کامل = بزرگ‌ترین مقدار مشاهده‌شده در این جدول (نه ظرفیت دیسک یا درصد مصرف):"
    };
    const failures=[],errors=[];
    let checks=0,paintChecks=0,maxTrackDelta=0;
    const paintedRatios=[];
    const errorListener=e=>errors.push(String(e));
    page.on("pageerror",errorListener);
    // Measure the filled part of the real native meter at its centerline.
    // CSS pixels and a small color tolerance absorb rasterization rounding.
    async function paintedFill(meter) {
        const color=await meter.evaluate(e=>getComputedStyle(e).color.match(/\d+/g).slice(0,3).map(Number));
        const png=await meter.screenshot({scale:"css",animations:"disabled"});
        return page.evaluate(async({bytes,color})=>{
            const bitmap=await createImageBitmap(new Blob([new Uint8Array(bytes)],{type:"image/png"}));
            const canvas=document.createElement("canvas");
            canvas.width=bitmap.width;canvas.height=bitmap.height;
            const context=canvas.getContext("2d",{willReadFrequently:true});
            context.drawImage(bitmap,0,0);
            const row=context.getImageData(0,Math.floor(canvas.height/2),canvas.width,1).data;
            bitmap.close();
            let filled=0;
            for(let i=0;i<row.length;i+=4) if(color.every((v,c)=>Math.abs(row[i+c]-v)<=5)) filled++;
            return filled;
        },{bytes:[...png],color});
    }
    try {
        for(const fixture of cases) for(const lang of ["en","fa"]) {
            const response=await page.goto(base+"?case="+fixture.name+"&lang="+lang);
            if(!response.ok()) throw Error(fixture.name+" HTTP "+response.status());
            await page.evaluate(()=>document.fonts.ready);
            for(const theme of ["light","dark"]) {
                await page.evaluate(t=>document.documentElement.dataset.theme=t,theme);
                for(const width of [320,390,800,801,1024,1200,1440,2400]) {
                    await page.setViewportSize({width,height:900});
                    const actual=await page.evaluate(()=>{
                        const scopes=[...document.querySelectorAll("[data-storage-scope]")].map(scope=>{
                            const table=scope.querySelector("table"), description=table.getAttribute("aria-describedby");
                            const note=scope.querySelector("[data-storage-scale]");
                            return {scope:scope.dataset.storageScope,
                                scale:note?.textContent.trim()||"",
                                described:!!note&&description===note.id&&document.getElementById(description)===note&&note.getBoundingClientRect().height>0,
                                hasDescription:!!description,
                                partial:!!scope.querySelector(".alert"),
                                unobserved:scope.dataset.storageScope==="database"?[...table.querySelectorAll("tbody tr")].map(r=>Number(r.cells[2].textContent)):[],
                                readings:[...scope.querySelectorAll(".storage-reading")].map(reading=>{
                                    const meter=reading.querySelector("meter");
                                    return {exact:[...reading.querySelectorAll("bdi")].at(-1)?.textContent.trim()||reading.textContent.trim(),
                                        meter:meter?{value:meter.value,max:meter.max,width:meter.getBoundingClientRect().width,hidden:meter.getAttribute("aria-hidden")==="true"}:null};
                                })};
                        });
                        return {scroll:document.documentElement.scrollWidth,scopes};
                    });
                    const issues=[];
                    if(actual.scroll>width+1 || actual.scopes.length!==2) issues.push("layout/scope");
                    for(const [i,kind] of ["database","backup"].entries()) {
                        const actualScope=actual.scopes.find(s=>s.scope===kind), values=fixture[kind], max=fixture.max[i];
                        if(!actualScope){issues.push(kind+" absent");continue;}
                        if(actualScope.readings.length!==values.length) issues.push(kind+" rows");
                        const meters=actualScope.readings.flatMap(r=>r.meter?[r.meter]:[]);
                        if(max>0) {
                            if(!actualScope.described||actualScope.scale!==scale[lang]+" "+max+" B.")issues.push(kind+" scale semantics");
                            const widths=meters.map(m=>m.width);
                            const delta=widths.length?Math.max(...widths)-Math.min(...widths):Infinity;
                            maxTrackDelta=Math.max(maxTrackDelta,delta);
                            if(delta>1 || widths.some(w=>w<=0))issues.push(kind+" unequal physical scales");
                        } else if(actualScope.scale||actualScope.hasDescription||meters.length)issues.push(kind+" false positive scale");
                        if(kind==="backup"&&actualScope.partial!==fixture.partial)issues.push("partial evidence");
                        if(kind==="database"&&JSON.stringify(actualScope.unobserved)!==JSON.stringify(fixture.dbUnobserved))issues.push("unobserved relations");
                        for(const [j,value] of values.entries()) {
                            const reading=actualScope.readings[j];
                            if(!reading||reading.exact!==(value===null?unknown[lang]:value+" B")){issues.push(kind+" exact value "+j);continue;}
                            // No positive denominator -> no meter, even for known zero.
                            const measured=value!==null&&max>0;
                            if(measured!==!!reading.meter || reading.meter&&
                                (reading.meter.value!==value||reading.meter.max!==max||!reading.meter.hidden))issues.push(kind+" meter "+j);
                        }
                    }
                    if(await page.locator("[data-storage-scope]").getByRole("meter").count())issues.push("redundant meter exposed");
                    if(width===390||width===801) {
                        for(const [i,kind] of ["database","backup"].entries()) {
                            const snapshot=await page.locator('[data-storage-scope="'+kind+'"]').ariaSnapshot();
                            for(const value of new Set(fixture[kind])) {
                                if(!snapshot.includes(value===null?unknown[lang]:value+" B"))issues.push(kind+" inaccessible exact value");
                            }
                            if(fixture.max[i]>0&&!snapshot.includes(scale[lang]))issues.push(kind+" inaccessible scale");
                        }
                    }
                    if(fixture.name==="storage"&&[801,1024].includes(width)) {
                        const meters=page.locator('[data-storage-scope="backup"] meter');
                        const a=await paintedFill(meters.nth(0)),b=await paintedFill(meters.nth(1)),z=await paintedFill(meters.nth(2));
                        const ratio=b?a/b:0;
                        paintedRatios.push({lang,theme,width,apparent:a,allocated:b,zero:z,ratio});
                        if(b<50||Math.abs(ratio-.75)>.025||z>1)issues.push("painted ratio/zero");
                        paintChecks++;
                    }
                    checks++;
                    if(issues.length)failures.push({case:fixture.name,lang,theme,width,issues,actual});
                }
            }
        }
    }finally{page.off("pageerror",errorListener);}
    if(failures.length||errors.length)throw Error(JSON.stringify({checks,paintChecks,failures:failures.slice(0,8),failureCount:failures.length,errors,paintedRatios}));
    return {checks,paintChecks,maxTrackDelta,paintedRatios,errors:0,failures:0};
}

// The local view switches must preserve actual DOM, input, authorization
// scope and exact deep links. Failure/review views keep their content visible.
export async function validateDetailOrganizationBrowser(page, base) {
    const failures=[],errors=[],requests=[];
    const onError=e=>errors.push(String(e)),onRequest=r=>requests.push(r.url());
    page.on("pageerror",onError);page.on("request",onRequest);
    let views=0,checks=0;
    const cases=["node","node_detail_error","human_node","human_node_limited","connection_detail","connection_detail_error","human_connection_detail","connection_retirement_review","connection_delete_review","connection_delete_pending"];
    const assert=(condition,message)=>{if(!condition)throw Error(message);};
    try {
        for(const name of cases)for(const lang of ["en","fa"]){
            await page.goto(base+"?case="+name+"&lang="+lang);
            await page.evaluate(()=>document.fonts.ready);
            const nav=page.locator("[data-detail-navigation]"),links=nav.locator("a");
            const ids=await links.evaluateAll(es=>es.map(e=>e.hash.slice(1)));
            const root=page.locator("[data-detail-views]");
            const all=await root.getAttribute("data-detail-initial")==="all";
            const expected=await root.locator("[data-detail-panel]").count();
            if(ids.length!==expected||new Set(ids).size!==ids.length||ids.length<1)failures.push({name,lang,issue:"section identity",ids,expected});
            if(await root.locator("[data-detail-panel]:visible").count()!==(all?expected:1))failures.push({name,lang,issue:"initial review visibility",all});
            if(name==="human_node_limited"&&(ids.join(",")!=="node-view-overview"||await root.locator("form").count()))failures.push({name,lang,issue:"ungranted views or actions"});
            for(const theme of ["light","dark"]){
                await page.evaluate(t=>document.documentElement.dataset.theme=t,theme);
                for(const width of [320,390,800,801,1024,1440]){
                    await page.setViewportSize({width,height:900});
                    for(const id of ids){
                        const count=requests.length;
                        await nav.locator('a[href="#'+id+'"]').click();
                        const view=await root.evaluate((el,id)=>{
                            const panel=document.getElementById(id);
                            const rect=panel.getBoundingClientRect();
                            return {visible:el.querySelectorAll("[data-detail-panel]:not([hidden])").length,
                                current:el.querySelector("[data-detail-navigation] [aria-current=location]")?.hash,
                                scroll:document.documentElement.scrollWidth, width:rect.width, height:rect.height,
                                unnamed:[...panel.querySelectorAll("a,button,input:not([type=hidden]),select,textarea")].filter(e=>e.getBoundingClientRect().width>0&&!e.textContent.trim()&&!e.getAttribute("aria-label")&&!e.title&&![...(e.labels||[])].some(l=>l.textContent.trim())).map(e=>e.name||e.tagName)};
                        },id);
                        if(requests.length!==count||view.visible!==1||view.current!=="#"+id||view.scroll>width+1||view.width<=0||view.height<=0||view.unnamed.length)failures.push({name,lang,theme,width,id,view,requests:requests.length-count});
                        views++;
                    }
                }
            }
        }
        for(const lang of ["en","fa"]){
            await page.setViewportSize({width:1440,height:900});
            await page.goto(base+"/nodes/fixture-node?lang="+lang);
            const nav=page.locator("[data-detail-navigation]");
            const draft=page.locator("#node-metadata input[name=group_id]").first();
            await page.locator("#node-metadata > summary").click();
            await draft.fill("retained-local-draft");
            const count=requests.length;
            await nav.locator('a[href="#node-view-resources"]').focus();
            await nav.locator('a[href="#node-view-resources"]').press("Enter");
            assert(await page.locator("#node-view-resources").isVisible(),"keyboard local section");
            await nav.locator('a[href="#node-view-overview"]').click();
            assert(await draft.inputValue()==="retained-local-draft"&&requests.length===count,"local view lost draft or refetched");
            await draft.evaluate(e=>e.value=e.defaultValue);
            await nav.locator('a[href="#node-view-network"]').click();
            await page.locator('#navigation a[href="/settings"]').click();
            await page.waitForURL(u=>u.pathname==="/settings");
            await page.goBack();
            await page.waitForURL(u=>u.pathname==="/nodes/fixture-node"&&u.hash==="#node-view-network");
            await page.locator("#node-view-network").waitFor({state:"visible"});
            await page.reload();
            await page.locator("#node-view-network").waitFor({state:"visible"});
            for(const [anchor,panel,query] of [["node-metadata","node-view-overview",""],["node-connection-evidence","node-view-connections","&connection_kind=group&connection_id=fixture-link"],["node-path-evidence","node-view-network","&path_run=fixture-run"]]){
                await page.goto(base+"/nodes/fixture-node?lang="+lang+query+"#"+anchor);
                await page.locator("#"+anchor).waitFor({state:"visible"});
                assert(await page.locator("#"+panel).isVisible(),"deep evidence anchor "+anchor);
                checks++;
            }
            await page.goto(base+"/settings?lang="+lang);
            const documentToken=await page.evaluate(()=>{window.detailDocumentToken="fixture";return window.detailDocumentToken;});
            for(const path of ["/settings/users","/settings/access","/settings"]){
                await page.locator('[data-settings-navigation] a[href="'+path+'"]').click();
                await page.waitForURL(u=>u.pathname===path);
                await page.waitForFunction(()=>!document.querySelector("main[aria-busy=true]"));
                assert(await page.locator('[data-settings-navigation] a[aria-current=page]').getAttribute("href")===path,"settings current view");
                assert(await page.evaluate(()=>window.detailDocumentToken)===documentToken,"settings full reload");
                checks++;
            }
            await page.goto(base+"?case=human_settings&lang="+lang);
            assert(await page.locator("[data-settings-navigation]").count()===0,"restricted account admin navigation");
        }
        // Same exact server-rendered content with JavaScript unavailable.
        const fallback=await page.context().browser().newContext({javaScriptEnabled:false});
        try{
            const p=await fallback.newPage();
            for(const name of ["node","human_node","connection_detail","connection_delete_review"]){
                await p.goto(base+"?case="+name+"&lang=fa");
                const sections=p.locator("[data-detail-panel]");
                assert(await sections.count()===await p.locator("[data-detail-panel]:visible").count(),"SSR section fallback "+name);
                const a=p.locator("[data-detail-navigation] a").last();
                await a.click();
                assert(new URL(p.url()).hash===await a.getAttribute("href"),"native anchor fallback");
                checks++;
            }
        }finally{await fallback.close();}
    }finally{page.off("pageerror",onError);page.off("request",onRequest);}
    if(failures.length||errors.length)throw Error(JSON.stringify({views,checks,failures:failures.slice(0,12),failureCount:failures.length,errors}));
    return {views,checks,failures:0,errors:0};
}

// Exercise the actual shared native controls against the native protocol's
// own profile catalog. No network operation or form submission is made.
export async function validateNativeEngineFormsBrowser(page, base) {
    const profiles = await (await page.request.get(base + "/native-form-profiles")).json();
    const failures = [];
    let checks = 0;
    const verify = (ok, label) => { checks++; if (!ok) failures.push(label); };
    const same = (a,b) => JSON.stringify([...a].sort()) === JSON.stringify([...b].sort());
    const form = () => page.locator('form[action="/operations/preview"]');
    const data = () => form().evaluate(el => [...new FormData(el).entries()]);
    const keys = async () => (await data()).map(([k]) => k);
    const goto = async (engine,lang) => {
        await page.goto(base + "?case=operation_" + engine + "&lang=" + lang);
        await page.evaluate(() => window.__nativeFormDocument = true);
    };
    const sameDocument = () => page.evaluate(() => window.__nativeFormDocument === true);
    async function nodeHelp(p, enhanced, label) {
        const state = await p.evaluate(() => {
            const help = document.getElementById("connection-node-help");
            const group = help?.closest(".field,.field-group");
            const picker = group?.querySelector("[data-single-node-picker]");
            const input = picker?.querySelector('input[name="node"]');
            const search = picker?.querySelector("[data-node-search]");
            return {
                group: !!group && help.parentElement === group && picker?.parentElement === group,
                description: !!help?.textContent.trim() && [input, search].every(el =>
                    (el?.getAttribute("aria-describedby") || "").split(/\s+/).includes(help.id)),
                gap: help && picker ? help.getBoundingClientRect().top - picker.getBoundingClientRect().bottom : -1,
                enhanced: !!input?.hidden && !!search?.getClientRects().length,
                fallback: !!input && !input.hidden && input.required && !!input.getClientRects().length,
                value: input?.value,
                nodeControls: document.querySelectorAll('form[action="/operations/preview"] input[name="node"]').length
            };
        });
        verify(state.group && state.description && state.gap >= 0 && state.gap <= 8 &&
            (enhanced ? state.enhanced : state.fallback) && state.value === "fixture-node" &&
            state.nodeControls === 1, label + "/node help " + JSON.stringify(state));
    }
    for (const lang of ["en","fa"]) {
        await page.setViewportSize({width:390,height:844});
        await goto("stl",lang);
        const backend = form().locator('select[name=backend]');
        verify(same(await backend.locator("option").evaluateAll(es => es.map(e=>e.value)), profiles.plain.map(p=>p.mode)),lang+"/stl catalog");
        await form().locator('[name="mtu_mode"]').locator("xpath=ancestor::details[1]/summary").click();
        await backend.selectOption("gre");
        await form().locator('[name=key]').fill("0");
        await form().locator('[name=gre_ttl]').fill("64");
        for (const p of profiles.plain) {
            await backend.selectOption(p.mode);
            await nodeHelp(page, true, lang+"/"+p.mode);
            const submitted = await keys();
            const udp = form().locator('[name=udp_port]');
            verify(submitted.includes("key") === p.gre && submitted.includes("gre_ttl") === p.gre,lang+"/"+p.mode+"/GRE controls");
            verify(submitted.includes("udp_port") === p.udp && await udp.isVisible() === p.udp,lang+"/"+p.mode+"/UDP controls");
            verify(await udp.evaluate(e=>e.required) === (p.udp && p.gre),lang+"/"+p.mode+"/UDP requirement");
            verify(await sameDocument(),lang+"/"+p.mode+"/same document");
        }
        await backend.selectOption("gre");
        verify(await form().locator('[name=key]').inputValue()==="0" && await form().locator('[name=gre_ttl]').inputValue()==="64",lang+"/STL retained draft");
        // Mode-dependent fields retain their draft, but only selected
        // policy values participate in the review submission.
        async function policySwitch(owner, modeName, valueName, active, alternatives, value) {
            const select=owner.locator('[name='+modeName+']'), input=owner.locator('[name='+valueName+']');
            const submitted=()=>owner.evaluate((el,name)=>new FormData(el).has(name),valueName);
            await select.selectOption(active);
            await input.fill(value);
            verify(await input.isVisible() && await submitted(),lang+"/"+modeName+"/active");
            for (const alternative of alternatives) {
                await select.selectOption(alternative);
                verify(!await input.isVisible() && !await submitted(),lang+"/"+modeName+"/"+alternative+"/omitted");
            }
            await select.selectOption(active);
            verify(await input.inputValue()===value && await submitted(),lang+"/"+modeName+"/retained");
        }
        await policySwitch(form(),"mtu_mode","mtu_bytes","manual",["auto","unmanaged",""],"1400");
        await policySwitch(form(),"tx_queue_mode","tx_queue_packets","managed",["unmanaged",""],"0");
        await page.goto(base+"?case=connection_new&lang="+lang);
        const pair=page.locator('form[action="/connectivity/connections/preview"]');
        await pair.locator('[name="mtu_mode_a"]').locator("xpath=ancestor::details[1]/summary").click();
        await policySwitch(pair,"mtu_mode","mtu_bytes","manual",["auto","unmanaged",""],"1350");
        for (const side of ["a","b"]) {
            await policySwitch(pair,"mtu_mode_"+side,"mtu_bytes_"+side,"manual",["auto","unmanaged",""],"1400");
            await policySwitch(pair,"tx_queue_mode_"+side,"tx_queue_packets_"+side,"managed",["unmanaged",""],"0");
        }
        await page.goto(base+"?case=operation_tuning&lang="+lang);
        const tune=page.locator('form[action$="/tuning-preview"]');
        await tune.locator("xpath=ancestor::details[1]/summary").click();
        await policySwitch(tune,"mtu_mode","mtu_bytes","manual",["auto","unmanaged"],"1400");
        await tune.locator('[name=setting]').selectOption("tx_queue");
        await policySwitch(tune,"queue_mode","queue_packets","managed",["unmanaged"],"0");
        verify(!await tune.locator('[name=mtu_mode]').isVisible() && !await tune.evaluate(el=>new FormData(el).has("mtu_mode")),lang+"/tuning MTU omitted");
        await tune.locator('[name=setting]').selectOption("mtu");
        verify(!await tune.locator('[name=queue_mode]').isVisible() && !await tune.evaluate(el=>new FormData(el).has("queue_mode")),lang+"/tuning queue omitted");
        verify(await tune.locator('[name=mtu_bytes]').inputValue()==="1400",lang+"/tuning retained MTU");
        await goto("backhaul",lang);
        const transport=form().locator('select[name=transport]'), role=form().locator('select[name=role]');
        verify(same(await transport.locator("option").evaluateAll(es=>es.map(e=>e.value)),profiles.backhaul.map(p=>p.mode)),lang+"/Backhaul catalog");
        await form().locator('[name="bh_server_nodelay"]').locator("xpath=ancestor::details[1]/summary").click();
        await role.selectOption("server");
        await transport.selectOption("tcp");
        await form().locator("[data-repeat-add]").click();
        await form().locator("[data-repeat-row] [name=entry]").fill("19942");
        await form().locator("[data-repeat-row] [name=end_port]").fill("19945");
        await form().locator("[data-repeat-row] [name=backend]").fill("8080");
        await form().locator('[name=bh_server_nodelay]').selectOption("false");
        for (const p of profiles.backhaul) {
            await transport.selectOption(p.mode);
            for (const r of ["server","client"]) {
                await role.selectOption(r);
                await nodeHelp(page, true, lang+"/"+p.mode+"/"+r);
                const submitted=await keys();
                const activeOptions=submitted.filter(k=>k.startsWith("bh_"));
                verify(same(activeOptions,p.roles[r]),lang+"/"+p.mode+"/"+r+"/native options");
                verify(submitted.includes("entry")===(r==="server"),lang+"/"+p.mode+"/"+r+"/mapping");
                verify(submitted.includes("accept_udp")===(r==="server"&&p.acceptUDP&&await form().locator('[name=accept_udp]').isChecked()),lang+"/"+p.mode+"/"+r+"/UDP submission");
                verify(await form().locator('[name=accept_udp]').isVisible()===(r==="server"&&p.acceptUDP),lang+"/"+p.mode+"/"+r+"/UDP visibility");
                for (const k of ["certificate","private_key"]) {
                    const field=form().locator('[name='+k+']');
                    verify(submitted.includes(k)===(r==="server"&&p.tls) && await field.evaluate(e=>e.required)===(r==="server"&&p.tls),lang+"/"+p.mode+"/"+r+"/"+k);
                }
                verify(await sameDocument(),lang+"/"+p.mode+"/"+r+"/same document");
            }
        }
        await role.selectOption("server");
        await transport.selectOption("tcp");
        verify(await form().locator("[data-repeat-row] [name=entry]").inputValue()==="19942" && await form().locator('[name=bh_server_nodelay]').inputValue()==="false",lang+"/Backhaul retained draft");
        await form().locator("[data-repeat-remove]").click();
        verify(!(await keys()).includes("entry"),lang+"/Backhaul remove mapping");
        await goto("frp",lang);
        const frpRole=form().locator('[name=role]');
        await frpRole.selectOption("server");
        await nodeHelp(page, true, lang+"/frp/server");
        await form().locator('[name=frp_control]').fill("192.0.2.11:7000");
        await frpRole.selectOption("client");
        await nodeHelp(page, true, lang+"/frp/client");
        verify(!(await keys()).includes("frp_control") && (await keys()).includes("frp_server"),lang+"/FRP role fields");
        await frpRole.selectOption("server");
        verify(await form().locator('[name=frp_control]').inputValue()==="192.0.2.11:7000",lang+"/FRP retained draft");
        await goto("route",lang);
        const attachment=form().locator('[name=attachment_kind]');
        await attachment.selectOption("typed");
        await nodeHelp(page, true, lang+"/route/typed");
        await form().locator('[name=attachment_engine]').fill("stl");
        await form().locator('[name=attachment_instance]').fill("lnk_11111111111111111111111111111111");
        verify(!(await keys()).includes("link_id") && (await keys()).includes("attachment_instance"),lang+"/typed route fields");
        await attachment.selectOption("stl-link");
        await nodeHelp(page, true, lang+"/route/stl-link");
        verify((await keys()).includes("link_id") && !(await keys()).includes("attachment_instance"),lang+"/plain route fields");
        await attachment.selectOption("typed");
        verify(await form().locator('[name=attachment_engine]').inputValue()==="stl",lang+"/route retained draft");
        await goto("address",lang);
        await nodeHelp(page, true, lang+"/address");
    }
    const fallback = await page.context().browser().newContext({javaScriptEnabled:false});
    try {
        const p = await fallback.newPage();
        for (const lang of ["en","fa"]) for (const engine of ["stl","backhaul","frp","address","route"]) {
            await p.goto(base + "?case=operation_" + engine + "&lang=" + lang);
            await nodeHelp(p, false, lang+"/"+engine+"/SSR");
        }
    } finally {
        await fallback.close();
    }
    if (failures.length) throw Error(JSON.stringify({checks,failures}));
    return {checks,failures:0};
}

// Exercise native form submissions without sending a preview or activation request.
export async function validateConnectionIntent(page, base, lang) {
    const check = (ok, message) => { if (!ok) throw Error(lang+" "+message); };
    for (const name of ["connection_new", "human_connection_new"]) {
        await page.goto(base+"?case="+name+"&lang="+lang);
        const form=page.locator("[data-connection-selection]");
        const path=form.locator("[name=connectivity]"), engine=form.locator("[name=transfer]");
        const conflict=form.locator("[data-link-conflict]");
        const selected=()=>form.locator('[data-link-goal][aria-pressed="true"]').getAttribute("data-link-goal");
        const original=await engine.inputValue();
        const draft=form.locator("[name=name]");
        await draft.fill("Keep this draft");
        await form.evaluate(f=>{
            f.addEventListener("submit",event=>{
                if(!event.defaultPrevented) f.dataset.unblocked="true";
                event.preventDefault();
            });
        });
        await path.selectOption("direct");
        check(await selected()==="composed" && await conflict.isVisible(),"goal changed silently");
        await form.evaluate(f=>f.requestSubmit(f.querySelector("[formaction$='/suggest']")));
        check(!await form.getAttribute("data-unblocked") && !await form.getAttribute("data-submitted"),"conflict submitted");
        await conflict.locator("[data-link-revert]").press("Enter");
        check(await path.inputValue()==="new" && await draft.inputValue()==="Keep this draft" &&
              !await conflict.isVisible(),"revert discarded draft");
        await engine.selectOption("none");
        check(await selected()==="composed" && await conflict.isVisible(),"type changed on engine removal");
        await conflict.locator("[data-link-change]").click();
        check(await selected()==="private" && !await conflict.isVisible(),"explicit type change failed");
        await form.locator('[data-link-goal="direct"]').click();
        check(await engine.inputValue()===original,"lost prior engine");
        await path.selectOption("new");
        await engine.selectOption("none");
        await conflict.locator("[data-link-revert]").click();
        check(await path.inputValue()==="direct" && await engine.inputValue()===original,"paired revert failed");
        // Fresh drafts start from the native logical association. No engine is implied.
        await page.goto(base+"?case="+name+"&lang="+lang+"&draft=empty");
        check(await selected()==="logical","fresh draft default changed");
        // Isolate the intent guard from independent endpoint requirements.
        await form.evaluate(f=>{ f.noValidate=true; });
        await form.locator('[data-link-goal="composed"]').click();
        check(await engine.inputValue()==="" && await form.locator("[data-link-engine-required]").isVisible(),"implicit engine choice");
        await form.evaluate(f=>{
            f.addEventListener("submit",event=>{
                if(!event.defaultPrevented) f.dataset.unblocked="true";
                event.preventDefault();
            });
            f.requestSubmit();
        });
        check(!await form.getAttribute("data-unblocked") && !await form.getAttribute("data-submitted"),"missing engine submitted");
        await engine.selectOption("frp");
        check(await selected()==="composed" && !await conflict.isVisible() &&
              !await form.locator("[data-link-engine-required]").isVisible(),"explicit engine choice failed");
        await form.evaluate(f=>f.requestSubmit());
        check(await form.getAttribute("data-unblocked")==="true","valid resolved draft blocked");
    }
}

// Canonical reads must retain the entry when the navigation script adopts
// Quality and returns. A document fallback alone would mask lost state.
export async function checkOverviewReturn(browser, base) {
    for (const lang of ["en","fa"]) for (const size of [2,50]) for (const touch of [false,true]) {
        const page = await browser.newPage({hasTouch:touch,viewport:{width:360,height:800}});
        page.setDefaultTimeout(9000);
        try {
            const url = new URL("/overview?lang="+lang+"&inventory="+size,base).href;
            await page.goto(url);
            const act = async element => {
                if (touch) await element.tap();
                else { await element.focus(); await element.press("Enter"); }
            };
            await act(page.locator("[data-view=connections]"));
            const drawer = page.locator(".ov-tools details");
            if (!await drawer.evaluate(x=>x.open)) await act(drawer.locator("summary"));
            const width=size===2?390:768;
            await page.setViewportSize({width,height:840});
            const sort=drawer.locator("[data-board-sort]");
            const table=page.locator("[data-board=connections]");
            const heading=table.locator("thead th").first();
            if (!(await sort.isVisible()) || await table.locator("thead button:visible").count())
                throw Error("unreachable card sort or focusable clipped header");
            const first=table.locator("tbody tr:visible").first();
            await sort.selectOption("1");
            const ascending=await first.textContent();
            if (touch) await sort.selectOption("-1");
            else { await sort.focus(); await sort.press("ArrowDown"); }
            if (await heading.getAttribute("aria-sort")!=="descending" || await first.textContent()===ascending)
                throw Error("card order did not reverse");
            await page.setViewportSize({width:1440,height:900});
            if (await sort.isVisible() || !await heading.locator("button").isVisible())
                throw Error("desktop sort unavailable");
            await page.setViewportSize({width,height:840});
            const name = "example-"+String(size).padStart(3,"0");
            const input = drawer.locator("input");
            await input.fill(name);
            await act(drawer.locator("[data-exceptions]"));
            const item = page.locator("[data-board=connections] tbody tr:visible");
            if (await item.count()!==1 || !(await item.innerText()).includes("503")) throw Error("selection");
            await act(item.locator(".path-evidence summary"));
            if (!await item.locator(".pulse-history").isVisible()) throw Error("expand");
            const link = item.locator(".path-symptom a");
            if (!(await link.getAttribute("href")).includes(name)) throw Error("link");
            await page.evaluate(()=>{ window.samePanel = true; });
            await act(link);
            await page.locator(".quality-form").first().waitFor({state:"attached"});
            if (!await page.evaluate(()=>window.samePanel)) throw Error("unexpected document navigation");
            await page.goBack();
            await page.locator("[data-network-overview] .ov-tools").waitFor();
            if (await sort.inputValue()!=="-1" || await heading.getAttribute("aria-sort")!=="descending" ||
                await input.inputValue()!==name || await item.count()!==1 ||
                !await drawer.evaluate(x=>x.open) ||
                await drawer.locator("[data-exceptions]").getAttribute("aria-pressed")!=="true" ||
                await page.evaluate(()=>!window.samePanel || document.documentElement.scrollWidth>innerWidth+1))
                throw Error("lost filter or overflow "+lang+size+touch);
            console.log("RETURN_PASS",lang,size,touch);
        } finally { await page.close(); }
    }
}

// Exercise the embedded refresh handler with a changed ordering and a
// different member. No writes or external requests are permitted here.
export async function checkInventoryRefresh(page, base) {
    const url = base+"?case=connections_populated&lang=en&sort=-traffic";
    await page.goto(url);
    const snapshots = await page.evaluate(()=>{
        const list = document.querySelector('[data-inventory="connections"]');
        const body = list.querySelector("tbody");
        const first = body.querySelector("tr[data-inventory-row]");
        const second = first.cloneNode(true);
        for (const e of second.querySelectorAll("[data-connection-live]")) e.dataset.connectionLive+="-second";
        body.append(second);
        const counter = row=>row.querySelector("[data-connection-live^=rates]");
        counter(first).textContent="9";
        counter(second).textContent="2";
        const fresh = (a,b)=>{
            counter(first).textContent=a;
            counter(second).textContent=b;
            return document.documentElement.outerHTML;
        };
        const same = fresh("8","3");
        body.prepend(second);
        const reversed = fresh("1","12");
        second.remove();
        const changed = fresh("5","4");
        body.append(second);
        fresh("9","2");
        return {same,reversed,changed};
    });
    let response;
    const reply = route=>route.fulfill({status:200,contentType:"text/html",body:response});
    const exact = u=>u.href===new URL(url).href;
    await page.route(exact,reply);
    try {
        const data = page.locator('[data-inventory="connections"] [data-connection-live^=rates]');
        for (const [key,warn,values] of [["reversed",true,"9,2"],["same",false,"8,3"],["changed",true,"8,3"]]) {
            response = snapshots[key];
            const done = page.waitForResponse(r=>r.url()===new URL(url).href);
            await page.evaluate(()=>document.dispatchEvent(new Event("visibilitychange")));
            await done;
            await page.locator("[data-check-error]").waitFor({state:warn?"visible":"hidden"});
            if ((await data.allTextContents()).join(",")!==values) throw Error("mixed inventory snapshots after "+key);
        }
    } finally { await page.unroute(exact,reply); }
}

// Only the synthetic read changes here. Production refresh still validates
// the document's session, language and response before it can be applied.
export async function checkShellRefresh(browser, base) {
    for (const lang of ["en","fa"]) {
        const page=await browser.newPage({viewport:{width:1440,height:900}});
        page.setDefaultTimeout(5000);
        try {
            const url=base+"?case=overview&lang="+lang;
            const snapshots=[];
            for (const count of [0,1,2])
                snapshots.push(await (await page.request.get(url+"&findings="+count)).text());
            let status=200, count=2;
            const exact=u=>u.href===new URL(url).href;
            await page.route(exact,route=>route.fulfill({status,contentType:"text/html",body:snapshots[count]||""}));
            await page.goto(url);
            const bell=page.locator(".nx-alerts");
            const check=async expected=>{
                if (!((await bell.getAttribute("aria-label"))||"").endsWith(" · "+expected) ||
                    await bell.locator("bdi").count()!==Number(!!expected) ||
                    expected && (await bell.locator("bdi").textContent())!==String(expected))
                    throw Error("alert count out of sync "+lang+" "+expected);
            };
            await check(2);
            count=0;
            await page.evaluate(()=>document.querySelector("[data-refresh]").click());
            await page.locator('.nx-alerts[aria-label$=" · 0"]').waitFor();
            await check(0);
            count=1;
            await page.locator('.nx-alerts[aria-label$=" · 1"]').waitFor();
            await check(1);
            status=503; count=3;
            await page.evaluate(()=>document.querySelector("[data-refresh]").click());
            await page.locator("[data-retry]").waitFor();
            await check(1);
            await page.evaluate(()=>document.documentElement.dataset.compact="true");
            const account=page.locator("#navigation .owner-label summary");
            if (!(await account.getAttribute("aria-label"))?.includes("fixture-owner"))
                throw Error("unnamed account");
            await account.press("Enter");
            await page.locator('#navigation form[action="/logout"] button').waitFor();
            await account.press("Enter");
            await page.keyboard.press("Control+k");
            const input=page.locator("#nx-directory input");
            const updates=page.locator('#nx-directory a[href="/settings/updates"]');
            const parent=page.locator('#nx-directory a[href="/settings"]');
            const title=(await updates.textContent()).trim();
            for (const [term,target] of [[title,updates],[title.slice(0,-1),updates],[(await parent.textContent()).trim(),parent]]) {
                await input.fill(term);
                await input.press("ArrowDown");
                if (!await target.evaluate(el=>el===document.activeElement)) throw Error("directory selection "+lang+" "+term);
            }
            await input.fill("no-such-section-5572");
            if (!await page.locator("#nx-directory .empty").isVisible()) throw Error("missing no-result state");
            await input.fill(title);
            const destination=page.waitForRequest(r=>new URL(r.url()).pathname==="/settings/updates");
            await input.press("Enter");
            await destination;
        } finally { await page.close(); }
    }
}

// Check both refresh and history with the two optional columns inserted or
// removed. A saved index would restore Sample on the Ping or IPv4 header.
export async function checkOverviewColumnOrder(page,base) {
    for (const [lang,width] of [["en",1440],["fa",390]]) {
        await page.setViewportSize({width,height:900});
        const url=new URL("/overview?lang="+lang,base).href;
        const exact=u=>u.href===url;
        const snapshots={};
        for (const columns of ["minimal","full"]) {
            const res=await page.request.get(url+"&columns="+columns);
            if (!res.ok()) throw Error("column fixture unavailable");
            snapshots[columns]=await res.text();
        }
        let current="minimal";
        await page.route(exact,r=>r.fulfill({contentType:"text/html",body:snapshots[current]}));
        try {
            await page.goto(url);
            const board=page.locator("[data-board=fleet]");
            const sorted=board.locator('thead th[data-sort-key="sample"]');
            const positions=()=>board.locator("tbody tr td:first-child a").evaluateAll(as=>as.map(a=>a.href).join("|"));
            const drawer=page.locator(".ov-tools .pulse-search");
            if (!await drawer.evaluate(el=>el.open)) await drawer.locator("summary").click();
            const sort=drawer.locator("[data-board-sort]");
            const index=()=>sorted.evaluate(h=>h.cellIndex+1);
            if (width===390) await sort.selectOption(String(-await index()));
            else { await sorted.locator("button").click(); await sorted.locator("button").click(); }
            const initial=await positions();
            const verify=async ()=>{
                await page.waitForFunction(full=>{
                    const table=document.querySelector("[data-board=fleet] table");
                    return table && ["ping","ipv4"].every(key=>!!table.querySelector('[data-sort-key="'+key+'"]')===full)
                        && !document.querySelector("[data-refresh][aria-busy=true]");
                },current==="full");
                if (await sorted.getAttribute("aria-sort")!=="descending" || await sort.inputValue()!==String(-await index()) ||
                    await positions()!==initial || !initial.includes("|")) throw Error("Sample sort moved: "+[lang,current]);
            };
            await verify();
            for (const how of ["refresh","refresh","back","back"]) {
                current=current==="minimal"?"full":"minimal";
                if (how==="refresh") await page.locator("[data-refresh]").evaluate(b=>b.click());
                else {
                    await board.locator("tbody tr:visible td:first-child a").first().click();
                    await page.waitForURL(u=>u.pathname==="/monitoring");
                    await page.goBack();
                    await board.waitFor();
                }
                await verify();
            }
            // When the sorted column itself disappears, no other column inherits it.
            current="full";
            await page.locator("[data-refresh]").evaluate(b=>b.click());
            await verify();
            const ping=board.locator('th[data-sort-key="ping"]');
            if (width===390) {
                if (!await drawer.evaluate(el=>el.open)) await drawer.locator("summary").click();
                await sort.selectOption(String(await ping.evaluate(h=>h.cellIndex+1)));
            } else await ping.locator("button").click();
            if (await ping.getAttribute("aria-sort")!=="ascending") throw Error("Ping sort unavailable");
            current="minimal";
            await page.locator("[data-refresh]").evaluate(b=>b.click());
            await board.locator('th[data-sort-key="ping"]').waitFor({state:"detached"});
            if (await board.locator("th[aria-sort]").count() || await sort.evaluate(s=>s.selectedIndex)!==0)
                throw Error("disappearing Ping sort retargeted");
        } finally { await page.unroute(exact); }
    }
}

// The same authorized 300-row board backs the cards and the desktop table.
// Compare node identity to avoid sorting a formatted or translated value in the test.
export async function checkOverviewRateOrder(page,base) {
    for (const lang of ["en","fa"]) for (const width of [390,1440]) {
        await page.setViewportSize({width,height:900});
        const url=new URL("/overview?lang="+lang+"&inventory=300",base).href;
        await page.goto(url);
        await page.locator("[data-view=fleet]").click();
        const board=page.locator("[data-board=fleet]");
        const drawer=page.locator(".ov-tools .pulse-search");
        if (width===390 && !await drawer.evaluate(el=>el.open)) await drawer.locator("summary").click();
        const rows=board.locator("tbody tr:visible");
        const verify=async (column,ids)=>{
            const visible=await rows.locator("td:first-child strong").allTextContents();
            const rates=await rows.locator("td:nth-child("+column+")").allTextContents();
            if (ids.some((id,i)=>visible[i]!=="example-"+String(id).padStart(3,"0")) ||
                !rates.slice(5).every(value=>value.trim()==="—"))
                throw Error("Unexpected rate order "+[lang,width,column,visible,rates].join(" "));
        };
        for (const column of [6,7]) {
            const asc=column===6?[2,5,6,9,217]:[217,9,6,5,2];
            for (const sign of [1,-1]) {
                if (width===390) await drawer.locator("[data-board-sort]").selectOption(String(sign*column));
                else await board.locator("thead th").nth(column-1).locator("button").click();
                await verify(column,sign===1?asc:[...asc].reverse());
            }
        }
        await rows.first().locator("td a").first().click();
        await page.waitForURL(u=>u.pathname==="/monitoring");
        await page.goBack();
        await board.waitFor();
        await verify(7,[2,5,6,9,217]);
    }
}

// Exercise both sparse and truncated inventory using the real server templates.
export async function checkOverviewDensity(page, base) {
    // The matching node has no city or friendly name and is beyond page two.
    for (const [lang, country] of [["en", "آلمان"], ["fa", "Germany"]]) {
        await page.setViewportSize({width:390,height:844});
        await page.goto(base+"?lang="+lang+"&case=overview&inventory=300");
        for (const tab of ["fleet","connections"]) {
            await page.locator("[data-view="+tab+"]").click();
            const tools = page.locator(".ov-tools .pulse-search");
            if (!await tools.evaluate(e => e.open)) await tools.locator("summary").click();
            await tools.locator("input[type=search]").fill(country);
            const visible = page.locator("[data-board="+tab+"] tbody tr:visible");
            if (await visible.count() !== 1 || !(await visible.innerText()).includes("example-217"))
                throw Error("Bilingual Overview search did not reach the retained node on "+tab+" in "+lang);
        }
    }

    for (const size of [0,1,2,20,100]) {
        const view = size ? "overview" : "overview_empty";
        await page.goto(base+"?lang=en&case="+view+"&inventory="+size);
        const shown = Math.min(size,64);
        for (const width of [320,390,768,1024,1440,2300]) {
            await page.setViewportSize({width,height:900});
            for (const tab of ["connections","fleet"]) {
                await page.locator("[data-view="+tab+"]").click();
                const board = page.locator("[data-board="+tab+"]");
                const rows = await board.locator("tbody tr").count();
                const scope = await board.locator(".ov-scope").count();
                const tiles = await page.locator(tab === "fleet" ? ".overview-grid [data-contact]" : ".overview-grid [data-lifecycle]").count();
                const overflow = await page.evaluate(()=>document.documentElement.scrollWidth > innerWidth+1 ||
                    [...document.querySelectorAll(".overview-grid .summary-card")].some(c=>c.scrollWidth>c.clientWidth+1));
                const visible=await board.locator("tbody tr:visible").count();
                if (overflow || rows!==size || visible!==Math.min(10,size) || tiles!==(tab==="fleet"?shown:size) || scope!==0)
                    throw Error(JSON.stringify({size,width,tab,overflow,rows,tiles,scope}));
            }
        }
    }
}

// Flex alignment alone cannot detect an off-center font baseline or SVG path.
export async function validatePanelControlInk(page, base) {
    await page.setViewportSize({width:1440,height:900});
    await page.goto(base+"?case=connection_detail&lang=en");
    await page.evaluate(()=>document.fonts.ready);
    await page.mouse.move(0,0);
    for (const theme of ["light","dark"]) {
        await page.evaluate(t=>document.documentElement.dataset.theme=t,theme);
        for (const [selector,mark] of [[".path-panel .button","svg"],["label.check:has(input[name=confirm])","input"]]) {
            const control=page.locator(selector).first();
            const box=await control.evaluate((e,mark)=>{
                const r=e.getBoundingClientRect(), m=e.querySelector(mark).getBoundingClientRect();
                const style=getComputedStyle(e);
                return {x:m.x-r.x,end:m.right-r.left,gap:parseFloat(style.columnGap),height:r.height};
            },mark);
            const bytes=await control.screenshot({scale:"css",animations:"disabled"});
            const centers=await page.evaluate(async ({bytes,box,theme})=>{
                const bitmap=await createImageBitmap(new Blob([new Uint8Array(bytes)],{type:"image/png"}));
                const canvas=document.createElement("canvas");
                const w=canvas.width=bitmap.width,h=canvas.height=bitmap.height;
                const ctx=canvas.getContext("2d");
                ctx.drawImage(bitmap,0,0);
                bitmap.close();
                const pixels=ctx.getImageData(0,0,w,h).data;
                function center(start,end) {
                    let top=h,bottom=-1;
                    for(let y=2;y<h-2;y++)for(let x=Math.max(0,Math.floor(start));x<Math.min(w,Math.ceil(end));x++){
                        const green=pixels[(y*w+x)*4+1];
                        if(theme==="light"?green<185:green>100) {
                            top=Math.min(top,y); bottom=Math.max(bottom,y);
                        }
                    }
                    return bottom<0?null:(top+bottom+1)/2;
                }
                return [center(box.x,box.end),center(box.end+box.gap-1,w-5)];
            },{bytes:[...bytes],box,theme});
            // Allow one CSS pixel plus rounding at fractional screenshot edges.
            if(centers.includes(null)||Math.abs(centers[0]-centers[1])>1.5)
                throw Error(JSON.stringify({selector,theme,centers,box}));
        }
    }
}
