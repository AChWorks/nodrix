// Exercise native form validation, then intercept the preview before it reaches a controller.
export async function checkNodePickerRetry(page, base, lang) {
    await page.goto(base + "/?case=operation_address&lang=" + lang);
    const form = page.locator('form[action="/operations/preview"]');
    const submit = form.locator("button.primary");
    const picker = form.locator("[data-single-node-picker]");
    await form.locator('[name="ip"]').fill("192.0.2.12");

    // Observe uncancelled submits after the panel's handlers without navigating away.
    await form.evaluate(f => {
        f.previews = [];
        f.addEventListener("submit", event => {
            if (event.defaultPrevented) return;
            event.preventDefault();
            const data = new FormData(f, event.submitter);
            f.previews.push({method:f.method, node:data.get("node"), ip:data.get("ip")});
        });
    });
    const search = picker.locator("[data-node-search]");
    await search.fill("unconfirmed-node");
    await submit.click();
    if (await form.evaluate(f => f.previews.length) || !await search.evaluate(el => el.validity.customError))
        throw new Error(lang + ": pending search submitted a previous node");
    await search.press("Escape");
    await search.fill("");
    await submit.click();
    if (await form.evaluate(f => f.previews.length) || await submit.isDisabled() || await form.locator(".working-msg").count() ||
        !await picker.locator("[data-node-search]").isVisible())
        throw new Error(lang + ": blocked review left the draft busy or failed to open the node picker");
    const choice = picker.locator("[data-node-choice]").first();
    await choice.waitFor({timeout:5000});
    const expected = await choice.getAttribute("data-node-choice");
    await choice.click();
    await submit.click();
    const previews = await form.evaluate(f => f.previews);
    if (previews.length !== 1 || previews[0].method !== "post" || !expected ||
        previews[0].node !== expected || previews[0].ip !== "192.0.2.12")
        throw new Error(lang + ": corrected preview did not submit the selected node and original input exactly once");
}
