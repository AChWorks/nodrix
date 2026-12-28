import test from "node:test";
import assert from "node:assert/strict";
import {allowedFixtureURL, compareFacets, controlDifference, referenceKeys, validateMapping, views} from "./view-coverage-browser.mjs";

test("reference keys include aliases and require an exact fixture mapping", () => {
    assert.deepEqual(referenceKeys("const views={overview,nodes:nodesPage,node:nodeDetail};"), ["overview","nodes","node"]);
    assert.throws(() => referenceKeys("const other = {};"), /const views/);
    const keys = Object.keys(views);
    const cases = Object.values(views).flatMap(v => [v.case, ...(v.variants || [])].filter(Boolean));
    assert.doesNotThrow(() => validateMapping(keys, cases));
    assert.throws(() => validateMapping([...keys,"unmapped"], cases), /unmapped/);
    assert.throws(() => validateMapping(keys, []), /unavailable/);
    assert.throws(() => validateMapping(keys, cases.filter(c => c !== "connections")), /connections/);
    assert.throws(() => validateMapping([...keys,keys[0]], cases), /duplicateKeys/);
});

test("control semantics compare effective types without losing raw attributes", () => {
    const implicit = {tag:"input", type:"", effectiveType:"text"};
    const explicit = {tag:"input", type:"text", effectiveType:"text"};
    assert.equal(controlDifference(implicit, explicit), false);
    assert.equal(controlDifference(implicit, {tag:"input", type:"search", effectiveType:"search"}), true);
    assert.equal(controlDifference(implicit, {tag:"select", type:"", effectiveType:""}), true);
    assert.equal(controlDifference(implicit, {tag:"div", type:"", effectiveType:""}), false);
});

test("missing reference, missing native and count differences are not passes", () => {
    const spec = [{name:"x",reference:"#r",native:"#n",compareCount:true}];
    const item = (visible,count) => ({visible,count});
    const compare = (r,n) => compareFacets(spec,{"#r":r},{"#n":n})[0].result;
    assert.equal(compare(item(false,0),item(false,0)), "both-unrepresented");
    assert.equal(compare(item(false,0),item(true,1)), "reference-unrepresented");
    assert.equal(compare(item(true,1),item(false,0)), "native-unrepresented");
    assert.equal(compare(item(true,4),item(true,3)), "count-differs");
    assert.equal(compare(item(true,4),item(true,4)), "present-on-both");
});

test("populated and empty states and initial and correction reviews stay distinct", () => {
    assert.deepEqual([views.connections.case, ...views.connections.variants], ["connections_populated","connections"]);
    assert.deepEqual([views.tests.case, ...views.tests.variants], ["path_runs_populated","path_runs"]);
    assert.deepEqual([views.reviewConnection.case, ...views.reviewConnection.variants], ["connection_initial_review","connection_review"]);
    assert.equal(views.enroll.case, "onboarding_command_form");
    assert.equal(views.newConnection.facets.find(f => f.name === "connection name").reference, "main input[data-draft=name]");
});

test("only a loopback HTTP fixture origin is accepted", () => {
    assert.equal(allowedFixtureURL("http://127.0.0.1:1234"),"http://127.0.0.1:1234");
    assert.equal(allowedFixtureURL("http://[::1]:1234/"),"http://[::1]:1234");
    for (const url of ["https://example.com","http://192.0.2.1:1234","http://127.0.0.1:1234/cases",
        "http://user:pass@localhost:1234","file:///tmp/a"]) {
        assert.throws(() => allowedFixtureURL(url));
    }
});
