const { test } = require("node:test");
const assert=require("node:assert/strict");
const {createHash}=require("node:crypto");
const fs=require("node:fs");
const {makeTriage}=require("./engine.js");
const record=(at,outcome)=>JSON.stringify({timestamp:"2026-01-01T10:"+at+":00Z",outcome,account:"demo-a",source_ip:"192.0.2.3"});
test("build CSP matches executable source and disallows external requests",()=>{
 const html=fs.readFileSync(__dirname+"/index.html","utf8"),
       script=html.match(/<script>([\s\S]*)<\/script>/)[1];
 assert.ok(html.includes("connect-src 'none'"));
 assert.ok(html.includes("sha256-"+createHash("sha256").update(script).digest("base64")));
});
test("a partial line produces no review until completed",()=>{
 const t=makeTriage();
 assert.equal(t.feed(record("01","failure")+"\n"+record("02","failure")+"\n").seen,2);
 assert.ok(t.feed(record("03","failure")).pending);
 assert.equal(t.feed("\n"+record("04","success")).total_findings,0);
 const r=t.feed("\n");
 assert.deepEqual(r.findings[0].evidence_lines,[1,2,3,4]);
 assert.ok(!JSON.stringify(r).includes("demo-a"));
});
test("strict record filtering and out-of-order labeling",()=>{
 const t=makeTriage();
 t.feed(record("07","failure"),true);
 const s=t.feed(record("01","failure")+"\n"+'{"password":"not-consumed"}',true);
 assert.equal(s.late,1);assert.equal(s.rejected,1);
});
