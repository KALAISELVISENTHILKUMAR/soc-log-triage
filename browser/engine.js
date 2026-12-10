"use strict";
function makeTriage(min = 10, threshold = 3) {
  let pending = "", dropping = false, cursor = 0, watermark = -Infinity, alias = 0, alerts = [];
  let rejected = 0, late = 0, seen = 0, discarded = 0;
  const keys = new Map(), limit = 4096, lineLimit = 16384;
  function handle(raw) {
    cursor++;
    if (!raw.trim()) return;
    let x;
    try { x = JSON.parse(raw); } catch { rejected++; return; }
    if (!x || typeof x !== "object" || Object.keys(x).sort().join(",") !== "account,outcome,source_ip,timestamp" ||
        typeof x.account !== "string" || typeof x.source_ip !== "string" ||
        !/^[A-Za-z0-9_.-]{1,100}$/.test(x.account) || !/^[A-Fa-f0-9:.]{2,45}$/.test(x.source_ip) ||
        !["failure","success"].includes(x.outcome) || typeof x.timestamp !== "string" ||
        !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:\d\d)$/.test(x.timestamp)) {
      rejected++; return;
    }
    const stamp = Date.parse(x.timestamp);
    if (!Number.isFinite(stamp)) { rejected++; return; }
    if (stamp < watermark) { late++; return; }
    watermark = stamp; seen++;
    const key = JSON.stringify([x.account,x.source_ip]);
    let list = keys.get(key) || [];
    list = list.filter(([at]) => stamp - at <= min * 60000);
    if (x.outcome === "failure") {
      if (!keys.has(key) && keys.size >= limit) { keys.delete(keys.keys().next().value); discarded++; }
      keys.delete(key);
      keys.set(key,[...list,[stamp,cursor]].slice(-100));
    } else {
      keys.delete(key);
      if (list.length >= threshold) {
        alerts.push({case:"review-" + (++alias),timestamp:new Date(stamp).toISOString(),
                     failures:list.length,evidence_lines:[...list.map(x=>x[1]),cursor]});
        if (alerts.length > 100) alerts.shift();
      }
    }
  }
  function feed(chunk, final = false) {
    for (const ch of chunk) {
      if (ch === "\n") {
        if (!dropping) handle(pending); else cursor++;
        pending=""; dropping=false;
      } else if (!dropping) {
        pending += ch;
        if (pending.length > lineLimit) { rejected++; pending=""; dropping=true; }
      }
    }
    if (final && pending) { handle(pending); pending=""; }
    if (final && dropping) { cursor++; dropping=false; }
    return {seen,rejected,late,discarded,pending:pending.length>0||dropping,total_findings:alias,
            findings:alerts.map(x=>({...x}))};
  }
  return {feed};
}
if (typeof module !== "undefined") module.exports = {makeTriage};
