// UI smoke test: drives the real portal UI (index.html + app.js served by a running portal) in jsdom.
// Usage: node tests/ui/ui_smoke.mjs http://127.0.0.1:8080 <admin-password>
// Requires: npm install jsdom   (only for this optional test; the app itself has no Node dependency)
import { JSDOM, VirtualConsole } from "jsdom";

const [base, password] = process.argv.slice(2);
const errors = [];
const vc = new VirtualConsole();
vc.on("jsdomError", (e) => errors.push(`jsdomError: ${e.message}`));
vc.on("error", (e) => errors.push(`console.error: ${e}`));
let cookie = "";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const dom = await JSDOM.fromURL(base + "/", {
  runScripts: "dangerously", resources: "usable", pretendToBeVisual: true, virtualConsole: vc,
  beforeParse(window) {
    window.fetch = async (path, opts = {}) => {
      const headers = { ...(opts.headers || {}) };
      if (cookie) headers.Cookie = cookie;
      let body = opts.body;
      if (body instanceof window.ArrayBuffer || (body && body.constructor && body.constructor.name === "ArrayBuffer")) body = Buffer.from(body);
      const r = await fetch(new URL(path, base), { method: opts.method || "GET", headers, body });
      const sc = r.headers.get("set-cookie");
      if (sc) cookie = sc.split(";")[0];
      return r;
    };
    window.prompt = () => "ui smoke test";
    window.confirm = () => true;
  },
});
const w = dom.window, d = w.document;
const until = async (fn, what, ms = 8000) => { const t = Date.now(); while (Date.now() - t < ms) { if (fn()) return; await sleep(100); } throw new Error(`timeout: ${what}`); };
const results = [];
const check = (ok, name) => { results.push(`${ok ? "PASS" : "FAIL"} ${name}`); if (!ok) process.exitCode = 1; };

await until(() => !d.querySelector("#login").classList.contains("hidden"), "login screen");
check(d.title.includes("Sentinel Core"), "login page renders (UTF-8 template)");
d.querySelector("#lu").value = "admin"; d.querySelector("#lp").value = password;
d.querySelector("#login-form").dispatchEvent(new w.Event("submit", { cancelable: true }));
await until(() => !d.querySelector("#app").classList.contains("hidden"), "app after login");
check(true, "login through the form");

const pages = ["overview", "ingest", "incidents", "rules", "playbooks", "hosts", "reports", "settings", "audit"];
for (const p of pages) {
  w.location.hash = `#/${p}`;
  await until(() => d.querySelector("#view h1"), `page ${p}`);
  await sleep(300);
  const txt = d.querySelector("#view").textContent;
  check(!txt.includes("Could not load"), `page ${p} loads from API (${d.querySelector("#view h1").textContent})`);
}

// Simulate button on the overview
w.location.hash = "#/overview";
await until(() => d.querySelector("#sim"), "simulate button");
d.querySelector("#sim-pick").value = "ssh-bruteforce";
d.querySelector("#sim").click();
await until(() => w.location.hash.startsWith("#/incidents/INC-") || d.querySelector("#toast").textContent.includes("events stored"), "simulation result", 20000);
await sleep(800);
const toast = d.querySelector("#toast").textContent;
check(/events stored/.test(toast) && !d.querySelector("#toast").classList.contains("bad"), `Simulate button works: "${toast}"`);
await until(() => d.querySelector("#tabs"), "incident detail");
check(w.location.hash.startsWith("#/incidents/INC-"), "navigated to the new incident " + w.location.hash);
for (const t of ["Summary", "Evidence", "Events", "Timeline", "Investigation", "Response", "Notes"]) {
  d.querySelector(`#tabs button[data-t="${t}"]`).click(); await sleep(150);
  check(d.querySelector("#tab-body").textContent.length > 20, `incident tab ${t} renders`);
}
// acknowledge from the UI
const ack = d.querySelector('[data-st="acknowledged"]');
check(!!ack, "acknowledge button present");
ack.click(); await sleep(1200);
check(d.querySelector(".status").textContent === "acknowledged", "status changed to acknowledged via UI");

// approve on the playbooks page
w.location.hash = "#/playbooks";
await until(() => d.querySelector("#view h1"), "playbooks");
await sleep(500);
const ap = d.querySelector('[data-ap][data-ok="1"]');
check(!!ap, "approval waiting in queue");
if (ap) { ap.click(); await until(() => d.querySelector("#toast").textContent.includes("PB-BF-001"), "approval toast", 10000);
  check(/MOCK|mock/.test(d.querySelector("#toast").textContent), `approval result shows mock adapter: "${d.querySelector("#toast").textContent.slice(0, 140)}"`); }

console.log(results.join("\n"));
console.log(errors.length ? "JS ERRORS:\n" + errors.join("\n") : "no JS errors");
if (errors.length) process.exitCode = 1;
w.close();
