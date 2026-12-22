/** Code patterns from popular, legitimate extensions that once set off a false alarm. */
import { expect, test } from "vitest";
import { analyse } from "../src/engine/analyse";
import { source } from "./build";

const ids = async (files: Record<string, string>, manifest: object = {}) =>
  (await analyse(source({ "manifest.json": { manifest_version: 3, name: "Test", version: "1", permissions: ["cookies", "tabs", "proxy"], ...manifest }, ...files }))).findings.filter((f) => f.points > 0).map((f) => f.id);

test.each([
  ["a thumbnail loaded into a reused one-letter name", "remote-script", `function a(){const t=document.createElement("script");return t}${" ".repeat(3000)}function b(){const t=new Image;t.src=\`https://i.example.net/vi/\${id}/max.jpg\`}`],
  ["a packed-code signature inside a blocking rule", "packer", `const rules=[{"name":"remove-node-text","args":["script","eval(function(p,a,c,k,e,d)"]}];`],
  ["a timer helper that accepts text", "remote-eval", `if(typeof importScripts==="function"){}var setImmediate=function(e){var t=[].slice.call(arguments,1);return q[++n]=function(){("function"==typeof e?e:Function(e)).apply(void 0,t)},r(n),n};`],
  ["a key header in a crypto library", "secret", `const header="-----BEGIN PRIVATE KEY-----",footer="-----END PRIVATE KEY-----";`],
  ["a tab listener that times page loads", "page-tracking", `function h(){fetch("/config")}chrome.tabs.onUpdated.addListener((e,t,r)=>{if(r.url){let e=r.url;n.startTransaction({name:"navigation",data:{url:e}});e.includes("/signout")&&setTimeout(()=>h(),1e3)}})`],
  ["a public DNS address used to test the connection", "network-raw-ip", `fetch("https://1.1.1.1/cdn-cgi/trace")`],
  ["a dynamic DNS provider's own site", "network-tunnel", `const about="http://www.duckdns.org/"`],
])("%s", async (_, rule, code) => expect(await ids({ "a.js": code })).not.toContain(rule));

test("a drawing tool's namespace entities are not script", async () => {
  expect(await ids({ "a.svg": '<!DOCTYPE svg [<!ENTITY ns_flows "http://ns.adobe.com/Flows/1.0/">]><svg xmlns="http://www.w3.org/2000/svg"/>' })).not.toContain("xml-script");
  expect(await ids({ "a.svg": '<!DOCTYPE svg [<!ENTITY x "&#60;script>run()&#60;/script>">]><svg xmlns="http://www.w3.org/2000/svg">&x;</svg>' })).toContain("xml-script");
});

test("browser calls without the permission they need don't count", async () => {
  const code = { "a.js": "chrome.runtime.sendNativeMessage('x', {}); chrome.history.search({ text: '' })" };
  expect(await ids(code)).toEqual(expect.not.arrayContaining(["native-message", "history-read"]));
  expect(await ids(code, { permissions: ["nativeMessaging", "history"] })).toEqual(expect.arrayContaining(["native-message", "history-read"]));
});

test("compiled scripts that keep .js in their name are not disguised", async () => {
  expect(await ids({ "p.html": '<script src="rpc.js.compiled"></script>', "rpc.js.compiled": "go()" })).not.toContain("disguised");
});

test("text that only resembles a version number is not reported as a library", async () => {
  const r = await analyse(source({ "manifest.json": { manifest_version: 3, name: "Test", version: "1" }, "handlebars-212r9r_5.js": "go()", "handlebars-4.0.5.js": "go()" }));
  expect(r.libraries.map((l) => l.version)).toEqual(["4.0.5"]);
});
