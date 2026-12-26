// Browser integration checks for the local application. Node 22+ and Chrome.
import {spawn} from "node:child_process";
import {existsSync, mkdtempSync, readFileSync, mkdirSync, writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import assert from "node:assert/strict";

const chromePath = process.env.CHROME_BIN || (process.platform === "win32"
  ? "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe" : "google-chrome");
const port = process.env.RELEASEGUARD_BROWSER_PORT || "8774";
const base = "http://127.0.0.1:" + port;
const profile = mkdtempSync(join(tmpdir(), "releaseguard-browser-"));
const server = spawn(process.env.PYTHON_BIN || "python", ["server.py"], {
  env: {...process.env, PORT: port}, stdio: "ignore", windowsHide: true,
});
const browser = spawn(chromePath, ["--headless=new", "--disable-gpu", "--no-first-run",
  "--no-default-browser-check", "--disable-background-networking", "--remote-debugging-port=0",
  "--user-data-dir=" + profile, "about:blank"], {stdio: ["ignore", "ignore", "pipe"], windowsHide: true});
let chromeErrors = "";
browser.stderr.on("data", (chunk) => { chromeErrors = (chromeErrors + chunk.toString()).slice(-4000); });
let socket;

async function until(check, description) {
  for (let attempt = 0; attempt < 120; attempt++) {
    try { if (await check()) return; } catch {}
    await new Promise((resolve) => setTimeout(resolve, 150));
  }
  throw new Error("Timed out: " + description);
}

try {
  await until(async () => (await fetch(base + "/api/health")).ok, "local health check");
  const portFile = join(profile, "DevToolsActivePort");
  await until(() => existsSync(portFile), "Chrome debugging endpoint");
  const chromePort = readFileSync(portFile, "utf8").split(/\r?\n/)[0];
  const target = await (await fetch("http://127.0.0.1:" + chromePort + "/json/new?" + base + "/repository", {method: "PUT"})).json();
  socket = new WebSocket(target.webSocketDebuggerUrl);
  let next = 0;
  const pending = new Map();
  const errors = [];
  socket.addEventListener("message", ({data}) => {
    const message = JSON.parse(data);
    if (message.id && pending.has(message.id)) {
      const {resolve, reject} = pending.get(message.id);
      pending.delete(message.id);
      message.error ? reject(new Error(message.error.message)) : resolve(message.result);
    } else if (message.method === "Runtime.exceptionThrown") {
      errors.push(message.params.exceptionDetails.text);
    }
  });
  await new Promise((resolve, reject) => {
    socket.addEventListener("open", resolve, {once: true});
    socket.addEventListener("error", reject, {once: true});
  });
  const send = (method, params = {}) => new Promise((resolve, reject) => {
    const id = ++next; pending.set(id, {resolve, reject});
    socket.send(JSON.stringify({id, method, params}));
  });
  const evaluate = async (expression) => {
    const result = await send("Runtime.evaluate", {expression, returnByValue: true, awaitPromise: true});
    if (result.exceptionDetails) throw new Error(result.exceptionDetails.text);
    return result.result.value;
  };
  const click = (selector) => evaluate("document.querySelector(" + JSON.stringify(selector) + ").click()");
  const tab = (name) => evaluate("[...document.querySelectorAll('.repo-tab')].find(e => e.textContent === " + JSON.stringify(name) + ").click()");
  const contains = (selector, text) => evaluate("document.querySelector(" + JSON.stringify(selector) + ")?.textContent.includes(" + JSON.stringify(text) + ")");
  const screenshot = async (filename) => {
    if (!process.env.RELEASEGUARD_SCREENSHOTS) return;
    await evaluate("window.scrollTo(0, 0)");
    await new Promise((resolve) => setTimeout(resolve, 250));
    const result = await send("Page.captureScreenshot", {format: "webp", quality: 85});
    mkdirSync(process.env.RELEASEGUARD_SCREENSHOTS, {recursive: true});
    writeFileSync(join(process.env.RELEASEGUARD_SCREENSHOTS, filename), Buffer.from(result.data, "base64"));
    if (process.env.RELEASEGUARD_EXPORT_SCREENSHOTS && !filename.includes("mobile")) {
      for (let i = 0; i < result.data.length; i += 6000)
        console.log("RG_SCREENSHOT:" + filename + ":" + (i / 6000) + ":" + result.data.slice(i, i + 6000));
    }
  };
  await send("Runtime.enable");
  await send("Page.enable");
  await send("Emulation.setDeviceMetricsOverride", {width: 1440, height: 1200, deviceScaleFactor: 1, mobile: false});
  await until(() => evaluate("document.readyState === 'complete' && !!document.querySelector('#demo-insecure')"), "repository page");
  await screenshot("repository-import.webp");
  await click("#demo-insecure");
  await until(() => contains(".repo-result-head", "HOLD"), "insecure assessment");
  assert.equal(await contains(".repo-view", "Other user's document denied"), true);
  await screenshot("repository-contracts.webp");
  await tab("Risk graph");
  assert.equal(await contains(".graph-focus", "Release gate"), true);
  await evaluate("document.querySelector('.graph-node').click()");
  assert.equal(await evaluate("document.querySelector('.graph-focus').textContent.includes('Release gate')"), false);
  await screenshot("repository-risk-graph.webp");
  await tab("Remediation");
  await evaluate("document.querySelectorAll('.sim-select input').forEach(e => e.click()); document.querySelector('.repo-action-bar button').click()");
  await until(() => contains(".sim-result", "GO · hypothetical"), "hypothetical remediation");
  assert.equal(await contains(".repo-result-head", "HOLD"), true);
  await screenshot("repository-remediation.webp");
  await click("#demo-secure");
  await until(() => contains(".repo-result-head", "GO"), "corrected assessment");
  await tab("Passport");
  await evaluate("[...document.querySelectorAll('.repo-action-bar button')].find(e => e.textContent === 'Verify passport').click()");
  await until(() => contains(".sim-result", "Passport matches"), "revision-bound verification");
  await screenshot("repository-passport.webp");
  // An invalid or changed source must clear the previous GO recommendation.
  await evaluate("document.querySelector('#repo-label').value = 'fixture'; document.querySelector('#repo-label').dispatchEvent(new Event('input', {bubbles:true}))");
  assert.equal(await evaluate("!document.querySelector('.repo-result-head')"), true);
  await evaluate("document.querySelector('#repo-form').requestSubmit()");
  await until(() => contains("#repo-error", "supported UTF-8"), "invalid import");
  assert.equal(await evaluate("!document.querySelector('.repo-result-head')"), true);
  // Exercise a real import path using controlled, in-memory files through the browser input.
  await evaluate(`(() => {
    const transfer = new DataTransfer();
    for (const [path, body] of [["index.html","<h1>Public notes</h1>"],["server.rb","unsupported source"]]) {
      const file = new File([body], path);
      Object.defineProperty(file, "webkitRelativePath", {value:"fixture/" + path});
      transfer.items.add(file);
    }
    const input = document.querySelector("#repo-files");
    input.files = transfer.files;
    input.dispatchEvent(new Event("change", {bubbles:true}));
    document.querySelector("#repo-policy").value = "static";
    document.querySelector("#repo-form").requestSubmit();
  })()`);
  await until(() => contains(".repo-result-head", "HOLD"), "partial source import");
  assert.equal(await contains(".scope-notice", "1 current"), true);
  await click("#demo-secure");
  await until(() => contains(".repo-result-head", "GO"), "recovery after incomplete import");
  await send("Emulation.setDeviceMetricsOverride", {width: 390, height: 844, deviceScaleFactor: 1, mobile: true});
  await tab("Contracts");
  assert.equal(await evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1"), true);
  await screenshot("repository-mobile.webp");
  await send("Page.navigate", {url: base + "/"});
  await until(() => evaluate("document.readyState === 'complete' && !!document.querySelector('#load-demo')"), "legacy page");
  await click("#load-demo");
  await until(() => contains("#file-status", "7 evidence files"), "legacy demo load");
  await click("#run");
  await until(() => contains("#result", "HOLD"), "legacy assessment");
  assert.deepEqual(errors, []);
  console.log("Browser integration passed: legacy review, contract tests, graph, simulation, corrected reassessment, passport, mobile layout.");
} catch (error) {
  if (chromeErrors) console.error(chromeErrors);
  throw error;
} finally {
  socket?.close();
  browser.kill();
  server.kill();
  // Chrome may still hold profile files on Windows. The OS temp directory owns this test profile.
}
