// All three HTTPS hosts resolve to a temporary loopback server. No Apple requests.
const { chromium } = require("playwright");
const { randomBytes, createHash, X509Certificate } = require("node:crypto");
const { readFileSync } = require("node:fs");
const https = require("node:https");
const assert = require("node:assert/strict");

const cert = readFileSync(process.env.TEST_CERT);
const key = readFileSync(process.env.TEST_KEY);
const spki = new X509Certificate(cert).publicKey.export({ type: "spki", format: "der" });
let bound = false;
async function handler(req, res) {
  const url = new URL(req.url, "https://" + req.headers.host);
  if (url.origin === "https://apple.example.org") {
    const headers = {};
    let body;
    if (req.method === "POST") {
      headers["content-type"] = req.headers["content-type"];
      headers.cookie = req.headers.cookie || "";
      bound = headers.cookie.includes("__Host-apple-");
      body = "";
      for await (const chunk of req) body += chunk;
    }
    const response = await fetch(process.env.BRIDGE_URL + url.pathname + url.search, {
      method: req.method, body, redirect: "manual", headers,
    });
    res.writeHead(response.status, Object.fromEntries(response.headers));
    res.end(await response.text());
  } else if (url.origin === "https://appleid.apple.com" && url.pathname === "/auth/authorize") {
    const state = url.searchParams.get("state");
    assert.match(state, /^[a-zA-Z0-9_-]{43}$/);
    res.setHeader("Content-Type", "text/html");
    res.end('<form method="post" action="https://apple.example.org/callback">' +
      '<input name="state" value="' + state + '">' +
      '<input name="error" value="user_cancelled_authorize">' +
      '</form><script>document.forms[0].submit()</script>');
  } else if (url.origin === "https://login.example.org") {
    res.end("returned");
  } else {
    res.writeHead(404).end();
  }
}

async function test() {
  const server = https.createServer({cert,key},handler);
  await new Promise(resolve => server.listen(0,"127.0.0.1",resolve));
  let browser;
  try {
    browser = await chromium.launch({
      executablePath: process.env.CHROMIUM_PATH || undefined,
      args: ["--host-resolver-rules=MAP * 127.0.0.1:" + server.address().port,
             "--no-proxy-server", "--disable-quic",
             "--ignore-certificate-errors-spki-list=" + createHash("sha256").update(spki).digest("base64")],
    });
    const page = await browser.newPage();
    const params = new URLSearchParams({
      client_id: "rauthy", scope: "email", state: "browser-state",
      redirect_uri: "https://login.example.org/auth/v1/providers/callback",
      code_challenge_method: "S256", response_type: "code",
      code_challenge: createHash("sha256").update(randomBytes(32)).digest("base64url"),
    });
    const start = "https://apple.example.org/authorize?" + params;
    await page.goto(start, { waitUntil: "commit" });
    await page.waitForURL("https://login.example.org/**", { timeout: 10000 });
    assert.ok(bound);
    assert.equal(new URL(page.url()).searchParams.get("state"), "browser-state");
    assert.equal(new URL(page.url()).searchParams.get("error"), "access_denied");
    assert.equal((await page.context().cookies(start)).length, 0);
    console.log("Chromium", browser.version(), "cross-site form_post, cancellation and cookie cleanup passed");
  } finally {
    await browser?.close();
    server.close();
  }
}
test().catch(e => { console.error(e); process.exitCode = 1; });
