import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const html = readFileSync(new URL("../index.html", import.meta.url), "utf8");
const inlineScripts = [...html.matchAll(/<script(?:\s[^>]*)?>([\s\S]*?)<\/script>/gi)]
  .map((match) => match[1])
  .filter((script) => script.trim().length > 0);

test("the page contains inline JavaScript and every inline script parses", () => {
  assert.ok(inlineScripts.length > 0, "expected at least one inline script");
  for (const [index, script] of inlineScripts.entries()) {
    assert.doesNotThrow(() => new Function(script), `inline script ${index + 1} should parse`);
  }
});

test("the public support email is the approved Imperium address", () => {
  assert.match(html, /imperiumfinanceglob@outlook\.com/i);
  assert.doesNotMatch(html, /contact@imperium\.example/i);
});

test("the browser does not contain a Supabase service-role secret", () => {
  assert.doesNotMatch(html, /service_role|sb_secret_[A-Za-z0-9_]+/i);
});

test("administrator transaction requests use the protected RPC and positive amount", () => {
  assert.match(html, /\.rpc\(\s*"admin_create_transaction"/);
  assert.match(html, /p_amount\s*:\s*Math\.abs\(amount\)/);
  assert.match(html, /p_transaction_type\s*:\s*type/);
});

test("administrator dashboard reads are present for accounts and transactions", () => {
  assert.match(html, /async function loadAdminData\s*\(/);
  assert.match(html, /async function loadAdminTransactions\s*\(/);
  assert.match(html, /\.from\("accounts"\)/);
  assert.match(html, /\.from\("transactions"\)/);
});

test("auth-state callback does not await database work under the auth lock", () => {
  const callbackStart = html.indexOf("supabaseClient.auth.onAuthStateChange(");
  assert.notEqual(callbackStart, -1, "auth-state listener should exist");
  const callbackEnd = html.indexOf("\n);", callbackStart);
  assert.notEqual(callbackEnd, -1, "auth-state listener should close");
  const callback = html.slice(callbackStart, callbackEnd);
  assert.doesNotMatch(callback.replace(/\/\/.*$/gm, ""), /\bawait\b/);
  assert.match(callback, /setTimeout\(\(\) => \{ loadDashboard\(\); \}, 0\)/);
});
