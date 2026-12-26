// 本地 mock：模拟 Phanthy 官网手机号登录（Next.js Server Action）+ OAuth 授权码 + 换票。
import http from "node:http";
import crypto from "node:crypto";

const port = Number(process.argv[2] || 8900);
const ACTION_ID = "7042f800e61a9b3e4a05db4507c7d83063d9a12800";
const ACTION_KEY = "k_test_action_key";
const SESSION_COOKIE = "web-session-abc";

const stats = {
  loginPage: 0,
  actionPosts: 0,
  actionErrors: 0,
  oauthAuthorize: 0,
  oauthContinue: 0,
  token: 0,
  profile: 0,
  fields: [],
  failures: [],
};
let lastChallenge = "";
let lastState = "";

const HTML = `<!doctype html><html><body>
<main class="auth">
<section><form class="form" encType="multipart/form-data" method="POST">
<input type="hidden" name="$ACTION_REF_4"/>
<input type="hidden" name="$ACTION_4:0" value="{&quot;id&quot;:&quot;employee0000000000000000000000000000000000000&quot;,&quot;bound&quot;:&quot;$@1&quot;}"/>
<input type="hidden" name="$ACTION_4:1" value="[&quot;$undefined&quot;]"/>
<input type="hidden" name="$ACTION_KEY" value="k_employee"/>
<input type="hidden" name="next" value="/account"/>
<input type="password" name="password"/><input type="text" name="emailLocalPart"/>
<button type="submit">登录</button></form></section>
<section><form class="form" encType="multipart/form-data" method="POST">
<input type="hidden" name="$ACTION_REF_5"/>
<input type="hidden" name="$ACTION_5:0" value="{&quot;id&quot;:&quot;register0000000000000000000000000000000000000&quot;,&quot;bound&quot;:&quot;$@1&quot;}"/>
<input type="hidden" name="$ACTION_5:1" value="[&quot;$undefined&quot;]"/>
<input type="hidden" name="$ACTION_KEY" value="k_register"/>
<input type="hidden" name="next" value="/account"/>
<input type="tel" name="phone"/><input type="text" name="code"/><input type="text" name="inviteCode"/>
<button type="submit">创建账户</button></form></section>
<section><form class="form" action="" encType="multipart/form-data" method="POST">
<input type="hidden" name="$ACTION_REF_3"/>
<input type="hidden" name="$ACTION_3:0" value="{&quot;id&quot;:&quot;${ACTION_ID}&quot;,&quot;bound&quot;:&quot;$@1&quot;}"/>
<input type="hidden" name="$ACTION_3:1" value="[&quot;$undefined&quot;]"/>
<input type="hidden" name="$ACTION_KEY" value="${ACTION_KEY}"/>
<input type="hidden" name="next" value="/account"/>
<div class="field"><span>+86</span><input type="tel" name="phone" value=""/></div>
<button class="button secondary" formNoValidate="" type="submit">发送验证码</button>
<div class="field"><input inputMode="numeric" maxLength="6" name="code"/></div>
<button class="button" type="submit">登录</button>
</form></section>
</main></body></html>`;

function fail(message) {
  stats.failures.push(message);
}

function readBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => resolve(Buffer.concat(chunks)));
  });
}

function parseMultipart(body, contentType) {
  const match = String(contentType || "").match(/boundary=(?:"([^"]+)"|([^;]+))/i);
  if (!match) return null;
  const boundary = `--${(match[1] || match[2]).trim()}`;
  const fields = {};
  for (const part of body.split(boundary)) {
    const trimmed = part.replace(/^\r\n/, "");
    if (!trimmed || trimmed.startsWith("--")) continue;
    const index = trimmed.indexOf("\r\n\r\n");
    if (index < 0) continue;
    const head = trimmed.slice(0, index);
    const value = trimmed.slice(index + 4).replace(/\r\n$/, "");
    const name = head.match(/name="([^"]+)"/);
    if (name) fields[name[1]] = value;
  }
  return fields;
}

function json(res, status, body, headers = {}) {
  const text = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(text),
    ...headers,
  });
  res.end(text);
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://127.0.0.1:${port}`);
  const cookie = String(req.headers.cookie || "");

  if (url.pathname === "/login" && req.method === "GET") {
    stats.loginPage += 1;
    res.writeHead(200, {
      "content-type": "text/html; charset=utf-8",
      "set-cookie": [
        "phanthy_vid=vid-123; Path=/; HttpOnly; Secure; SameSite=Lax",
        "phanthy_vsid=vsid-123; Path=/; HttpOnly; Secure; SameSite=Lax",
      ],
    });
    res.end(HTML);
    return;
  }

  if (url.pathname === "/login" && req.method === "POST") {
    stats.actionPosts += 1;
    const raw = await readBody(req);
    const fields = parseMultipart(raw.toString("utf8"), req.headers["content-type"]);
    if (!fields) {
      fail("POST /login 不是合法 multipart 表单");
      json(res, 400, { error: "bad multipart" });
      return;
    }
    if (stats.fields.length === 0) stats.fields = Object.keys(fields).sort();
    const checks = [
      [req.headers["next-action"] === ACTION_ID, `next-action 不正确：${req.headers["next-action"]}`],
      [cookie.includes("phanthy_vid=vid-123"), `POST /login 缺少 phanthy_vid Cookie：${cookie}`],
      [cookie.includes("phanthy_vsid=vsid-123"), `POST /login 缺少 phanthy_vsid Cookie：${cookie}`],
      [fields["_1_$ACTION_REF_3"] === "", "$ACTION_REF_3 字段不正确"],
      [String(fields["_1_$ACTION_3:0"] || "").includes(ACTION_ID), "$ACTION_3:0 字段不正确"],
      [fields["_1_$ACTION_3:1"] === '["$undefined"]', "$ACTION_3:1 字段不正确"],
      [fields["_1_$ACTION_KEY"] === ACTION_KEY, "$ACTION_KEY 字段不正确"],
      [fields["_1_next"] === "/account", "next 字段不正确"],
      [fields["_1_phone"] === "13800138000", `phone 字段不正确：${fields["_1_phone"]}`],
      [/^\d{6}$/.test(fields["_1_code"] || ""), `code 字段不正确：${fields["_1_code"]}`],
      [fields["0"] === '["$undefined","$K1"]', `0 字段不正确：${fields["0"]}`],
    ];
    for (const [ok, message] of checks) {
      if (!ok) fail(message);
    }
    if (fields["_1_code"] !== "123456") {
      stats.actionErrors += 1;
      const body = `0:{"a":"$@1","f":"","b":"test"}\n1:{"error":"验证码无效或已过期。"}`;
      res.writeHead(200, {
        "content-type": "text/x-component; charset=utf-8",
        "content-length": Buffer.byteLength(body),
      });
      res.end(body);
      return;
    }
    res.writeHead(303, {
      location: "/account",
      "x-action-redirect": "/account;push",
      "set-cookie": [
        `phanthy_session=${SESSION_COOKIE}; Path=/; HttpOnly; Secure; SameSite=Lax`,
        "phanthy_attr_known=attr-123; Path=/; Secure",
      ],
    });
    res.end();
    return;
  }

  if (url.pathname === "/oauth/authorize" && req.method === "GET") {
    stats.oauthAuthorize += 1;
    if (!cookie.includes(`phanthy_session=${SESSION_COOKIE}`)) fail(`/oauth/authorize 缺少登录会话 Cookie：${cookie}`);
    if (url.searchParams.get("code") !== "true") fail("/oauth/authorize 缺少 code=true");
    if (url.searchParams.get("client_id") !== "phanthy-code-cli") fail("/oauth/authorize client_id 不正确");
    if (url.searchParams.get("code_challenge_method") !== "S256") fail("/oauth/authorize 缺少 PKCE");
    lastChallenge = url.searchParams.get("code_challenge") || "";
    lastState = url.searchParams.get("state") || "";
    if (!lastChallenge || !lastState) fail("/oauth/authorize 缺少 code_challenge 或 state");
    res.writeHead(302, { location: "/oauth/authorize/continue?step=1" });
    res.end();
    return;
  }

  if (url.pathname === "/oauth/authorize/continue" && req.method === "GET") {
    stats.oauthContinue += 1;
    if (!cookie.includes(`phanthy_session=${SESSION_COOKIE}`)) fail("/oauth/authorize/continue 缺少登录会话 Cookie");
    const location = `https://code.phanthy.com/oauth/code/success?code=oauth-code-xyz&state=${encodeURIComponent(lastState)}`;
    res.writeHead(302, { location });
    res.end();
    return;
  }

  if (url.pathname === "/oauth/token" && req.method === "POST") {
    stats.token += 1;
    const form = new URLSearchParams((await readBody(req)).toString("utf8"));
    if (form.get("grant_type") !== "authorization_code") fail("token grant_type 不正确");
    if (form.get("code") !== "oauth-code-xyz") fail(`token code 不正确：${form.get("code")}`);
    if (form.get("client_id") !== "phanthy-code-cli") fail("token client_id 不正确");
    if (form.get("redirect_uri") !== "https://code.phanthy.com/oauth/code/success") fail("token redirect_uri 不正确");
    const verifier = form.get("code_verifier") || "";
    const computed = crypto.createHash("sha256").update(verifier).digest("base64url");
    if (!verifier || !lastChallenge || computed !== lastChallenge) {
      fail("PKCE code_verifier 与 code_challenge 不匹配");
      json(res, 400, { error: "invalid_grant", error_description: "PKCE mismatch" });
      return;
    }
    json(res, 200, {
      access_token: "access-sms",
      refresh_token: "refresh-sms",
      token_type: "Bearer",
      expires_in: 1800,
    });
    return;
  }

  if (url.pathname === "/api/oauth/profile" && req.method === "GET") {
    stats.profile += 1;
    if (req.headers.authorization !== "Bearer access-sms") fail(`profile Authorization 不正确：${req.headers.authorization}`);
    json(res, 200, {
      account: { uuid: "acct-sms-1", email: "sms@example.com", name: "短信用户" },
      organization: { name: "短信组织" },
    });
    return;
  }

  if (url.pathname === "/__stats") {
    json(res, 200, stats);
    return;
  }

  json(res, 404, { error: `not found: ${req.method} ${url.pathname}` });
});

server.listen(port, "127.0.0.1", () => {
  console.log(`sms mock ready on ${port}`);
});