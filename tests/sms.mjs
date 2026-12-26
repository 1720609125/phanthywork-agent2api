// 手机号验证码登录端到端：真实 wasm + 本地 mock 官网（Next.js Server Action / OAuth / 换票）。
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { spawn, execFileSync } from "node:child_process";

const WASM = process.argv[2] || "target/wasm32-unknown-unknown/release/agent2api_wasm_phanthy.wasm";
const PORT = 18900;
const MOCK_ORIGIN = "https://code.phanthy.com";

const mock = spawn(process.execPath, ["tests/sms-mock.mjs", String(PORT)], { stdio: ["ignore", "pipe", "inherit"] });
await new Promise((resolve) => mock.stdout.on("data", (chunk) => String(chunk).includes("sms mock ready") && resolve()));

function curl({ method, url, headers, body }) {
  const target = url.startsWith(MOCK_ORIGIN)
    ? `http://127.0.0.1:${PORT}${url.slice(MOCK_ORIGIN.length)}`
    : url;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "a2a-sms-http-"));
  const headerFile = path.join(dir, "h.txt");
  const bodyFile = path.join(dir, "b.bin");
  const inputFile = path.join(dir, "in.bin");
  if (body) fs.writeFileSync(inputFile, Buffer.from(body, "base64"));
  const args = ["-sS", "-D", headerFile, "-o", bodyFile, "-X", method, "--max-time", "25", "-H", "Expect:", target];
  for (const [name, value] of Object.entries(headers || {})) args.push("-H", `${name}: ${value}`);
  if (body) args.push("--data-binary", `@${inputFile}`);
  execFileSync("curl.exe", args, { stdio: ["ignore", "ignore", "pipe"] });
  const rawHeaders = fs.readFileSync(headerFile, "utf8").split(/\r?\n/).filter(Boolean);
  const status = Number((rawHeaders[0].match(/\s(\d{3})\s/) || [])[1] || 0);
  const headersOut = {};
  const headersRaw = [];
  for (const line of rawHeaders.slice(1)) {
    const index = line.indexOf(":");
    if (index > 0) {
      const name = line.slice(0, index).trim().toLowerCase();
      const value = line.slice(index + 1).trim();
      headersOut[name] = value;
      headersRaw.push([name, value]);
    }
  }
  const data = fs.readFileSync(bodyFile);
  fs.rmSync(dir, { recursive: true, force: true });
  return { status, headers: headersOut, headers_raw: headersRaw, data };
}

class Host {
  constructor(account) {
    this.state = { account, kv: {}, next: 1, handles: new Map() };
    this.requests = [];
    this.memory = null;
    this.instance = null;
    const imports = {
      agent2api: {
        call: (ptr, len) => {
          const request = JSON.parse(this.read(ptr, len));
          this.requests.push(request);
          const reply = this.dispatch(request);
          const bytes = Buffer.from(JSON.stringify(reply));
          const out = this.instance.exports.a2a_alloc(bytes.length);
          new Uint8Array(this.memory.buffer, out, bytes.length).set(bytes);
          this.reply = { ptr: out, len: bytes.length };
          return bytes.length;
        },
        read: (ptr, cap) => {
          const bytes = new Uint8Array(this.memory.buffer, this.reply.ptr, this.reply.len);
          new Uint8Array(this.memory.buffer, ptr, Math.min(cap, bytes.length)).set(bytes);
          return bytes.length;
        },
      },
    };
    this.instance = new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(WASM)), imports);
    this.memory = this.instance.exports.memory;
  }

  read(ptr, len) {
    return Buffer.from(new Uint8Array(this.memory.buffer, ptr, len)).toString("utf8");
  }

  dispatch({ method, params }) {
    switch (method) {
      case "clock.now": return { result: Date.now() };
      case "random.bytes": return { result: crypto.randomBytes(params.length).toString("base64") };
      case "runtime.platform": return { result: "win" };
      case "runtime.architecture": return { result: "x86_64" };
      case "lock.acquire": return { result: "lock" };
      case "lock.release": return { result: true };
      case "state.get": {
        const key = `${params.scope}:${params.conversation || params.session || ""}:${params.key}`;
        const entry = this.state.kv[key];
        return {
          result: {
            revision: entry?.revision ?? 0,
            schema: params.schema,
            value: entry?.value ?? null,
            compatible: !entry || entry.schema === params.schema,
          },
        };
      }
      case "state.compare_exchange": {
        const key = `${params.scope}:${params.conversation || params.session || ""}:${params.key}`;
        const current = this.state.kv[key] ?? { revision: 0, value: null };
        if (current.revision !== params.revision) return { result: { updated: false } };
        this.state.kv[key] = { revision: current.revision + 1, schema: params.schema, value: params.value };
        return { result: { updated: true } };
      }
      case "account.get": return this.state.account ? { result: this.state.account } : { error: { message: "no account" } };
      case "account.update":
        this.state.account = { secret: params.secret, public: params.public };
        return { result: { updated: true } };
      case "http.open": {
        const response = curl(params);
        const id = String(this.state.next++);
        this.state.handles.set(id, { data: response.data, served: false });
        return { result: { id, status: response.status, headers: response.headers, headers_raw: response.headers_raw } };
      }
      case "http.read": {
        const entry = this.state.handles.get(String(params.id));
        if (!entry || entry.served) {
          this.state.handles.delete(String(params.id));
          return { result: { done: true } };
        }
        entry.served = true;
        return { result: { data: entry.data.toString("base64"), done: false } };
      }
      case "http.close": return { result: true };
      default: return { result: null };
    }
  }

  call(method, params = {}) {
    const payload = Buffer.from(JSON.stringify({ method, params }));
    const ptr = this.instance.exports.a2a_alloc(payload.length);
    new Uint8Array(this.memory.buffer, ptr, payload.length).set(payload);
    const packed = this.instance.exports.a2a_call(ptr, payload.length);
    const length = Number(packed >> 32n);
    const outPtr = Number(packed & 0xffffffffn);
    return JSON.parse(this.read(outPtr, length));
  }
}

let failures = 0;
const check = (name, ok, detail = "") => {
  if (ok) console.log(`  ok  ${name}`);
  else { failures += 1; console.log(`  FAIL ${name} ${detail}`); }
};

try {
  const host = new Host(null);
  const flow = "sms_" + "a".repeat(48);
  const sms = (action, payload = {}) => host.call("admin.action", {
    action,
    flow,
    payload: {
      methodIndex: 2,
      countryCode: "86",
      phone: "13800138000",
      code: "",
      ticket: null,
      captcha: null,
      ...payload,
    },
  });

  console.log("== auth.methods 含手机号验证码登录");
  {
    const methods = host.call("admin.action", { action: "auth.methods", payload: { locale: "zh-CN" } }).result?.methods || [];
    check("三种登录方式", methods.length === 3, String(methods.length));
    const smsMethod = methods[2];
    check("第三条为 sms 类型", smsMethod?.type === "sms", JSON.stringify(smsMethod));
    check("methodIndex=2", smsMethod?.methodIndex === 2);
    check("仅中国大陆 +86", smsMethod?.sms?.countryCodes?.length === 1 && smsMethod.sms.countryCodes[0].value === "86");
    check("11 位手机号 + 6 位验证码", smsMethod?.sms?.phoneMinLength === 11 && smsMethod?.sms?.phoneMaxLength === 11 && smsMethod?.sms?.codeMinLength === 6 && smsMethod?.sms?.codeMaxLength === 6);
    check("未声明初始滑块", !smsMethod?.sms?.challenge);
  }

  console.log("== 手机号登录：外部挑战 → 第二次获取 → 错误验证码 → 正确验证码");
  let ticketAfterSent = "";
  {
    const first = sms("login.sms.send");
    check("首次发送返回 captcha", first.result?.status === "captcha", JSON.stringify(first));
    check("external 挑战指向官方登录页", first.result?.challenge?.type === "external" && first.result.challenge.url === "https://code.phanthy.com/login", JSON.stringify(first.result?.challenge));
    const ticket1 = first.result?.ticket?.id || "";
    check("挑战票据存在", typeof ticket1 === "string" && ticket1.length > 0);

    const second = sms("login.sms.send", { ticket: { id: ticket1 } });
    check("用户完成官方页验证后第二次获取返回 sent", second.result?.status === "sent", JSON.stringify(second));
    check("重发 60 秒 / 有效期 300 秒", second.result?.retryAfterSeconds === 60 && second.result?.expiresAfterSeconds === 300, JSON.stringify(second.result));
    const ticket2 = second.result?.ticket?.id || "";
    check("sent 票据更新", ticket2.length > 0 && ticket2 !== ticket1);
    ticketAfterSent = ticket2;

    const shortCode = sms("login.sms.verify", { ticket: { id: ticket2 }, code: "123" });
    check("非 6 位验证码被拒绝", Boolean(shortCode.error?.message?.includes("6 位")), JSON.stringify(shortCode.error));

    const wrong = sms("login.sms.verify", { ticket: { id: ticket2 }, code: "000000" });
    check("官网错误验证码返回明确错误", Boolean(wrong.error?.message?.includes("验证码无效或已过期")), JSON.stringify(wrong));
    const stateAfterWrong = host.state.kv["login::phanthy.sms"]?.value;
    check("错误后恢复 await_code 并累计次数", stateAfterWrong?.phase === "await_code" && stateAfterWrong?.attempts === 1, JSON.stringify(stateAfterWrong));

    const good = sms("login.sms.verify", { ticket: { id: ticket2 }, code: "123456" });
    check("正确验证码自动完成登录", Boolean(good.result?.identity), JSON.stringify(good));
    check("账号标识来自官网资料", good.result?.identity === "phanthy-acct-sms-1", JSON.stringify(good.result?.identity));
    check("名称来自资料", good.result?.public?.name === "短信用户", JSON.stringify(good.result?.public));
    check("拿到 OAuth refresh_token", good.result?.secret?.refreshToken === "refresh-sms", JSON.stringify(good.result?.secret));
    check("拿到 OAuth access_token", good.result?.secret?.accessToken === "access-sms");
    check("账号资料写入 accountId/email", good.result?.secret?.accountId === "acct-sms-1" && good.result?.secret?.email === "sms@example.com");
    check("baseUrl 固定官方域名", good.result?.secret?.baseUrl === "https://code.phanthy.com");
    check("默认客户端画像为 macos-arm64", good.result?.secret?.device?.platform === "darwin" && good.result?.secret?.device?.arch === "arm64", JSON.stringify(good.result?.secret?.device));
    check("登录成功后清理短信状态", host.state.kv["login::phanthy.sms"]?.value === null, JSON.stringify(host.state.kv["login::phanthy.sms"]));

    const reused = sms("login.sms.verify", { ticket: { id: ticket2 }, code: "123456" });
    check("旧票据不能再次验证", Boolean(reused.error?.message?.includes("验证码未发送")), JSON.stringify(reused.error));
  }

  console.log("== 重新发送/切换流程");
  {
    const first = sms("login.sms.send");
    const ticket1 = first.result?.ticket?.id;
    const sent = sms("login.sms.send", { ticket: { id: ticket1 } });
    const ticketA = sent.result?.ticket?.id;
    const resend = sms("login.sms.send", { ticket: { id: ticketA } });
    check("等待验证码阶段再次获取回到外部挑战", resend.result?.status === "captcha" && resend.result?.challenge?.type === "external", JSON.stringify(resend));
    const sentAgain = sms("login.sms.send", { ticket: resend.result?.ticket });
    check("再次完成外部挑战后恢复 sent", sentAgain.result?.status === "sent", JSON.stringify(sentAgain));

    const badPhone = sms("login.sms.send", { phone: "12345", ticket: null });
    check("非法手机号在前置校验拒绝", Boolean(badPhone.error?.message?.includes("11 位")), JSON.stringify(badPhone.error));
  }

  console.log("== mock 上游校验");
  {
    const stats = await (await fetch(`http://127.0.0.1:${PORT}/__stats`)).json();
    for (const failure of stats.failures) check(`mock: ${failure}`, false);
    check("两次 verify 各打开一次官网登录页", stats.loginPage === 2, JSON.stringify(stats));
    check("两次 phoneLoginAction 提交", stats.actionPosts === 2, JSON.stringify(stats));
    check("一次官网验证码错误", stats.actionErrors === 1, JSON.stringify(stats));
    check("OAuth 授权一次且跟随相对跳转", stats.oauthAuthorize === 1 && stats.oauthContinue === 1, JSON.stringify(stats));
    check("OAuth 换票一次", stats.token === 1, JSON.stringify(stats));
    check("拉取账号资料一次", stats.profile === 1, JSON.stringify(stats));
    check("mock 无失败校验", stats.failures.length === 0, JSON.stringify(stats.failures));
  }
} finally {
  mock.kill();
}

console.log(failures === 0 ? "\nALL PASS" : `\n${failures} FAILED`);
process.exit(failures === 0 ? 0 : 1);