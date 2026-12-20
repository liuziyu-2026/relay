/**
 * SecureVPN 免费出口转发器（Netlify 版）· mhr-cfw 协议，与 gproxy-relay 兼容
 * ================================================================
 * 部署到 Netlify（免费、无需信用卡、个人使用≈无限量）：
 *   1. netlify.com 用邮箱或 GitHub 注册
 *   2. Add new site → Import an existing project / 或拖一个空文件夹进去
 *   3. 新建文件 netlify/functions/relay.mjs，粘贴本文件内容 → Deploy
 *   4. 记下网址 https://xxxx.netlify.app/.netlify/functions/relay
 *
 * 运行在 AWS 上，出门是独立 IP 池（不是 Cloudflare 的）✅
 *
 * 协议：POST JSON { u:目标URL, m:方法, h:请求头, b:base64请求体, r:是否跟随跳转 }
 *       返回 JSON { s:状态码, h:响应头, sc:Set-Cookie 数组, b:base64响应体 }
 * 鉴权：请求头 x-upstream-auth（或 x-relay-key）= AUTH_KEY
 */

const AUTH_KEY = "gproxy-2026-google-safe"; // 部署前可改成你自己的密钥
const TIMEOUT_MS = 25000;

export const handler = async (event) => {
  try {
    const method = event.httpMethod || "GET";
    const h = event.headers || {};

    if (method === "GET") {
      return json({ e: "Relay is Active.", ts: Date.now() });
    }
    if (method !== "POST") return json({ e: "Method not allowed." }, 405);

    const key = (h["x-upstream-auth"] || h["x-relay-key"] || "") + "";
    if (AUTH_KEY !== "_OPEN_RELAY_" && key !== AUTH_KEY) return json({ e: "unauthorized" }, 401);
    if (h["x-relay-hop"] === "1") return json({ e: "loop detected" }, 508);

    let raw = event.body || "";
    if (event.isBase64Encoded) raw = Buffer.from(raw, "base64").toString("utf8");
    const body = JSON.parse(raw);
    if (!body || !body.u) return json({ e: "missing url" }, 400);

    const target = new URL(String(body.u));
    if (target.protocol !== "https:" && target.protocol !== "http:") return json({ e: "bad protocol" }, 400);

    const headers = new Headers();
    if (body.h && typeof body.h === "object") {
      for (const [k, v] of Object.entries(body.h)) {
        try { headers.set(k, String(v)); } catch (e) { /* 跳过非法头 */ }
      }
    }
    headers.set("x-relay-hop", "1");

    const opts = {
      method: String(body.m || "GET").toUpperCase(),
      headers,
      redirect: body.r === false ? "manual" : "follow",
    };
    if (body.b) opts.body = Buffer.from(String(body.b), "base64");

    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), TIMEOUT_MS);
    opts.signal = ctrl.signal;

    let resp;
    try {
      resp = await fetch(target.toString(), opts);
    } finally {
      clearTimeout(timer);
    }

    const buf = Buffer.from(await resp.arrayBuffer());
    const outHeaders = {};
    resp.headers.forEach((v, k) => {
      if (k.toLowerCase() === "set-cookie") return; // set-cookie 走 sc 数组，避免合并丢失
      outHeaders[k] = v;
    });
    // 多条 Set-Cookie 必须原样分条带回（验证通过 Cookie 全靠它）
    let sc = [];
    if (typeof resp.headers.getSetCookie === "function") sc = resp.headers.getSetCookie();
    else { const c = resp.headers.get("set-cookie"); if (c) sc = [c]; }

    return json({ s: resp.status, h: outHeaders, sc, b: buf.toString("base64") });
  } catch (err) {
    return json({ e: String((err && err.message) || err) }, 500);
  }
};

function json(obj, status = 200) {
  return {
    statusCode: status,
    headers: { "content-type": "application/json" },
    body: JSON.stringify(obj),
  };
}
