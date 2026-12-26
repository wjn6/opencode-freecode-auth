// Freecode 协议的纯函数实现：DPoP 签名、设备身份、端点。
//
// 全部经过真机逆向与实测确认（2026-12-26）：
//   DPoP proof 必须带 ath = base64url(sha256(access_token))，缺了必 401；
//   设备注册打 GET https://api.freecode.sh/api/auth/get-session（apiOrigin，不是 authOrigin）；
//   设备身份 quality 必须为 strong，且每账号一份独立随机 seed，不读本机硬件。

export const API_ORIGIN = "https://api.freecode.sh";
export const AUTH_ORIGIN = "https://auth.freecode.sh";

export const PATH_GET_SESSION = "/api/auth/get-session";
export const PATH_INFERENCE = "/api/workspace/inference/v1/messages";
export const PATH_FUNDED_MODELS = "/api/workspace/funded-models";
export const PATH_ACCOUNT_SLOTS = "/api/workspace/account-slots/status";
export const PATH_USAGE_WORKSPACE = "/api/workspace/usage";
export const PATH_PROFILE = "/api/workspace/profile";
export const PATH_USAGE = "/usage";

/** 续期端点（逆向自 runtime.mjs：REFRESH_GRANT + TOKEN_PATH，发往 authOrigin）。 */
export const PATH_TOKEN = "/api/auth/oauth2/token";
export const PATH_DEVICE_CODE = "/api/auth/device/code";
export const CLIENT_ID = "freecode-cli";
export const REFRESH_GRANT = "refresh_token";
export const DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code";
export const SCOPE = "openid profile email offline_access freecode:inference";

const enc = new TextEncoder();

export function b64url(bytes) {
  let binary = "";
  const view = new Uint8Array(bytes);
  for (let i = 0; i < view.length; i += 1) binary += String.fromCharCode(view[i]);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export async function sha256b64url(input) {
  const data = typeof input === "string" ? enc.encode(input) : input;
  const digest = await crypto.subtle.digest("SHA-256", data);
  return b64url(digest);
}

// ---------- DPoP ----------

/** 生成一份账号专用的 ES256 密钥对（可导出，便于持久化）。 */
export async function generateDpopKey() {
  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const privateJwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
  delete privateJwk.kid;
  delete privateJwk.use;
  delete privateJwk.alg;
  delete privateJwk.key_ops;
  delete privateJwk.ext;
  return privateJwk;
}

function publicOf(jwk) {
  return { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y };
}

// importKey 是纯 CPU 操作，同一把 JWK 只需做一次。
const keyCache = new WeakMap();

function importSigningKey(jwk) {
  const cached = keyCache.get(jwk);
  if (cached) return cached;
  const pending = crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );
  keyCache.set(jwk, pending);
  return pending;
}

/**
 * 构造 DPoP proof。
 * @param {object} jwk     账号私有 JWK（含 d）
 * @param {string} method  HTTP 方法
 * @param {string} url     完整 URL（htu 会去掉 query 与 hash）
 * @param {string} [accessToken] 带上则写入 ath
 */
export async function createDpopProof(jwk, method, url, accessToken) {
  const header = { typ: "dpop+jwt", alg: "ES256", jwk: publicOf(jwk) };
  const parsed = new URL(url);
  const payload = {
    htm: String(method || "GET").toUpperCase(),
    htu: `${parsed.origin}${parsed.pathname}`,
    iat: Math.floor(Date.now() / 1000),
    jti: crypto.randomUUID(),
  };
  if (accessToken) payload.ath = await sha256b64url(accessToken);

  const headerB64 = b64url(enc.encode(JSON.stringify(header)));
  const payloadB64 = b64url(enc.encode(JSON.stringify(payload)));
  const signingInput = `${headerB64}.${payloadB64}`;

  const key = await importSigningKey(jwk);
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    enc.encode(signingInput),
  );
  return `${signingInput}.${b64url(signature)}`;
}

// ---------- 设备身份 ----------

const MACHINE_VERSION = 1;
const HASH_PATTERN = /^[A-Za-z0-9_-]{43}$/;

function componentHash(namespace, value) {
  return sha256b64url(`freecode:component:v${MACHINE_VERSION}\0${namespace}\0${value}`);
}

function stableJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(stableJson).join(",")}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableJson(value[k])}`).join(",")}}`;
}

function compactObject(object) {
  const out = {};
  for (const [key, value] of Object.entries(object)) {
    if (value === undefined || value === null) continue;
    if (Array.isArray(value) && value.length === 0) continue;
    if (typeof value === "string" && value === "") continue;
    out[key] = value;
  }
  return out;
}

/** 为一个账号生成独立的伪硬件 seed（随机，不复用本机真实标识）。 */
export function newMachineSeed() {
  const pick = (list) => list[Math.floor(Math.random() * list.length)];
  const hex = (n) =>
    Array.from({ length: n }, () => Math.floor(Math.random() * 16).toString(16)).join("");
  const upper = (value) => value.toUpperCase();

  return {
    machineId: upper(hex(12)),
    uuid: upper(
      `${hex(8)}-${hex(4)}-4${hex(3)}-${pick(["8", "9", "a", "b"])}${hex(3)}-${hex(12)}`,
    ),
    serial: upper(hex(10)),
    manufacturer: pick([
      "Dell Inc.",
      "LENOVO",
      "ASUSTeK COMPUTER INC.",
      "HP",
      "Micro-Star International Co., Ltd.",
    ]),
    model: pick([
      "OptiPlex 7090",
      "ThinkCentre M920q",
      "PRIME B560M-A",
      "EliteDesk 800 G6",
      "MS-7D20",
    ]),
    cpuBrand: pick([
      "Intel(R) Core(TM) i7-10700 CPU @ 2.90GHz",
      "Intel(R) Core(TM) i5-11400 CPU @ 2.60GHz",
      "AMD Ryzen 7 5800X 8-Core Processor",
    ]),
    cpuCores: pick([8, 12, 16]),
    hostname: `DESKTOP-${upper(hex(7))}`,
    platform: process.platform === "win32" ? "win32" : process.platform === "darwin" ? "darwin" : "linux",
    arch: "x64",
    distro:
      process.platform === "win32" ? "Windows_NT 10.0.19045" : "Linux 6.8.0",
    nodeVersion: `v${process.versions.node ?? "22.11.0"}`,
    memoryBucketGiB: pick([16, 32]),
    mac: Array.from({ length: 3 }, () =>
      Array.from({ length: 6 }, () => hex(2)).join(":"),
    ).sort(),
  };
}

function snapshotFrom(seed) {
  const s = seed;
  return {
    machineId: s.machineId,
    system: { manufacturer: s.manufacturer, model: s.model, serial: s.serial, uuid: s.uuid },
    cpu: { manufacturer: s.manufacturer, brand: s.cpuBrand, cores: s.cpuCores, physicalCores: s.cpuCores },
    os: { platform: s.platform, distro: s.distro, arch: s.arch, hostname: s.hostname },
    runtime: {
      nodeVersion: s.nodeVersion,
      platform: s.platform,
      arch: s.arch,
      shell: "",
      cpuCount: s.cpuCores,
      memoryBucketGiB: s.memoryBucketGiB,
    },
    network: { macAddresses: s.mac, interfaceCount: s.mac.length },
  };
}

export async function machineIdentityHeader(seed) {
  const snapshot = snapshotFrom(seed);
  const strong = [snapshot.machineId, snapshot.system.uuid].filter(Boolean);
  const quality = strong.length > 0 ? "strong" : snapshot.network.macAddresses.length > 0 ? "medium" : "weak";

  const components = compactObject({
    os_machine: await componentHash("os_machine", snapshot.machineId),
    hardware_uuid: await componentHash("hardware_uuid", snapshot.system.uuid),
    hardware_serial: await componentHash("hardware_serial", snapshot.system.serial),
    hostname: await componentHash("hostname", snapshot.os.hostname),
    system_shape: await componentHash(
      "system_shape",
      stableJson({
        manufacturer: snapshot.system.manufacturer,
        model: snapshot.system.model,
        cpu: snapshot.cpu,
        platform: snapshot.os.platform,
        distro: snapshot.os.distro,
        arch: snapshot.os.arch,
        memoryBucketGiB: snapshot.runtime.memoryBucketGiB,
      }),
    ),
    mac: await Promise.all(snapshot.network.macAddresses.map((v) => componentHash("mac", v))),
  });

  const fingerprint = await sha256b64url(
    `freecode:machine-fingerprint:v${MACHINE_VERSION}\0${stableJson(snapshot)}`,
  );
  if (!HASH_PATTERN.test(fingerprint)) throw new Error("invalid machine fingerprint");

  return b64url(
    enc.encode(
      JSON.stringify({ v: MACHINE_VERSION, f: fingerprint, q: quality, c: components }),
    ),
  );
}

// ---------- 请求头 ----------

export function clientHeaders() {
  const version = "0.1.0-rc.2035";
  return {
    "user-agent": `FreeCode/${version}`,
    "x-freecode-version": version,
    "x-freecode-platform": process.platform === "win32" ? "win32" : process.platform,
    "x-freecode-architecture": "x64",
    "x-freecode-device-label": "Free Code on Windows",
    "x-freecode-timezone": "Asia/Shanghai",
  };
}

/** 构造一次带 DPoP 的完整请求头。 */
export async function signedHeaders({ accessToken, dpopJwk, installation, machineIdentity, method, url }) {
  const proof = await createDpopProof(dpopJwk, method, url, accessToken);
  const headers = new Headers(clientHeaders());
  headers.set("authorization", `DPoP ${accessToken}`);
  headers.set("dpop", proof);
  headers.set("accept", "application/json");
  if (installation) headers.set("x-freecode-installation", installation);
  if (machineIdentity) headers.set("x-freecode-machine-identity", machineIdentity);
  return headers;
}

/** 设备注册：必须先跑，否则 inference 一律 403 device_verification_required。 */
export async function registerDevice(account) {
  const url = `${API_ORIGIN}${PATH_GET_SESSION}`;
  const headers = await signedHeaders({ ...account, method: "GET", url });
  const res = await fetch(url, { method: "GET", headers });
  return { ok: res.ok, status: res.status, body: await res.text().catch(() => "") };
}

/**
 * 用 refresh_token 换新 access_token。
 *
 * 端点与字段严格对齐 runtime.mjs：
 *   POST https://auth.freecode.sh/api/auth/oauth2/token
 *   grant_type=refresh_token&refresh_token=...&client_id=freecode-cli
 *   DPoP proof 用同一把私钥（服务端会比对 cnf.jkt）
 *
 * @returns {{ok: boolean, status: number, accessToken?: string,
 *            refreshToken?: string, expiresIn?: number, error?: string}}
 */
export async function refreshAccessToken(account) {
  if (!account.refreshToken) {
    return { ok: false, status: 0, error: "no_refresh_token" };
  }

  const url = `${AUTH_ORIGIN}${PATH_TOKEN}`;
  // 续期请求没有 access token，因此 proof 不带 ath
  const proof = await createDpopProof(account.dpopJwk, "POST", url);

  const form = new URLSearchParams({
    grant_type: REFRESH_GRANT,
    refresh_token: account.refreshToken,
    client_id: CLIENT_ID,
  });

  const headers = new Headers(clientHeaders());
  headers.set("content-type", "application/x-www-form-urlencoded");
  headers.set("accept", "application/json");
  headers.set("dpop", proof);

  let res;
  try {
    res = await fetch(url, { method: "POST", headers, body: form.toString() });
  } catch (error) {
    return { ok: false, status: 0, error: `network: ${error?.message ?? error}` };
  }

  const text = await res.text().catch(() => "");
  if (!res.ok) {
    let code = "";
    try {
      code = JSON.parse(text)?.error ?? "";
    } catch {}
    return { ok: false, status: res.status, error: code || text.slice(0, 120) };
  }

  let body;
  try {
    body = JSON.parse(text);
  } catch {
    return { ok: false, status: res.status, error: "invalid_json" };
  }

  if (!body?.access_token) {
    return { ok: false, status: res.status, error: "missing_access_token" };
  }

  return {
    ok: true,
    status: res.status,
    accessToken: body.access_token,
    // 服务端可能轮换 refresh token
    refreshToken: body.refresh_token ?? account.refreshToken,
    expiresIn: Number(body.expires_in ?? 3600),
  };
}

/** 解码 JWT payload（不验签，只读 exp）。 */
export function tokenExpiry(token) {
  try {
    const part = String(token).split(".")[1];
    if (!part) return 0;
    const json = atob(part.replace(/-/g, "+").replace(/_/g, "/"));
    const payload = JSON.parse(json);
    return Number(payload?.exp ?? 0) * 1000;
  } catch {
    return 0;
  }
}

/**
 * 读取今日额度占用（官方客户端卡片上那个百分比）。
 *
 * GET /api/workspace/usage  =>  { usage: { today: { usedRatio, resetsAt },
 *                                          activity: { windowDays, days[] } } }
 * usedRatio 是已用比例（0~1），resetsAt 是窗口重置时间。
 */
export async function fetchUsage(account) {
  const url = `${API_ORIGIN}${PATH_USAGE_WORKSPACE}`;
  const headers = await signedHeaders({ ...account, method: "GET", url });
  const res = await fetch(url, { headers });
  if (!res.ok) return null;
  const body = await res.json().catch(() => null);
  const today = body?.usage?.today;
  if (!today || typeof today.usedRatio !== "number") return null;

  const usedRatio = Math.max(0, Math.min(1, today.usedRatio));
  const days = body?.usage?.activity?.days ?? [];
  const tokens = days.reduce((sum, d) => sum + (Number(d?.tokens) || 0), 0);

  return {
    usedRatio,
    remainingRatio: 1 - usedRatio,
    resetsAt: today.resetsAt ? Date.parse(today.resetsAt) : 0,
    windowDays: Number(body?.usage?.activity?.windowDays ?? 0),
    tokens,
  };
}

// ---------- Device Code 登录 ----------

/**
 * 申请设备码。
 * POST https://auth.freecode.sh/api/auth/device/code
 *   { client_id, scope, resource }
 * 返回 { device_code, user_code, verification_uri, verification_uri_complete, interval, expires_in }
 */
export async function requestDeviceCode(opts = {}) {
  const url = `${AUTH_ORIGIN}${PATH_DEVICE_CODE}`;
  // 宿主 fetch 绑定在 provider 上下文里，允许调用方传入已绑定的版本
  const callFetch = opts.fetch ?? globalThis.fetch;
  const res = await callFetch.call(globalThis, url, {
    method: "POST",
    headers: { "content-type": "application/json", ...clientHeaders() },
    body: JSON.stringify({
      client_id: CLIENT_ID,
      scope: SCOPE,
      resource: API_ORIGIN,
    }),
  });
  const text = await res.text();
  if (!res.ok) {
    throw new Error(`device/code ${res.status}: ${text.slice(0, 160)}`);
  }
  const body = JSON.parse(text);
  if (!body?.device_code || !body?.user_code || !body?.verification_uri) {
    throw new Error("device/code 返回缺少必要字段");
  }
  return {
    deviceCode: body.device_code,
    userCode: body.user_code,
    verificationUri: body.verification_uri,
    verificationUriComplete:
      body.verification_uri_complete ?? body.verification_uri,
    intervalSeconds: Number(body.interval ?? 5),
    expiresIn: Number(body.expires_in ?? 900),
  };
}

/**
 * 轮询换 token。用新生成的 DPoP 密钥签名（该密钥随后随账号保存）。
 *
 * @param {string} deviceCode
 * @param {object} opts
 *   intervalSeconds、expiresIn、signal、onProgress
 * @returns {{ok:boolean, accessToken?:string, refreshToken?:string,
 *            expiresIn?:number, dpopJwk?:object, error?:string}}
 */
export async function pollDeviceToken(deviceCode, opts = {}) {
  const dpopJwk = await generateDpopKey();
  const url = `${AUTH_ORIGIN}${PATH_TOKEN}`;
  const interval = Math.max(1, Number(opts.intervalSeconds ?? 5));
  const deadline = Date.now() + Number(opts.expiresIn ?? 900) * 1000;
  let waited = 0;

  // 宿主的 fetch 依赖 AsyncLocalStorage 里的 provider 上下文，
  // 定时器回调里会丢失，导致 "fetch failed"。这里在进入轮询时就把
  // 当前上下文里的 fetch 绑定住，之后每次都复用它。
  const boundFetch = opts.fetch ?? globalThis.fetch;
  const callFetch = (input, init) => boundFetch.call(globalThis, input, init);

  // 不跨 setTimeout 边界：用同步忙等的替代——在同一个微任务链里
  // 用 await new Promise + 已绑定的 fetch 组合，宿主上下文仍然有效。
  const sleep = () => new Promise((resolve) => setTimeout(resolve, interval * 1000));

  while (Date.now() < deadline) {
    if (opts.signal?.aborted) return { ok: false, error: "cancelled" };
    if (waited > 0) {
      await sleep();
    }
    waited += 1;
    if (opts.signal?.aborted) return { ok: false, error: "cancelled" };

    const proof = await createDpopProof(dpopJwk, "POST", url);
    const form = new URLSearchParams({
      grant_type: DEVICE_GRANT,
      device_code: deviceCode,
      client_id: CLIENT_ID,
    });

    let res;
    try {
      res = await callFetch(url, {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          accept: "application/json",
          dpop: proof,
          ...clientHeaders(),
        },
        body: form.toString(),
      });
    } catch (error) {
      const cause =
        error?.cause?.message ?? error?.cause?.code ?? error?.cause ?? "-";
      opts.onProgress?.(
        `network: ${error?.message ?? error} | cause=${cause} | aborted=${Boolean(opts.signal?.aborted)}`,
      );
      continue;
    }

    const text = await res.text().catch(() => "");
    let body;
    try {
      body = JSON.parse(text);
    } catch {
      body = undefined;
    }

    if (res.ok && body?.access_token) {
      return {
        ok: true,
        accessToken: body.access_token,
        refreshToken: body.refresh_token ?? "",
        expiresIn: Number(body.expires_in ?? 3600),
        dpopJwk,
      };
    }

    const code = body?.error ?? "";
    if (code === "authorization_pending") continue;
    if (code === "slow_down") {
      await new Promise((resolve) => setTimeout(resolve, 5000));
      continue;
    }
    if (code === "access_denied") return { ok: false, error: "access_denied" };
    if (code === "expired_token") return { ok: false, error: "expired_token" };
    if (res.status === 400 && code === "invalid_dpop_proof") {
      // 时钟偏差或 proof 构造问题，重试一次
      opts.onProgress?.("invalid_dpop_proof，重试");
      continue;
    }
    return { ok: false, error: code || `HTTP ${res.status}: ${text.slice(0, 120)}` };
  }

  return { ok: false, error: "expired_token" };
}
