// freecode —— 把 freecode 账号的云端推理接入 magpie / Agent2API / OpenCode。
//
// 认证：粘贴 access token，或本机从 freecode 的登录流程取得；
//       每个账号一份独立的 DPoP 密钥与设备身份（不读本机硬件）。
// 请求：Anthropic Messages 协议，每次请求带 DPoP proof（含 ath）。
// 续期：refresh_token 换新 access token，换票后重做设备注册。
//
// 关键顺序（实测，缺一步都会失败）：
//   1. GET  https://api.freecode.sh/api/auth/get-session   ← 设备注册，打 apiOrigin
//   2. POST https://api.freecode.sh/api/workspace/inference/v1/messages
// proof 不带 ath 会 401；设备身份 quality 必须 strong。

import { appendFileSync } from "node:fs";
import {
  API_ORIGIN,
  PATH_ACCOUNT_SLOTS,
  PATH_FUNDED_MODELS,
  PATH_INFERENCE,
  PATH_PROFILE,
  generateDpopKey,
  machineIdentityHeader,
  newMachineSeed,
  pollDeviceToken,
  refreshAccessToken,
  requestDeviceCode,
  registerDevice,
  signedHeaders,
  tokenExpiry,
} from "./lib/freecode.mjs";

const PROVIDER = "freecode";
// 诊断始终写入固定文件，便于在宿主里排查（文件很小，只在出问题时看）
const DIAG = "C:\\Users\\Admin\\Desktop\\freecode\\plugin-diag.log";

function diag(message) {
  try {
    appendFileSync(DIAG, `${new Date().toISOString()} ${message}\n`);
  } catch {}
}

/** 宿主可能把 JSON 以字符串形式存进 secret，这里统一还原。 */
function asObject(value) {
  if (value && typeof value === "object") return value;
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
      try {
        return JSON.parse(trimmed);
      } catch {
        return undefined;
      }
    }
  }
  return undefined;
}

/**
 * 统一读取凭据。宿主的形状会变：
 *   { type, key, metadata?, credential? }
 * 额外字段可能落在 metadata 或 credential，两处都读。
 */
function readSecret(auth) {
  const sources = [asObject(auth?.credential), asObject(auth?.metadata), auth].filter(Boolean);
  const pick = (name) => {
    for (const source of sources) {
      const value = asObject(source[name]) ?? source[name];
      if (value !== undefined && value !== null && value !== "") return value;
    }
    return undefined;
  };
  return {
    token:
      pick("key") ??
      pick("access") ??
      pick("accessToken") ??
      pick("apiKey") ??
      pick("token"),
    refreshToken: pick("refreshToken"),
    dpopJwk: asObject(pick("dpopJwk")),
    machineSeed: asObject(pick("machineSeed")),
    installation: pick("installation"),
    machineIdentity: pick("machineIdentity"),
  };
}

const REFRESH_LEAD_MS = 5 * 60 * 1000;

// 宿主的会话标识头（不外发，转译成 x-freecode-conversation）
const SESSION_HEADERS = new Set([
  "x-session-id",
  "x-session-affinity",
  "x-opencode-session",
  "x-opencode-session-id",
  "x-magpie-session",
  "prompt_cache_key",
]);
// freecode 对会话 id 的形状要求（runtime.mjs: SAFE_CONVERSATION_ID）
const CONVERSATION_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

export const FreecodePlugin = async ({ client } = {}) => {
  // token → 运行态账号，避免重复注册与重复派生密钥
  const cache = new Map();

  async function accountFor(getAuth) {
    let auth = {};
    try {
      auth = (await getAuth()) || {};
    } catch {
      auth = {};
    }

    const secret = readSecret(auth);
    diag(
      `secret: token=${Boolean(secret.token)} refresh=${Boolean(secret.refreshToken)} ` +
        `jwk=${Boolean(secret.dpopJwk)} seed=${secret.machineSeed?.machineId ?? "-"} ` +
        `identity=${secret.machineIdentity ? `${String(secret.machineIdentity).length}b` : "-"}`,
    );
    if (!secret.token) return null;

    let account = cache.get(secret.token);
    if (account) {
      if (secret.refreshToken) account.refreshToken = secret.refreshToken;
      // 命中缓存时补齐可能缺失的设备身份与密钥，避免用空头请求上游
      if (!account.machineIdentity && secret.machineIdentity) {
        account.machineIdentity = secret.machineIdentity;
      }
      if (!account.dpopJwk && secret.dpopJwk) {
        account.dpopJwk = secret.dpopJwk;
      }
      if (!account.machineSeed && secret.machineSeed) {
        account.machineSeed = secret.machineSeed;
      }
      if (!account.installation && secret.installation) {
        account.installation = secret.installation;
      }
      if (!account.machineIdentity && account.machineSeed) {
        account.machineIdentity = await machineIdentityHeader(account.machineSeed);
      }
      diag(
        `cache hit: mi=${account.machineIdentity?.length ?? 0}b jwk=${Boolean(account.dpopJwk)}`,
      );
      return account;
    }

    const machineSeed = secret.machineSeed ?? newMachineSeed();
    account = {
      accessToken: secret.token,
      refreshToken: secret.refreshToken ?? "",
      dpopJwk: secret.dpopJwk ?? (await generateDpopKey()),
      machineSeed,
      installation: secret.installation ?? crypto.randomUUID(),
      machineIdentity: secret.machineIdentity ?? (await machineIdentityHeader(machineSeed)),
      _dirty:
        !secret.dpopJwk || !secret.machineSeed || !secret.installation || !secret.machineIdentity,
    };
    cache.set(secret.token, account);
    diag(`cache new: mi=${account.machineIdentity?.length ?? 0}b`);

    // 首次派生的材料回写，保证下次仍是同一台设备
    if (account._dirty && client?.auth?.set) {
      try {
        await client.auth.set({
          path: { id: PROVIDER },
          body: {
            type: "api",
            key: account.accessToken,
            metadata: {
              refreshToken: account.refreshToken,
              dpopJwk: JSON.stringify(account.dpopJwk),
              machineSeed: JSON.stringify(account.machineSeed),
              installation: account.installation,
              machineIdentity: account.machineIdentity,
            },
          },
        });
        account._dirty = false;
        diag("credential persisted back to host");
      } catch (error) {
        diag(`credential persist failed: ${error?.message ?? error}`);
      }
    }

    return account;
  }

  async function ensureRegistered(account) {
    // 只有真正返回 2xx 才算注册成功；失败不缓存，下次重试
    if (account._registered) return true;
    const result = await registerDevice(account).catch((error) => ({
      ok: false,
      status: 0,
      body: String(error?.message ?? error),
    }));
    diag(`get-session => ok=${result.ok} status=${result.status} ${String(result.body ?? "").slice(0, 160)}`);
    if (result.ok) account._registered = true;
    return result.ok;
  }

  async function refresh(account) {
    if (!account.refreshToken) return false;
    if (!account._refreshing) {
      account._refreshing = (async () => {
        const result = await refreshAccessToken(account);
        diag(`refresh => ok=${result.ok} status=${result.status} ${result.error ?? ""}`);
        if (!result.ok) return false;
        account.accessToken = result.accessToken;
        if (result.refreshToken) account.refreshToken = result.refreshToken;
        account._registered = false;
        await ensureRegistered(account);
        return true;
      })().finally(() => {
        account._refreshing = undefined;
      });
    }
    return account._refreshing;
  }

  async function prepare(getAuth) {
    const account = await accountFor(getAuth);
    if (!account) return null;
    const exp = tokenExpiry(account.accessToken);
    if (exp && exp - Date.now() <= REFRESH_LEAD_MS) await refresh(account);
    await ensureRegistered(account);
    return account;
  }

  function buildModels(list) {
    const rows = Array.isArray(list) && list.length
      ? list
      : [{ id: "free", label: "DeepSeek 4.1 Flash 12-14" }];
    const out = {};
    for (const row of rows) {
      const id = String(row?.id ?? "").trim();
      if (!id) continue;
      out[id] = {
        name: row.label ?? row.name ?? id,
        limit: { context: 200000, output: 32768 },
        reasoning: true,
        tool_call: true,
        modalities: { input: ["text", "image"] },
      };
    }
    return out;
  }

  // 模型目录缓存：目录变化很慢，5 分钟内复用
  let catalogCache = { at: 0, models: null };

  async function fetchCatalog(account, fallback) {
    if (catalogCache.models && Date.now() - catalogCache.at < 5 * 60 * 1000) {
      return catalogCache.models;
    }
    try {
      await ensureRegistered(account);
      const url = `${API_ORIGIN}${PATH_FUNDED_MODELS}`;
      const headers = await signedHeaders({ ...account, method: "GET", url });
      const res = await fetch(url, { headers });
      if (!res.ok) return fallback;
      const body = await res.json();
      const built = buildModels(body.models);
      if (Object.keys(built).length) {
        catalogCache = { at: Date.now(), models: built };
        return built;
      }
      return fallback;
    } catch (error) {
      diag(`catalog failed: ${error?.message ?? error}`);
      return fallback;
    }
  }

  async function readSlots(account) {
    try {
      await ensureRegistered(account);
      const url = `${API_ORIGIN}${PATH_ACCOUNT_SLOTS}`;
      const headers = await signedHeaders({ ...account, method: "GET", url });
      const res = await fetch(url, { headers });
      if (!res.ok) return null;
      return await res.json();
    } catch {
      return null;
    }
  }

  return {
    config: async (cfg) => {
      cfg.provider ??= {};
      cfg.provider[PROVIDER] ??= {
        name: "Freecode",
        npm: "@ai-sdk/anthropic",
        api: `${API_ORIGIN}/api/workspace/inference/v1`,
        models: buildModels(null),
      };
    },

    auth: {
      provider: PROVIDER,
      methods: [
        {
          // 设备码登录：给出授权链接，用户在浏览器里确认后自动拿 token。
          // 宿主契约：authorize() 返回 { url, method, instructions, callback }
          type: "oauth",
          label: "浏览器授权（设备码）",
          async authorize(_inputs, options = {}) {
            // 宿主 fetch 依赖 AsyncLocalStorage 的 provider 上下文；
            // 在 authorize 里就地绑定，供 callback 的轮询阶段复用。
            const scopeFetch = globalThis.fetch;
            const device = await requestDeviceCode({ fetch: scopeFetch });
            diag(`device/code ok, user_code=${device.userCode}`);

            return {
              url: device.verificationUriComplete,
              method: "auto",
              instructions:
                `在浏览器里打开上面的链接完成授权。\n` +
                `用户码：${device.userCode}\n` +
                `有效期：${Math.round(device.expiresIn / 60)} 分钟。授权后本窗口会自动完成。`,
              async callback(_code, ctx) {
                const result = await pollDeviceToken(device.deviceCode, {
                  intervalSeconds: device.intervalSeconds,
                  expiresIn: device.expiresIn,
                  signal: ctx?.signal ?? options.signal,
                  fetch: scopeFetch,
                  onProgress: (message) => diag(`device poll: ${message}`),
                });

                if (!result.ok) {
                  return {
                    type: "failed",
                    error:
                      result.error === "access_denied"
                        ? "授权被拒绝"
                        : result.error === "expired_token"
                          ? "设备码已过期，请重新发起登录"
                          : `授权失败：${result.error}`,
                  };
                }

                const machineSeed = newMachineSeed();
                const machineIdentity = await machineIdentityHeader(machineSeed);
                const installation = crypto.randomUUID();
                const exp = tokenExpiry(result.accessToken);
                // 宿主校验：带 refresh 即视为 oauth，且 access / refresh 必须是
                // 字符串、expires 必须是有限数（毫秒时间戳），否则报
                // "Plugin returned invalid OAuth credentials"。
                const expires = Number.isFinite(exp) && exp > 0 ? exp : Date.now() + 3600_000;

                diag(`device login ok, exp=${new Date(expires).toISOString()}`);

                return {
                  // 宿主只认 type:"success"；其它值会报 "Sign-in was not completed"
                  type: "success",
                  access: result.accessToken,
                  refresh: result.refreshToken ?? "",
                  accountId: result.accessToken.slice(-8),
                  expires,
                  metadata: {
                    dpopJwk: JSON.stringify(result.dpopJwk),
                    machineSeed: JSON.stringify(machineSeed),
                    machineIdentity,
                    installation,
                    refreshToken: result.refreshToken,
                  },
                };
              },
            };
          },
        },
        {
          type: "api",
          label: "Freecode access token",
          prompts: [
            {
              type: "text",
              key: "key",
              message: "accessToken",
              placeholder: "eyJ0eXAiOiJhdCtqd3Qi…",
            },
          ],
        },
      ],

      async loader(getAuth) {
        const account = await prepare(getAuth);
        if (!account) return {};

        return {
          // AI SDK 只追加 /messages，baseURL 必须自带 /v1
          baseURL: `${API_ORIGIN}/api/workspace/inference/v1`,
          apiKey: account.accessToken,
          fetch: async (input, init = {}) => {
            let url = typeof input === "string" ? input : input.url;
            if (!/^https?:\/\//i.test(url)) {
              url = `${API_ORIGIN}${url.startsWith("/") ? "" : "/"}${url}`;
            }
            const method = (init.method ?? "GET").toUpperCase();

            // 会话粘性由宿主负责（x-session-id / x-session-affinity /
            // x-opencode-session 等），插件只把它转译成 freecode 认的
            // x-freecode-conversation，让同一会话落同一个上游桶，prompt cache
            // 才有机会命中。宿主没给就保持无状态。
            const inbound = new Headers(init.headers);
            diag(`inbound headers: ${[...inbound.keys()].join(",") || "(none)"}`);
            const conversation =
              inbound.get("x-session-id") ||
              inbound.get("x-session-affinity") ||
              inbound.get("x-opencode-session-id") ||
              inbound.get("x-opencode-session") ||
              inbound.get("x-magpie-session") ||
              inbound.get("prompt_cache_key") ||
              "";

            const send = async () => {
              await prepare(getAuth);
              const headers = await signedHeaders({ ...account, method, url });
              for (const [key, value] of inbound.entries()) {
                if (key === "authorization" || key === "dpop" || key === "x-api-key") continue;
                // 宿主的会话头不外发，改由 x-freecode-conversation 表达
                if (SESSION_HEADERS.has(key)) continue;
                headers.set(key, value);
              }
              if (conversation && CONVERSATION_PATTERN.test(conversation)) {
                headers.set("x-freecode-conversation", conversation);
                diag(`conversation -> ${conversation}`);
              } else if (conversation) {
                diag(`conversation rejected (pattern): ${JSON.stringify(conversation)}`);
              }
              diag(
                `fetch ${method} ${url} hdr: mi=${headers.get("x-freecode-machine-identity")?.length ?? 0}b ` +
                  `inst=${headers.get("x-freecode-installation") ?? "-"} ` +
                  `ua=${headers.get("user-agent") ?? "-"} ver=${headers.get("x-freecode-version") ?? "-"}`,
              );
              return fetch(url, { ...init, headers });
            };

            let res = await send();
            if (res.status === 401) {
              // token 失效：刷新一次后重试，只重试一次
              const refreshed = await refresh(account);
              if (refreshed) {
                res = await send();
                diag(`retry after refresh => ${res.status}`);
              }
            }
            if (!res.ok) {
              const peek = await res.clone().text().catch(() => "");
              diag(`upstream ${res.status} ${url} :: ${peek.slice(0, 200)}`);
            }
            return res;
          },
        };
      },

      async usage(getAuth) {
        const account = await prepare(getAuth);
        if (!account) return { windows: [] };

        const slots = await readSlots(account);
        if (!slots) {
          return {
            plan: "Freecode",
            windows: [
              { name: "登录态", unit: "", balance: 0, display: "暂时取不到额度" },
            ],
          };
        }

        const limit = Number(slots.limit ?? 0);
        const active = Number(slots.active ?? 0);
        const remaining = Math.max(0, limit - active);

        return {
          plan: limit > 0 ? `${remaining}/${limit} slots` : "Freecode",
          windows: [
            {
              name: "免费额度",
              unit: "slots",
              balance: remaining,
              limit,
              display: `${remaining}/${limit} slots`,
            },
          ],
          ...(limit > 0 && { balance: { remaining, unit: "slots" } }),
        };
      },

      /**
       * 宿主后台续期钩子。
       *
       * 宿主判据（逆向自二进制）：
       *   refresh: typeof auth.refresh === "function" && auth.keepAlive !== false
       *   且 auth.expires <= Date.now() + lead 时才调用
       * 返回值会与 stored 合并，去掉 type 之外的字段原样保留。
       */
      async refresh(stored) {
        const secret = readSecret({ ...stored, metadata: stored });
        if (!secret.token || !secret.refreshToken) {
          return { type: "api", key: secret.token ?? "", keepAlive: false };
        }

        const account = {
          accessToken: secret.token,
          refreshToken: secret.refreshToken,
          dpopJwk: secret.dpopJwk ?? (await generateDpopKey()),
        };
        const result = await refreshAccessToken(account);
        diag(`host refresh => ok=${result.ok} status=${result.status} ${result.error ?? ""}`);

        if (!result.ok) {
          return {
            type: "api",
            key: secret.token,
            refresh: secret.refreshToken,
            keepAlive: false,
          };
        }

        const exp = tokenExpiry(result.accessToken);
        const nextSeed = secret.machineSeed ?? newMachineSeed();
        const nextIdentity = secret.machineIdentity ?? (await machineIdentityHeader(nextSeed));

        // 换票后重新做设备注册
        await registerDevice({
          accessToken: result.accessToken,
          dpopJwk: account.dpopJwk,
          machineSeed: nextSeed,
          installation: secret.installation ?? crypto.randomUUID(),
          machineIdentity: nextIdentity,
        }).catch(() => {});

        return {
          type: "api",
          key: result.accessToken,
          refresh: result.refreshToken ?? secret.refreshToken,
          expires: exp || undefined,
          keepAlive: true,
          metadata: {
            dpopJwk: JSON.stringify(account.dpopJwk),
            machineSeed: JSON.stringify(nextSeed),
            machineIdentity: nextIdentity,
            installation: secret.installation,
            refreshToken: result.refreshToken ?? secret.refreshToken,
          },
          ...(exp && { expires: exp }),
        };
      },
    },

    provider: {
      id: PROVIDER,

      async models(provider, { auth } = {}) {
        const fallback = provider?.models ?? buildModels(null);
        const secret = readSecret(auth);
        if (!secret.token) return fallback;

        let account = cache.get(secret.token);
        if (!account) {
          const built = {
            accessToken: secret.token,
            refreshToken: secret.refreshToken ?? "",
            dpopJwk: secret.dpopJwk ?? (await generateDpopKey()),
            machineSeed: secret.machineSeed ?? newMachineSeed(),
            installation: secret.installation ?? crypto.randomUUID(),
          };
          account = built;
          cache.set(secret.token, account);
        }

        return fetchCatalog(account, fallback);
      },
    },

    dispose() {
      cache.clear();
    },
  };
};

export const _internal = { readSecret, asObject };

export default { id: PROVIDER, server: FreecodePlugin };
