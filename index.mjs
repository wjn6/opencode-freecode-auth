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
  fetchUsage,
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
// 诊断日志会同步写盘，每个请求几十毫秒，默认关闭。
// 排查时设 FREECODE_DIAG=<绝对路径> 再重启网关。
const DIAG = (() => {
  try {
    return process?.env?.FREECODE_DIAG ?? "";
  } catch {
    return "";
  }
})();

function diag(message) {
  if (!DIAG) return;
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
    // 宿主 oauth 凭据的字段叫 refresh，账号导入时可能叫 refreshToken
    refreshToken: pick("refresh") ?? pick("refreshToken"),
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

/** "DeepSeek 4.1 Flash 12-14" → "deepseek-4.1-flash-12-14" */
function slugify(text) {
  return String(text ?? "")
    .toLowerCase()
    .replace(/[^a-z0-9.]+/g, "-")
    .replace(/^[-.]+|[-.]+$/g, "")
    .slice(0, 64);
}

// 上游模型 id。多账号共用同一个上游，但这里的值只由目录决定，
// 放在实例内以免多账号并发构建模型表时互相覆盖。
const DEFAULT_UPSTREAM_ID = "free";

export const FreecodePlugin = async ({ client } = {}) => {
  // 面板显示名 → 上游真实 id，按实例隔离
  const modelAlias = new Map();
  let upstreamId = DEFAULT_UPSTREAM_ID;

  // 运行态账号缓存。
  //
  // 不能用 token 做 key：refresh 之后 token 会变，若按 token 索引就会
  // 每次换票都 miss，进而重新派生密钥与设备身份，最终被上游判定
  // device_verification_required。这里用「设备身份指纹」做 key，
  // 同一份 secret 始终落到同一个运行态对象。
  const cache = new Map();

  function cacheKeyOf(secret) {
    // 优先用不随 token 轮换而变化的材料
    if (secret.machineSeed?.machineId) return `seed:${secret.machineSeed.machineId}`;
    if (secret.installation) return `inst:${secret.installation}`;
    if (secret.machineIdentity) return `mi:${secret.machineIdentity.slice(-32)}`;
    return `token:${secret.token}`;
  }

  /** token 变化时把缓存迁移到新键，避免旧键持有过期对象。 */
  function rebind(account, oldKey, newKey) {
    if (oldKey && oldKey !== newKey) cache.delete(oldKey);
    cache.set(newKey, account);
  }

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

    const cacheKey = cacheKeyOf(secret);
    let account = cache.get(cacheKey);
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
    cache.set(cacheKey, account);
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
    if (result.ok) {
      account._registered = true;
      // 注册成功说明当前设备身份被上游接受，记录时间用于排查
      account._registeredAt = Date.now();
    }
    return result.ok;
  }

  /**
   * 上游认为设备没验证：清掉注册标记，重新注册一次。
   * device_verification_required 是 403，不能靠 401 分支兜住。
   */
  async function reRegister(account) {
    account._registered = false;
    const ok = await ensureRegistered(account);
    diag(`re-register => ${ok}`);
    return ok;
  }

  async function refresh(account) {
    if (!account.refreshToken) return false;
    if (!account._refreshing) {
      account._refreshing = (async () => {
        const oldKey = cacheKeyOf({
          token: account.accessToken,
          machineSeed: account.machineSeed,
          installation: account.installation,
          machineIdentity: account.machineIdentity,
        });
        const result = await refreshAccessToken(account);
        diag(`refresh => ok=${result.ok} status=${result.status} ${result.error ?? ""}`);
        if (!result.ok) return false;
        account.accessToken = result.accessToken;
        if (result.refreshToken) account.refreshToken = result.refreshToken;
        account._registered = false;
        await ensureRegistered(account);
        // token 变了，把缓存键同步过去，避免下次 miss 后重复派生身份
        rebind(
          account,
          oldKey,
          cacheKeyOf({
            token: account.accessToken,
            machineSeed: account.machineSeed,
            installation: account.installation,
            machineIdentity: account.machineIdentity,
          }),
        );

        // 必须把新 token / refresh / expires 回写宿主，否则宿主存的
        // 仍是旧凭据和旧到期时间，下次启动或换进程又会用过期的 token。
        // 同时转成 oauth 类型，宿主的 auth.refresh 钩子才会接管后续续期。
        if (client?.auth?.set) {
          try {
            const exp = tokenExpiry(account.accessToken);
            await client.auth.set({
              path: { id: PROVIDER },
              body: {
                type: "oauth",
                access: account.accessToken,
                refresh: account.refreshToken,
                expires: exp || undefined,
                keepAlive: true,
                metadata: {
                  dpopJwk: JSON.stringify(account.dpopJwk),
                  machineSeed: JSON.stringify(account.machineSeed),
                  machineIdentity: account.machineIdentity,
                  installation: account.installation,
                  refreshToken: account.refreshToken,
                },
              },
            });
            diag(`host secret updated, expires=${exp ? new Date(exp).toISOString() : "-"}`);
          } catch (error) {
            diag(`host secret update failed: ${error?.message ?? error}`);
          }
        }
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
      const label = String(row.label ?? row.name ?? id).trim();
      upstreamId = id;
      modelAlias.set(slugify(label) || id, id);
      modelAlias.set(id, id);
      // 上游把一切都叫 free，面板上不好认。这里直接以真实名称为 id，
      // 上游原名记在别名表里，请求时再换回去。
      const visible = slugify(label) || id;
      out[visible] = {
        id: visible,
        name: label,
        // 上游真实模型 id：网关把它当作实际发给上游的 model 字段
        api: { id },
        // 实测：上下文 1,048,576（超出 413）；输出上限 32768
        // （请求 65536 也只返回 32768 并 finish=length）
        limit: { context: 1048576, output: 32768 },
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
        models: {},
      };
      // 静态种子也必须是真实模型名，否则网关会在目录刷新前用旧 key 拒绝请求。
      Object.assign(cfg.provider[PROVIDER].models, buildModels(null));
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
          // 占位即可：真实凭据在下面 fetch 里按 DPoP 方案重写，
          // 且必须在每次请求时取当前 token，不能用创建时的快照。
          apiKey: account.accessToken,
          fetch: async (input, init = {}) => {
            let url = typeof input === "string" ? input : input.url;
            if (!/^https?:\/\//i.test(url)) {
              url = `${API_ORIGIN}${url.startsWith("/") ? "" : "/"}${url}`;
            }
            const method = (init.method ?? "GET").toUpperCase();

            // 面板上用的是真实模型名，上游只认 free。
            // 请求时把 model 换回上游 id。
            let body = init.body;
            if (method === "POST" && body && /\/messages$/.test(url)) {
              try {
                const raw = typeof body === "string" ? body : null;
                if (raw && raw.includes('"model"')) {
                  const parsed = JSON.parse(raw);
                  const upstream = modelAlias.get(parsed.model) ?? upstreamId;
                  if (typeof parsed.model === "string" && parsed.model !== upstream) {
                    const requested = parsed.model;
                    parsed.model = upstream;
                    body = JSON.stringify(parsed);
                    diag(`model remap ${requested} -> ${upstream}`);
                  }
                }
              } catch {}
            }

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
              return fetch(url, { ...init, headers, ...(body !== init.body ? { body } : {}) });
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

            // 设备身份被拒（403 device_verification_required）：
            // 重新注册一次后重试。这条不走 401，必须单独处理。
            // 只在本次调用内重试一次，避免注册失败时无限循环。
            if (res.status === 403) {
              const peek403 = await res.clone().text().catch(() => "");
              if (/device|verif/i.test(peek403)) {
                diag("403 device rejected, re-registering");
                const ok = await reRegister(account);
                if (ok) {
                  res = await send();
                  diag(`retry after re-register => ${res.status}`);
                }
              }
            }

            if (!res.ok) {
              const peek = await res.clone().text().catch(() => "");
              diag(`upstream ${res.status} ${url} :: ${peek.slice(0, 200)}`);

              // 上下文超限时上游给的是可读提示，网关会改写成笼统的 4xx，
              // 这里把真实原因带出去，调用方才知道该压缩历史。
              if (
                res.status === 413 ||
                /bigger than the model accepts/i.test(peek)
              ) {
                return new Response(
                  JSON.stringify({
                    type: "error",
                    error: {
                      type: "invalid_request_error",
                      code: "context_too_long",
                      message:
                        "输入超过模型上下文上限（约 1,048,576 tokens），请压缩历史或开启新会话。",
                    },
                  }),
                  { status: 413, headers: { "content-type": "application/json" } },
                );
              }
            }

            // 上游在输入顶到上下文上限时会返回 200 + finish_reason:"length" +
            // 空正文，调用方只会看到“答非所问”。这里转成明确的错误。
            if (res.ok && method === "POST" && /\/messages$/.test(url)) {
              const wantsStream = (() => {
                try {
                  return Boolean(JSON.parse(String(body)).stream);
                } catch {
                  return false;
                }
              })();
              if (!wantsStream) {
                const peek = await res.clone().text().catch(() => "");
                let emptyTruncated = false;
                try {
                  const parsed = JSON.parse(peek);
                  const blocks = Array.isArray(parsed?.content) ? parsed.content : [];
                  const hasText = blocks.some(
                    (b) => (b?.type === "text" && b.text) || b?.type === "tool_use",
                  );
                  // 上游的停止原因是 max_tokens（Anthropic 原叫 max_tokens，
                  // 网关会转成 length），两种都认。
                  const truncated =
                    parsed?.stop_reason === "length" ||
                    parsed?.stop_reason === "max_tokens";
                  emptyTruncated = !hasText && truncated;
                } catch {}
                if (emptyTruncated) {
                  const inputTokens = Number(parsed?.usage?.input_tokens ?? 0);
                  // 输入接近上限才算上下文超限；否则是上游偶发的空回复
                  const tooLong = inputTokens > 900000;
                  diag(
                    `empty completion (input=${inputTokens}, tooLong=${tooLong})`,
                  );
                  return new Response(
                    JSON.stringify({
                      type: "error",
                      error: {
                        type: "invalid_request_error",
                        code: tooLong ? "context_too_long" : "empty_completion",
                        message: tooLong
                          ? "输入已顶到模型上下文上限，没有余量生成回复。请压缩历史或开启新会话。"
                          : "上游返回了空回复（未产生任何内容），可重试一次。",
                      },
                    }),
                    {
                      status: tooLong ? 413 : 502,
                      headers: { "content-type": "application/json" },
                    },
                  );
                }
              }
            }
            return res;
          },
        };
      },

      async usage(getAuth) {
        const account = await prepare(getAuth);
        if (!account) return { windows: [] };

        // 官方卡片上的百分比就是 usedRatio（今日已用比例）
        const usage = await fetchUsage(account).catch(() => null);
        const slots = await readSlots(account).catch(() => null);

        const windows = [];

        if (usage) {
          const usedPercent = Math.round(usage.usedRatio * 1000) / 10;
          const leftPercent = Math.round(usage.remainingRatio * 1000) / 10;
          windows.push({
            name: "今日额度",
            unit: "%",
            // 已用百分比：remainingPercent 是「剩余」，这里给剩余比例
            remainingPercent: leftPercent,
            display: `已用 ${usedPercent}%`,
            ...(usage.resetsAt && { resetsAt: usage.resetsAt }),
          });
        }

        if (slots) {
          const limit = Number(slots.limit ?? 0);
          const active = Number(slots.active ?? 0);
          if (limit > 0) {
            windows.push({
              name: "并发槽位",
              unit: "slots",
              remaining: Math.max(0, limit - active),
              limit,
              remainingPercent: Math.round(((limit - active) / limit) * 100),
              display: `${active}/${limit} 使用中`,
            });
          }
        }

        if (!windows.length) {
          windows.push({
            name: "登录态",
            unit: "",
            remainingPercent: null,
            display: "暂时取不到额度",
          });
        }

        // balance 是网关「余额列」读的数字字段；给剩余百分比
        return {
          plan: "Freecode",
          windows,
          ...(usage && {
            balance: Math.round(usage.remainingRatio * 1000) / 10,
          }),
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
        // stored 顶层是 access / refresh / expires，设备材料在 stored.metadata 里。
        // readSecret 会同时读这两层；不要再用 metadata: stored 覆盖掉真正的 metadata。
        const secret = readSecret(stored);
        if (!secret.token || !secret.refreshToken) {
          return { type: "oauth", access: secret.token ?? "", refresh: "", keepAlive: false };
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
            type: "oauth",
            access: secret.token,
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
          // 宿主会做 { ...auth, ...result, type: "oauth" } 合并，
          // 因此必须返回 access 而不是 key，否则旧的 access 会留下来。
          type: "oauth",
          access: result.accessToken,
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

        const catalog = await fetchCatalog(account, fallback);
        // 目录 key 就是真实模型名；上游 id 记在 MODEL_ALIAS 里，
        // 请求时由 fetch 换回 free。
        return catalog;
      },
    },

    dispose() {
      cache.clear();
    },
  };
};

export const _internal = { readSecret, asObject };

export default { id: PROVIDER, server: FreecodePlugin };
