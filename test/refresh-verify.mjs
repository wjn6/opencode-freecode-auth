// 验证宿主 refresh 钩子的返回字段与 expires 更新。
import { readFileSync } from "node:fs";
import { FreecodePlugin, _internal } from "../index.mjs";

const cred = JSON.parse(readFileSync("./freecode-credential.json", "utf8"));
let stored = null;
const client = {
  auth: {
    async set(opts) {
      stored = opts.body;
    },
  },
};

const plugin = await FreecodePlugin({ client });

// 模拟宿主 oauth 凭据（字段是 access / refresh / expires / metadata）
const exp = Math.floor(Date.now() / 1000) - 60; // 已过期 1 分钟
const before = {
  type: "oauth",
  access: cred.accessToken,
  refresh: cred.refreshToken,
  expires: exp * 1000,
  keepAlive: true,
  metadata: {
    dpopJwk: JSON.stringify(cred.dpopJwk),
    machineSeed: JSON.stringify(cred.machineSeed),
    machineIdentity: cred.machineIdentity,
    installation: cred.installation,
    refreshToken: cred.refreshToken,
  },
};

console.log("=== 修复后 readSecret ===");
const secret = _internal.readSecret({ ...before, metadata: before });
console.log("  token 有:", Boolean(secret.token));
console.log("  refreshToken 有:", Boolean(secret.refreshToken));

console.log("\n=== 调用 auth.refresh(stored) ===");
const result = await plugin.auth.refresh(before);
console.log("  type   :", result.type);
console.log("  access :", result.access?.slice(0, 20) + "...");
console.log("  refresh:", result.refresh?.slice(0, 20) + "...");
console.log("  expires:", result.expires, new Date(result.expires).toISOString());
console.log("  旧expires:", before.expires, new Date(before.expires).toISOString());
console.log("  到期时间已更新:", result.expires > before.expires);
console.log("  token 已更新:", result.access !== before.access);

// 复刻宿主 { ...auth, ...result, type: "oauth" } 合并
const merged = { ...before, ...result, type: "oauth" };
console.log("\n=== 宿主合并后的凭据 ===");
console.log("  access 是新 token:", merged.access === result.access);
console.log("  refresh 是字符串:", typeof merged.refresh === "string");
console.log("  expires 有限数:", Number.isFinite(merged.expires));
console.log("  key 字段残留:", Object.hasOwn(merged, "key"));
