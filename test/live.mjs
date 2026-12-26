// 用真实账号在本机直接驱动插件，验证 DPoP + 设备注册 + 推理全链路。
import { readFileSync } from "node:fs";
import { FreecodeAuthPlugin } from "../index.mjs";

const credPath = process.argv[2] ?? "./freecode-credential.json";
const cred = JSON.parse(readFileSync(credPath, "utf8"));

let saved = null;
const client = {
  auth: {
    async set(payload) {
      saved = payload;
    },
  },
};

const plugin = await FreecodeAuthPlugin({ client });

const auth = {
  type: "api",
  key: cred.accessToken,
  credential: {
    refreshToken: cred.refreshToken,
    dpopJwk: cred.dpopJwk,
    machineSeed: cred.machineSeed,
    installation: cred.installation,
  },
};
const getAuth = async () => auth;

console.log("=== config ===");
const cfg = {};
await plugin.config(cfg);
console.log(JSON.stringify(cfg.provider.freecode.models, null, 2));

console.log("\n=== models ===");
const models = await plugin.provider.models(cfg.provider.freecode, { auth });
console.log(JSON.stringify(models, null, 2));

console.log("\n=== loader ===");
const loaded = await plugin.auth.loader(getAuth);
console.log("baseURL:", loaded.baseURL);
console.log("has fetch:", typeof loaded.fetch === "function");

console.log("\n=== inference through loader.fetch ===");
const body = JSON.stringify({
  model: "free",
  max_tokens: 32,
  messages: [{ role: "user", content: "say hi in one word" }],
});
const res = await loaded.fetch(`${loaded.baseURL}/v1/messages`, {
  method: "POST",
  headers: { "content-type": "application/json" },
  body,
});
const text = await res.text();
console.log("status:", res.status);
console.log("body:", text.slice(0, 600));

console.log("\n=== usage ===");
const usage = await plugin.auth.usage(getAuth);
console.log(JSON.stringify(usage, null, 2).slice(0, 500));

console.log("\n=== credential 回写 ===");
console.log("client.auth.set called:", Boolean(saved));
if (saved) {
  const c = saved.body.credential;
  console.log("  has dpopJwk:", Boolean(c.dpopJwk));
  console.log("  has machineSeed:", Boolean(c.machineSeed));
  console.log("  has installation:", Boolean(c.installation));
}
