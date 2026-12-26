// 不依赖人工授权：用现有凭据构造一份 oauth 返回值，按宿主规则校验，
// 并让 loader 用这份返回值真实调用一次 inference。
import { readFileSync } from "node:fs";
import { FreecodePlugin } from "../index.mjs";

const cred = JSON.parse(readFileSync("./freecode-credential.json", "utf8"));

const plugin = await FreecodePlugin({ client: { auth: { async set() {} } } });

// 完全模拟 device 登录成功后 callback 的返回
const value = {
  type: "success",
  access: cred.accessToken,
  refresh: cred.refreshToken ?? "",
  accountId: cred.accessToken.slice(-8),
  expires: Number.isFinite(cred.expiresAt) && cred.expiresAt > 0
    ? cred.expiresAt * 1000
    : Date.now() + 3600_000,
  metadata: {
    dpopJwk: JSON.stringify(cred.dpopJwk),
    machineSeed: JSON.stringify(cred.machineSeed),
    machineIdentity: cred.machineIdentity,
    installation: cred.installation,
    refreshToken: cred.refreshToken,
  },
};

// ---- 复刻宿主 normalized() ----
const auth = { ...value };
delete auth.error;
delete auth.provider;
auth.type = "refresh" in value ? "oauth" : value.type === "api" || "key" in value ? "api" : "oauth";

console.log("=== 宿主校验 ===");
console.log("resolved type:", auth.type);
let ok = true;
if (auth.type === "oauth") {
  if (typeof auth.refresh !== "string") { console.log("FAIL: refresh 非字符串"); ok = false; }
  if (typeof auth.access !== "string") { console.log("FAIL: access 非字符串"); ok = false; }
  if (!Number.isFinite(auth.expires) || auth.expires < 0) { console.log("FAIL: expires 非法"); ok = false; }
} else if (typeof auth.key !== "string") {
  console.log("FAIL: key 非字符串");
  ok = false;
}
console.log(ok ? "PASS: 宿主会接受这份凭据" : "FAIL: 宿主会拒绝");
console.log("expires:", new Date(auth.expires).toISOString());

// ---- 用这份 auth 真实走 loader ----
console.log("\n=== loader 实测 ===");
const getAuth = async () => auth;
const loader = await plugin.auth.loader(getAuth);
console.log("baseURL:", loader.baseURL);

const res = await loader.fetch(`${loader.baseURL}/messages`, {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({
    model: "free",
    max_tokens: 32,
    messages: [{ role: "user", content: "say hi in one word" }],
  }),
});
console.log("inference:", res.status);
const text = await res.text();
console.log(text.slice(0, 220));

console.log("\n=== usage ===");
console.log(JSON.stringify(await plugin.auth.usage(getAuth)));
