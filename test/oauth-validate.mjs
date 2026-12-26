// 严格按宿主 normalized() 的校验规则验证 oauth 返回，并跑完 device 流。
import { FreecodePlugin } from "../index.mjs";

const plugin = await FreecodePlugin({ client: { auth: { async set() {} } } });
const oauth = plugin.auth.methods.find((m) => m.type === "oauth");

const auth = await oauth.authorize({}, {});
console.log("url:", auth.url);
console.log("callback:", typeof auth.callback);

const ctl = new AbortController();
const result = await auth.callback("", { signal: ctl.signal });

console.log("\n=== 宿主校验模拟 normalized() ===");
const value = result;
const cloned = { ...value };
delete cloned.error;
delete cloned.provider;
const type = "refresh" in value ? "oauth" : value.type === "api" || "key" in value ? "api" : "oauth";
cloned.type = type;
console.log("resolved type:", type);

let ok = true;
if (type === "oauth") {
  if (typeof cloned.refresh !== "string") { console.log("FAIL: refresh not string"); ok = false; }
  if (typeof cloned.access !== "string") { console.log("FAIL: access not string"); ok = false; }
  if (!Number.isFinite(cloned.expires) || cloned.expires < 0) { console.log("FAIL: expires invalid"); ok = false; }
} else if (typeof cloned.key !== "string") {
  console.log("FAIL: key not string");
  ok = false;
}
console.log(ok ? "PASS: 宿主会接受这份凭据" : "FAIL: 宿主会拒绝");
console.log("expires:", new Date(cloned.expires).toISOString());
console.log("metadata keys:", Object.keys(cloned.metadata ?? {}).join(","));
