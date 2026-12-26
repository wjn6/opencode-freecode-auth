// 按宿主契约驱动 oauth 方法，定位 "Sign-in was not completed"。
import { FreecodePlugin } from "../index.mjs";

const plugin = await FreecodePlugin({
  client: { auth: { async set() {} } },
});

const methods = plugin.auth.methods;
console.log("methods:");
for (const m of methods) {
  console.log(`  - ${m.type} | ${m.label}`);
}

const oauth = methods.find((m) => m.type === "oauth");
if (!oauth) {
  console.log("NO OAUTH METHOD");
  process.exit(1);
}

console.log("\n=== authorize() ===");
let auth;
try {
  auth = await oauth.authorize({}, {});
} catch (error) {
  console.log("authorize threw:", error?.message ?? error);
  process.exit(1);
}

console.log("url:", auth.url);
console.log("method:", auth.method);
console.log("instructions:", String(auth.instructions).replace(/\n/g, " | "));
console.log("has callback:", typeof auth.callback);

if (typeof auth.callback !== "function") {
  console.log("\n!! callback 缺失 —— 宿主会判定 Sign-in was not completed");
  process.exit(2);
}

console.log("\n=== 等待授权（最多 15 分钟）===");
console.log("请在浏览器打开上面的链接。");

const ctl = new AbortController();
const result = await auth.callback("", { signal: ctl.signal });
console.log("\ncallback result:", JSON.stringify(result, null, 2).slice(0, 800));
