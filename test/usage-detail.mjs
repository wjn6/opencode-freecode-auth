// 打印 /api/workspace/usage 的完整结构，确定各字段含义。
import { API_ORIGIN, registerDevice, signedHeaders } from "../lib/freecode.mjs";
import { readFileSync } from "node:fs";

const cred = JSON.parse(readFileSync("./freecode-credential.json", "utf8"));
const account = {
  accessToken: cred.accessToken,
  dpopJwk: cred.dpopJwk,
  machineSeed: cred.machineSeed,
  installation: cred.installation,
  machineIdentity: cred.machineIdentity,
};

await registerDevice(account);
const url = `${API_ORIGIN}/api/workspace/usage`;
const headers = await signedHeaders({ ...account, method: "GET", url });
const res = await fetch(url, { headers });
const body = await res.json();

console.log("status:", res.status);
console.log("\n=== 顶层键 ===");
console.log(Object.keys(body));

console.log("\n=== usage ===");
console.log(JSON.stringify(body.usage, null, 2));

if (body.usage?.activity?.days) {
  const days = body.usage.activity.days;
  const active = days.filter((d) => d.active);
  const totalTokens = days.reduce((s, d) => s + (d.tokens || 0), 0);
  console.log(`\n=== activity: ${days.length} 天，活跃 ${active.length} 天，累计 ${totalTokens} tokens ===`);
  console.log("最近 5 天:", JSON.stringify(days.slice(-5)));
}
