// 用插件自身的 lib 验证 api.freecode.sh 的正确推理路径。
import { readFileSync } from "node:fs";
import {
  API_ORIGIN,
  PATH_FUNDED_MODELS,
  PATH_INFERENCE,
  machineIdentityHeader,
  newMachineSeed,
  registerDevice,
  signedHeaders,
} from "../lib/freecode.mjs";

const cred = JSON.parse(readFileSync("./freecode-credential.json", "utf8"));
const account = {
  accessToken: cred.accessToken,
  dpopJwk: cred.dpopJwk,
  machineSeed: cred.machineSeed ?? newMachineSeed(),
  installation: cred.installation ?? crypto.randomUUID(),
  machineIdentity:
    cred.machineIdentity ?? (await machineIdentityHeader(cred.machineSeed)),
};

console.log("API_ORIGIN     :", API_ORIGIN);
console.log("PATH_INFERENCE :", PATH_INFERENCE);

const reg = await registerDevice(account);
console.log("\nget-session:", reg.status, reg.body.slice(0, 120));

for (const path of [PATH_FUNDED_MODELS, PATH_INFERENCE]) {
  const url = `${API_ORIGIN}${path}`;
  const method = path === PATH_INFERENCE ? "POST" : "GET";
  const headers = await signedHeaders({ ...account, method, url });
  const init = { method, headers };
  if (method === "POST") {
    headers.set("content-type", "application/json");
    init.body = JSON.stringify({
      model: "free",
      max_tokens: 32,
      messages: [{ role: "user", content: "say hi in one word" }],
    });
  }
  const res = await fetch(url, init);
  const text = await res.text();
  console.log(`\n${method} ${url}`);
  console.log("  =>", res.status, text.slice(0, 300));
}
