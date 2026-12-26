// 非流式：确认上游是否返回思考块（thinking / reasoning）。
import { readFileSync } from "node:fs";
import {
  API_ORIGIN,
  PATH_INFERENCE,
  registerDevice,
  signedHeaders,
} from "../lib/freecode.mjs";

const cred = JSON.parse(readFileSync("./freecode-credential.json", "utf8"));
const account = {
  accessToken: cred.accessToken,
  dpopJwk: cred.dpopJwk,
  machineSeed: cred.machineSeed,
  installation: cred.installation,
  machineIdentity: cred.machineIdentity,
};

await registerDevice(account);

async function ask(label, extra) {
  const url = `${API_ORIGIN}${PATH_INFERENCE}`;
  const headers = await signedHeaders({ ...account, method: "POST", url });
  headers.set("content-type", "application/json");
  const res = await fetch(url, {
    method: "POST",
    headers,
    body: JSON.stringify({
      model: "free",
      max_tokens: 600,
      messages: [{ role: "user", content: "3.11 和 3.8 哪个大？只回答一个数字。" }],
      ...extra,
    }),
  });
  const text = await res.text();
  console.log(`\n[${label}] ${res.status}`);
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    console.log(text.slice(0, 300));
    return;
  }
  console.log("content blocks:", JSON.stringify(body.content?.map((b) => b.type)));
  console.log("stop_reason:", body.stop_reason);
  console.log("usage:", JSON.stringify(body.usage));
  console.log("text:", JSON.stringify((body.content ?? []).map((b) => b.text ?? b.thinking ?? "").join("")).slice(0, 300));
}

await ask("plain", {});
await ask("thinking-enabled", { thinking: { type: "enabled", budget_tokens: 400 } });
