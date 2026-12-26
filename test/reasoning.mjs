// 观察上游 reasoning / thinking 的流式格式，决定插件如何透传。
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

const url = `${API_ORIGIN}${PATH_INFERENCE}`;
const headers = await signedHeaders({ ...account, method: "POST", url });
headers.set("content-type", "application/json");

const res = await fetch(url, {
  method: "POST",
  headers,
  body: JSON.stringify({
    model: "free",
    max_tokens: 800,
    stream: true,
    thinking: { type: "enabled", budget_tokens: 400 },
    messages: [{ role: "user", content: "3.11 和 3.8 哪个大？简短说明。" }],
  }),
});

console.log("status:", res.status);

const reader = res.body.getReader();
const decoder = new TextDecoder();
let buffer = "";
const seenTypes = new Set();
let chunks = 0;

while (chunks < 60) {
  const { done, value } = await reader.read();
  if (done) break;
  buffer += decoder.decode(value, { stream: true });
  chunks += 1;
}

reader.cancel().catch(() => {});

for (const line of buffer.split("\n")) {
  const match = line.match(/^data: (.*)$/);
  if (!match) continue;
  try {
    const event = JSON.parse(match[1]);
    if (event.type) seenTypes.add(event.type);
    if (event.delta?.type) seenTypes.add(`delta:${event.delta.type}`);
  } catch {}
}

console.log("event types:", [...seenTypes].join(", "));
console.log("--- first 1200 chars ---");
console.log(buffer.slice(0, 1200));
