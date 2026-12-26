// 探测 freecode 上游暴露的额度端点，找官方客户端显示的百分比。
import {
  API_ORIGIN,
  registerDevice,
  signedHeaders,
} from "../lib/freecode.mjs";
import { readFileSync } from "node:fs";

const cred = JSON.parse(readFileSync("./freecode-credential.json", "utf8"));
const account = {
  accessToken: cred.accessToken,
  dpopJwk: cred.dpopJwk,
  machineSeed: cred.machineSeed,
  installation: cred.installation,
  machineIdentity: cred.machineIdentity,
};

const reg = await registerDevice(account);
console.log("get-session:", reg.status);

const paths = [
  "/api/workspace/usage",
  "/api/workspace/credits",
  "/api/workspace/limits",
  "/api/workspace/quota",
  "/api/workspace/plan",
  "/api/workspace/subscription",
  "/api/workspace/account",
  "/api/workspace/account-slots",
  "/api/workspace/entitlements",
  "/api/usage",
  "/api/quota",
  "/api/credits",
  "/api/me",
  "/api/account",
];

for (const p of paths) {
  const url = `${API_ORIGIN}${p}`;
  try {
    const headers = await signedHeaders({ ...account, method: "GET", url });
    const res = await fetch(url, { headers });
    const text = await res.text();
    const tag = res.ok ? "OK " : `${res.status}`;
    console.log(`${tag} ${p}  ${text.slice(0, 200)}`);
  } catch (error) {
    console.log(`ERR ${p}  ${error?.message}`);
  }
}
