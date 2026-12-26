// 设备码登录端到端验证：申请 → 打印链接 → 轮询 → 保存凭据。
import { writeFileSync, readFileSync, existsSync } from "node:fs";
import {
  pollDeviceToken,
  requestDeviceCode,
  tokenExpiry,
} from "../lib/freecode.mjs";

const device = await requestDeviceCode();

console.log("=== 请打开以下链接完成授权 ===");
console.log(device.verificationUriComplete);
console.log(`用户码：${device.userCode}`);
console.log(`有效期：${Math.round(device.expiresIn / 60)} 分钟`);
console.log("等待中...\n");

const result = await pollDeviceToken(device.deviceCode, {
  intervalSeconds: device.intervalSeconds,
  expiresIn: device.expiresIn,
  onProgress: (message) => console.log("  poll:", message),
});

if (!result.ok) {
  console.log("FAILED:", result.error);
  process.exit(2);
}

const exp = tokenExpiry(result.accessToken);
console.log("=== AUTHORIZED ===");
console.log("accessToken:", result.accessToken.slice(0, 24) + "...");
console.log("expiresAt  :", exp ? new Date(exp).toISOString() : "-");
console.log("has refresh:", Boolean(result.refreshToken));
console.log("dpopJwk    :", result.dpopJwk.kty, result.dpopJwk.crv);

// 合并进已有凭据（保留 machineSeed 等）
const path = "./freecode-credential.json";
let next = {
  accessToken: result.accessToken,
  refreshToken: result.refreshToken,
  tokenType: "DPoP",
  expiresAt: exp ? Math.floor(exp / 1000) : 0,
  dpopJwk: result.dpopJwk,
  flow: "device",
};

if (existsSync(path)) {
  try {
    const old = JSON.parse(readFileSync(path, "utf8"));
    if (old.machineSeed) next.machineSeed = old.machineSeed;
    if (old.installation) next.installation = old.installation;
    if (old.machineIdentity) next.machineIdentity = old.machineIdentity;
  } catch {}
}

writeFileSync(path, JSON.stringify(next, null, 2));
console.log("\nwritten:", path);
