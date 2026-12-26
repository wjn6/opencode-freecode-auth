// 复现 pollDeviceToken 的 fetch failed，打印完整错误链。
import { pollDeviceToken, requestDeviceCode } from "../lib/freecode.mjs";

const device = await requestDeviceCode();
console.log("device_code ok:", device.userCode);
console.log("verify:", device.verificationUriComplete);

console.log("\n=== 用一个假 device_code 轮询，观察网络错误细节 ===");
const result = await pollDeviceToken("probe-invalid-code", {
  intervalSeconds: 1,
  expiresIn: 8,
  onProgress: (m) => console.log("  progress:", m),
});
console.log("\nresult:", JSON.stringify(result));
