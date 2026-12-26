// 验证：宿主传入已 abort 或跨上下文的 signal 时，pollDeviceToken 的行为。
import { pollDeviceToken, requestDeviceCode } from "../lib/freecode.mjs";

const device = await requestDeviceCode();
console.log("device:", device.userCode);

console.log("\n=== A. 正常 signal ===");
const ctlA = new AbortController();
console.log(
  JSON.stringify(
    await pollDeviceToken("probe", { intervalSeconds: 1, expiresIn: 3, signal: ctlA.signal,
      onProgress: (m) => console.log("   ", m) }),
  ),
);

console.log("\n=== B. 已 abort 的 signal ===");
const ctlB = new AbortController();
ctlB.abort();
console.log(
  JSON.stringify(
    await pollDeviceToken("probe", { intervalSeconds: 1, expiresIn: 3, signal: ctlB.signal,
      onProgress: (m) => console.log("   ", m) }),
  ),
);

console.log("\n=== C. signal 传入第二个位置参数（宿主 auto 模式） ===");
const ctlC = new AbortController();
// 宿主调用形如 callback(code, ctx, ctx.signal)
console.log(
  JSON.stringify(
    await pollDeviceToken("probe", { intervalSeconds: 1, expiresIn: 3, signal: ctlC.signal,
      onProgress: (m) => console.log("   ", m) }),
  ),
);
