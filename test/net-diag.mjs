// 单独诊断 device token 轮询的网络失败原因。
import { createDpopProof, generateDpopKey, clientHeaders } from "../lib/freecode.mjs";

const AUTH_ORIGIN = "https://auth.freecode.sh";
const TOKEN_PATH = "/api/auth/oauth2/token";

const jwk = await generateDpopKey();
const url = `${AUTH_ORIGIN}${TOKEN_PATH}`;
const proof = await createDpopProof(jwk, "POST", url);

console.log("url:", url);
console.log("proof length:", proof.length);
console.log("proof head:", proof.slice(0, 60));

const form = new URLSearchParams({
  grant_type: "urn:ietf:params:oauth:grant-type:device_code",
  device_code: "invalid-device-code-probe",
  client_id: "freecode-cli",
});

console.log("\n=== 1. 纯 fetch（无自定义头） ===");
try {
  const r = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: form.toString(),
  });
  console.log("status:", r.status, (await r.text()).slice(0, 200));
} catch (e) {
  console.log("THREW:", e?.message, "| cause:", e?.cause?.message ?? e?.cause ?? "-");
}

console.log("\n=== 2. 带 DPoP 头 ===");
try {
  const r = await fetch(url, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      accept: "application/json",
      dpop: proof,
      ...clientHeaders(),
    },
    body: form.toString(),
  });
  console.log("status:", r.status, (await r.text()).slice(0, 300));
} catch (e) {
  console.log("THREW:", e?.message, "| cause:", e?.cause?.message ?? e?.cause ?? "-");
}

console.log("\n=== 3. 检查 clientHeaders 内容 ===");
const h = clientHeaders();
for (const [k, v] of Object.entries(h)) {
  console.log(`  ${k}: ${JSON.stringify(v)}`);
  if (/[^\x20-\x7e]/.test(String(v))) console.log("    !! 含非 ASCII 字符，会导致 fetch 失败");
}
