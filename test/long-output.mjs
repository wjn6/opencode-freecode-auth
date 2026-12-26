// 长输出与缓存观测：用 Node 发请求，避免 PowerShell 管道破坏 UTF-8。
import { readFileSync, writeFileSync } from "node:fs";

const key = process.argv[2];
const base = process.argv[3] ?? "http://127.0.0.1:3065";

const prompt =
  "请背诵《唐诗三百首》里的这五首，逐首给出题目、作者、全文：\n" +
  "1. 李白《静夜思》\n2. 王之涣《登鹳雀楼》\n3. 孟浩然《春晓》\n" +
  "4. 王维《相思》\n5. 王维《鹿柴》";

async function chat(messages, maxTokens, extra = {}) {
  const res = await fetch(`${base}/v1/chat/completions`, {
    method: "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${key}` },
    body: JSON.stringify({ model: "free", messages, max_tokens: maxTokens, ...extra }),
  });
  const text = await res.text();
  if (!res.ok) return { status: res.status, text };
  return { status: res.status, json: JSON.parse(text) };
}

console.log("=== 第一次：长输出 ===");
const first = await chat([{ role: "user", content: prompt }], 2000);
if (first.json) {
  const j = first.json;
  console.log("finish_reason:", j.choices[0].finish_reason);
  console.log("usage:", JSON.stringify(j.usage));
  const content = j.choices[0].message.content;
  console.log("chars:", content.length);
  console.log("--- 正文 ---");
  console.log(content);
  writeFileSync("./poem-output.txt", content, "utf8");
} else {
  console.log("ERROR", first.status, first.text.slice(0, 300));
}

console.log("\n=== 第二次：相同前缀，观察缓存 ===");
const second = await chat(
  [
    { role: "user", content: prompt },
    { role: "assistant", content: "（略）" },
    { role: "user", content: "再补一首《出塞》，作者王昌龄。" },
  ],
  800,
);
if (second.json) {
  console.log("usage:", JSON.stringify(second.json.usage));
  console.log(second.json.choices[0].message.content.slice(0, 400));
} else {
  console.log("ERROR", second.status, second.text.slice(0, 300));
}

console.log("\n=== 第三次：超长重复前缀（拉高 prompt_tokens） ===");
const longPrefix = ("The quick brown fox jumps over the lazy dog. ").repeat(400);
const third = await chat(
  [
    { role: "user", content: longPrefix + "\n\n上面这段英文重复了多少次？只回答数字。" },
  ],
  64,
);
if (third.json) {
  console.log("usage:", JSON.stringify(third.json.usage));
  console.log("answer:", third.json.choices[0].message.content);
} else {
  console.log("ERROR", third.status, third.text.slice(0, 300));
}
