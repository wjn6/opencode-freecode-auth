// 会话粘性 + 缓存验证：用固定 x-session-id 打两次，观察上游 cached_tokens。
import { randomUUID } from "node:crypto";

const key = process.argv[2];
const base = process.argv[3] ?? "http://127.0.0.1:3065";
const sessionId = `cachetest-${randomUUID().slice(0, 8)}`;

// 足够长的前缀，让上游有理由建缓存
const preamble = [
  "你是一个严谨的助手。以下是一段需要记住的参考材料，后面的问题都基于它。",
  "",
  "【材料】",
  ...Array.from({ length: 60 }, (_, i) =>
    `${i + 1}. 第 ${i + 1} 条记录：编号 ${String(i + 1).padStart(3, "0")}，` +
    `状态正常，归属华北节点，校验值 ${(i * 2654435761 % 100000).toString(16).padStart(6, "0")}。`,
  ),
].join("\n");

async function call(label, question, session) {
  const res = await fetch(`${base}/v1/chat/completions`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      authorization: `Bearer ${key}`,
      ...(session ? { "x-session-id": session } : {}),
    },
    body: JSON.stringify({
      model: "free",
      max_tokens: 64,
      messages: [
        { role: "user", content: `${preamble}\n\n问题：${question}` },
      ],
    }),
  });
  const text = await res.text();
  if (!res.ok) {
    console.log(`[${label}] ${res.status} ${text.slice(0, 200)}`);
    return null;
  }
  const body = JSON.parse(text);
  const usage = body.usage ?? {};
  console.log(
    `[${label}] prompt=${usage.prompt_tokens} cached=${usage.prompt_tokens_details?.cached_tokens} ` +
      `cache_creation=${usage.cache_creation_input_tokens} answer=${JSON.stringify(
        (body.choices?.[0]?.message?.content ?? "").slice(0, 40),
      )}`,
  );
  return usage;
}

console.log("session:", sessionId);
console.log("preamble chars:", preamble.length);

await call("1st 同会话", "第 7 条记录的校验值是多少？", sessionId);
await new Promise((r) => setTimeout(r, 1500));
await call("2nd 同会话", "第 42 条记录的校验值是多少？", sessionId);
await new Promise((r) => setTimeout(r, 1500));
await call("3rd 同会话", "材料一共多少条记录？", sessionId);
await new Promise((r) => setTimeout(r, 1500));
await call("4th 无会话头", "材料一共多少条记录？", null);
