// 验证超限时的行为：是 413 报错，还是静默截断后答非所问。
const key = process.argv[2] ?? "sk-a2a-78bdc9d566bf67dfad1620a4abe82cc4";
const base = "http://127.0.0.1:3065";
const model = "deepseek-4.1-flash-12-14";

async function chat(messages, extra = {}) {
  const res = await fetch(`${base}/v1/chat/completions`, {
    method: "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${key}` },
    body: JSON.stringify({ model, messages, ...extra }),
  });
  const text = await res.text();
  let body;
  try {
    body = JSON.parse(text);
  } catch {}
  return { status: res.status, body, text };
}

// 长前缀 + 末尾埋一个只有看到全文才答得出的问题
const marker = "ZZZ-7731-QQ";
const filler = ("alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima ").repeat(60000);

console.log("=== 超长输入：末尾埋点能否被看到 ===");
const r = await chat(
  [
    {
      role: "user",
      content: `${filler}\n\n本文最开头出现了一个特殊编号，形如 ZZZ-0000-XX。请原样复述这个编号。`,
    },
  ],
  { max_tokens: 64 },
);
console.log("status:", r.status);
console.log("prompt_tokens:", r.body?.usage?.prompt_tokens);
console.log("finish:", r.body?.choices?.[0]?.finish_reason);
console.log("answer:", JSON.stringify(r.body?.choices?.[0]?.message?.content ?? r.text.slice(0, 200)));

console.log("\n=== 对照：短输入同问题 ===");
const r2 = await chat(
  [{ role: "user", content: `${marker}\n\n请原样复述上面的编号。` }],
  { max_tokens: 64 },
);
console.log("answer:", JSON.stringify(r2.body?.choices?.[0]?.message?.content ?? ""));
