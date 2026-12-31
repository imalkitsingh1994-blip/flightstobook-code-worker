const FORWARD_TO = "imalkitsingh1994@gmail.com";
const CODE_TTL_SECONDS = 1800;
const MICROSOFT_DOMAINS = [
  "microsoft.com",
  "microsoftonline.com",
  "outlook.com",
  "live.com",
  "hotmail.com",
  "office.com",
  "office365.com",
];

const CODE_PATTERNS = [
  /Security code:\s*(\d{4,8})/i,
  /security code(?: for your personal Microsoft account[^:]*)?:\s*(\d{4,8})/i,
  /sign-in code is:\s*(\d{4,8})/i,
  /sign-in code[:\s]+(\d{4,8})/i,
  /single-use code is:\s*(\d{4,8})/i,
  /single-use code[:\s]+(\d{4,8})/i,
  /your code is:\s*(\d{4,8})/i,
  /一次性代码为[:：]\s*(\d{4,8})/,
  /安全代码[:：]\s*(\d{4,8})/,
  /安全码[:：]\s*(\d{4,8})/,
];

function decodeQuotedPrintable(text) {
  return text
    .replace(/=\r?\n/g, "")
    .replace(/=([0-9A-Fa-f]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
}

function extractCode(raw) {
  const text = decodeQuotedPrintable(raw || "");
  for (const pattern of CODE_PATTERNS) {
    const match = text.match(pattern);
    if (match) return match[1];
  }
  return "";
}

function normalizeAddress(value) {
  return String(value || "").trim().toLowerCase();
}

function senderDomain(value) {
  const address = normalizeAddress(value).replace(/^<|>$/g, "");
  const at = address.lastIndexOf("@");
  return at >= 0 ? address.slice(at + 1) : address;
}

function isMicrosoftDomain(value) {
  const domain = senderDomain(value);
  return MICROSOFT_DOMAINS.some((allowed) => domain === allowed || domain.endsWith("." + allowed));
}

function headerFrom(raw) {
  const match = String(raw || "").match(/^From:\s*(.+)$/im);
  if (!match) return "";
  const angled = match[1].match(/<([^>]+)>/);
  return angled ? angled[1] : match[1];
}

function isMicrosoftMail(envelopeSender, raw) {
  return isMicrosoftDomain(envelopeSender) || isMicrosoftDomain(headerFrom(raw));
}

function authorized(request, env) {
  const expected = String(env.CODE_API_SECRET || "");
  if (!expected) return false;
  const header = request.headers.get("Authorization") || "";
  return header === `Bearer ${expected}`;
}

export default {
  async email(message, env) {
    const recipient = normalizeAddress(message.to);
    const sender = normalizeAddress(message.from);
    const raw = await new Response(message.raw).text();
    const code = extractCode(raw);

    if (code && isMicrosoftMail(sender, raw) && env.CODES) {
      await env.CODES.put(
        recipient,
        JSON.stringify({
          code,
          to: recipient,
          receivedAt: Date.now(),
        }),
        { expirationTtl: CODE_TTL_SECONDS },
      );
    }

    await message.forward(env.FORWARD_TO || FORWARD_TO);
  },

  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method !== "GET" || url.pathname !== "/code") {
      return new Response("Not found", { status: 404 });
    }
    if (!authorized(request, env)) {
      return new Response("Unauthorized", { status: 401 });
    }
    const recipient = normalizeAddress(url.searchParams.get("to"));
    if (!recipient || !recipient.includes("@")) {
      return Response.json({ found: false, error: "missing recipient" }, { status: 400 });
    }
    if (!env.CODES) {
      return Response.json({ found: false, error: "code store is not bound" }, { status: 500 });
    }
    const stored = await env.CODES.get(recipient, "json");
    if (!stored || !stored.code) {
      return Response.json({ found: false });
    }
    return Response.json({
      found: true,
      to: recipient,
      code: stored.code,
      receivedAt: stored.receivedAt || null,
    });
  },
};
