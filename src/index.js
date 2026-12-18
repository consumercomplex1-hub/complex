const ALLOWED_COINS = new Set(["btc", "usdt", "usdc"]);

function timingSafeEqualHex(a, b) {
  const hexRegex = /^[0-9a-f]+$/;
  if (
    typeof a !== "string" ||
    typeof b !== "string" ||
    a.length !== b.length ||
    a.length === 0 ||
    !hexRegex.test(a) ||
    !hexRegex.test(b)
  ) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function sortObjectKeys(value) {
  if (Array.isArray(value)) {
    return value.map(sortObjectKeys);
  }
  if (value !== null && typeof value === "object") {
    const sorted = {};
    for (const key of Object.keys(value).sort()) {
      sorted[key] = sortObjectKeys(value[key]);
    }
    return sorted;
  }
  return value;
}

async function computeHmacSha512Hex(secret, message) {
  const encoder = new TextEncoder();
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-512" },
    false,
    ["sign"]
  );
  const signatureBuffer = await crypto.subtle.sign(
    "HMAC",
    cryptoKey,
    encoder.encode(message)
  );
  return Array.from(new Uint8Array(signatureBuffer))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function fetchOrderByOrderId(env, orderId) {
  const url = new URL(`${env.SUPABASE_URL}/rest/v1/orders`);
  url.searchParams.set("order_id", `eq.${orderId}`);
  url.searchParams.set("select", "*");
  url.searchParams.set("limit", "1");

  const res = await fetch(url.toString(), {
    method: "GET",
    headers: {
      apikey: env.SUPABASE_SECRET_KEY,
      Authorization: `Bearer ${env.SUPABASE_SECRET_KEY}`,
      Accept: "application/json",
    },
  });

  if (!res.ok) {
    throw new Error(`Supabase order lookup failed (${res.status}): ${await res.text()}`);
  }

  const rows = await res.json();
  return rows[0] ?? null;
}

async function updateOrderStatus(env, orderId, patch) {
  const url = new URL(`${env.SUPABASE_URL}/rest/v1/orders`);
  url.searchParams.set("order_id", `eq.${orderId}`);

  const res = await fetch(url.toString(), {
    method: "PATCH",
    headers: {
      apikey: env.SUPABASE_SECRET_KEY,
      Authorization: `Bearer ${env.SUPABASE_SECRET_KEY}`,
      "Content-Type": "application/json",
      Prefer: "return=minimal",
    },
    body: JSON.stringify(patch),
  });

  if (!res.ok) {
    throw new Error(`Supabase order update failed (${res.status}): ${await res.text()}`);
  }
}

async function activateSubscription(env, order) {
  if (!order.user_id) {
    return;
  }

  const now = new Date();
  const periodEnd = new Date(now.getTime() + 30 * 24 * 60 * 60 * 1000);
  const url = new URL(`${env.SUPABASE_URL}/rest/v1/subscriptions`);
  url.searchParams.set("on_conflict", "user_id");

  const res = await fetch(url.toString(), {
    method: "POST",
    headers: {
      apikey: env.SUPABASE_SECRET_KEY,
      Authorization: `Bearer ${env.SUPABASE_SECRET_KEY}`,
      "Content-Type": "application/json",
      Prefer: "resolution=merge-duplicates,return=minimal",
    },
    body: JSON.stringify({
      user_id: order.user_id,
      plan: "standard",
      status: "active",
      current_period_start: now.toISOString(),
      current_period_end: periodEnd.toISOString(),
      last_order_id: order.order_id,
      updated_at: now.toISOString(),
    }),
  });

  if (!res.ok) {
    throw new Error(`Supabase subscription upsert failed (${res.status}): ${await res.text()}`);
  }
}

async function handleNowPaymentsWebhook(request, env) {
  if (request.method !== "POST") {
    return new Response("Method Not Allowed", { status: 405 });
  }

  const signatureHeader = request.headers.get("x-nowpayments-sig")?.trim().toLowerCase();
  if (!signatureHeader) {
    return new Response("Missing signature", { status: 401 });
  }

  const rawBody = await request.text();
  if (!rawBody) {
    return new Response("Empty body", { status: 400 });
  }

  let parsed;
  try {
    parsed = JSON.parse(rawBody);
  } catch {
    return new Response("Invalid JSON", { status: 400 });
  }

  const sortedPayloadString = JSON.stringify(sortObjectKeys(parsed));
  const expectedFromSorted = await computeHmacSha512Hex(
    env.NOWPAYMENTS_IPN_SECRET,
    sortedPayloadString
  );
  const expectedFromRaw = await computeHmacSha512Hex(
    env.NOWPAYMENTS_IPN_SECRET,
    rawBody
  );

  const isValidSig =
    timingSafeEqualHex(signatureHeader, expectedFromSorted) ||
    timingSafeEqualHex(signatureHeader, expectedFromRaw);

  if (!isValidSig) {
    return new Response("Invalid signature", { status: 401 });
  }

  const orderId = typeof parsed.order_id === "string" ? parsed.order_id.trim() : "";
  if (!orderId) {
    return new Response("Missing order_id", { status: 400 });
  }

  const payCurrency =
    typeof parsed.pay_currency === "string" ? parsed.pay_currency.trim().toLowerCase() : "";
  const normalizedCoin = payCurrency.startsWith("usdt")
    ? "usdt"
    : payCurrency.startsWith("usdc")
      ? "usdc"
      : payCurrency;

  if (!ALLOWED_COINS.has(normalizedCoin)) {
    return new Response("Unsupported currency", { status: 400 });
  }

  const order = await fetchOrderByOrderId(env, orderId);
  if (!order) {
    return new Response("Order not found", { status: 404 });
  }

  if (order.status === "finished" || order.status === "paid") {
    return new Response(JSON.stringify({ ok: true, idempotent: true }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  }

  const status = (parsed.payment_status ?? "unknown").toLowerCase();
  const nextStatus =
    status === "finished" || status === "confirmed"
      ? "paid"
      : status === "partially_paid"
        ? "partially_paid"
        : status === "failed" || status === "expired" || status === "refunded"
          ? status
          : "pending";

  await updateOrderStatus(env, orderId, {
    status: nextStatus,
    nowpayments_payment_id:
      parsed.payment_id !== undefined ? String(parsed.payment_id) : order.nowpayments_payment_id,
    pay_currency: payCurrency || null,
    actually_paid: parsed.actually_paid ?? null,
    updated_at: new Date().toISOString(),
  });

  if (nextStatus === "paid") {
    await activateSubscription(env, order);
  }

  return new Response(JSON.stringify({ ok: true, order_id: orderId, status: nextStatus }), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  });
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (url.pathname === "/api/webhooks/nowpayments") {
      return handleNowPaymentsWebhook(request, env);
    }

    return new Response("OK", { status: 200 });
  },
};
