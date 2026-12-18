const ALLOWED_COINS = new Set(["btc", "usdt", "usdc"]);
const PLAN_DAYS = {
  standard: 30,
  monthly: 30,
  quarterly: 90,
};
const PLAN_PRICES_USD = {
  standard: 10,
  monthly: 10,
  quarterly: 25,
};

function corsHeaders(request) {
  const origin = request.headers.get("Origin") || "*";
  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Vary": "Origin",
  };
}

function jsonResponse(request, data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      ...corsHeaders(request),
      ...extraHeaders,
    },
  });
}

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

function supabaseHeaders(env, extra = {}) {
  return {
    apikey: env.SUPABASE_SECRET_KEY,
    Authorization: `Bearer ${env.SUPABASE_SECRET_KEY}`,
    Accept: "application/json",
    ...extra,
  };
}

async function getAuthenticatedUser(request, env) {
  const authHeader = request.headers.get("Authorization") || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
  if (!token) {
    return null;
  }

  const res = await fetch(`${env.SUPABASE_URL}/auth/v1/user`, {
    headers: {
      apikey: env.SUPABASE_SECRET_KEY,
      Authorization: `Bearer ${token}`,
    },
  });

  if (!res.ok) {
    return null;
  }

  return res.json();
}

async function fetchOrderByOrderId(env, orderId) {
  const url = new URL(`${env.SUPABASE_URL}/rest/v1/orders`);
  url.searchParams.set("order_id", `eq.${orderId}`);
  url.searchParams.set("select", "*");
  url.searchParams.set("limit", "1");

  const res = await fetch(url.toString(), {
    method: "GET",
    headers: supabaseHeaders(env),
  });

  if (!res.ok) {
    throw new Error(`Supabase order lookup failed (${res.status}): ${await res.text()}`);
  }

  const rows = await res.json();
  return rows[0] ?? null;
}

async function insertOrder(env, orderRow) {
  const url = new URL(`${env.SUPABASE_URL}/rest/v1/orders`);
  const res = await fetch(url.toString(), {
    method: "POST",
    headers: supabaseHeaders(env, {
      "Content-Type": "application/json",
      Prefer: "return=representation",
    }),
    body: JSON.stringify(orderRow),
  });

  if (!res.ok) {
    throw new Error(`Supabase order insert failed (${res.status}): ${await res.text()}`);
  }

  const rows = await res.json();
  return rows[0];
}

async function updateOrderStatus(env, orderId, patch) {
  const url = new URL(`${env.SUPABASE_URL}/rest/v1/orders`);
  url.searchParams.set("order_id", `eq.${orderId}`);

  const res = await fetch(url.toString(), {
    method: "PATCH",
    headers: supabaseHeaders(env, {
      "Content-Type": "application/json",
      Prefer: "return=minimal",
    }),
    body: JSON.stringify(patch),
  });

  if (!res.ok) {
    throw new Error(`Supabase order update failed (${res.status}): ${await res.text()}`);
  }
}

async function fetchSubscriptionByUserId(env, userId) {
  const url = new URL(`${env.SUPABASE_URL}/rest/v1/subscriptions`);
  url.searchParams.set("user_id", `eq.${userId}`);
  url.searchParams.set("select", "*");
  url.searchParams.set("limit", "1");

  const res = await fetch(url.toString(), {
    method: "GET",
    headers: supabaseHeaders(env),
  });

  if (!res.ok) {
    throw new Error(`Supabase subscription lookup failed (${res.status}): ${await res.text()}`);
  }

  const rows = await res.json();
  return rows[0] ?? null;
}

async function activateSubscription(env, order) {
  if (!order.user_id) {
    return;
  }

  const plan = PLAN_DAYS[order.plan] ? order.plan : "standard";
  const days = PLAN_DAYS[plan];
  const now = new Date();
  const existing = await fetchSubscriptionByUserId(env, order.user_id);

  const existingEnd = existing?.current_period_end ? new Date(existing.current_period_end) : null;
  const baseStart =
    existingEnd && !Number.isNaN(existingEnd.getTime()) && existingEnd > now
      ? existingEnd
      : now;

  const periodStart = existing?.status === "active" && existing?.current_period_start
    ? existing.current_period_start
    : now.toISOString();
  const periodEnd = new Date(baseStart.getTime() + days * 24 * 60 * 60 * 1000);

  const url = new URL(`${env.SUPABASE_URL}/rest/v1/subscriptions`);
  url.searchParams.set("on_conflict", "user_id");

  const res = await fetch(url.toString(), {
    method: "POST",
    headers: supabaseHeaders(env, {
      "Content-Type": "application/json",
      Prefer: "resolution=merge-duplicates,return=minimal",
    }),
    body: JSON.stringify({
      user_id: order.user_id,
      plan,
      status: "active",
      current_period_start: periodStart,
      current_period_end: periodEnd.toISOString(),
      last_order_id: order.order_id,
      updated_at: now.toISOString(),
    }),
  });

  if (!res.ok) {
    throw new Error(`Supabase subscription upsert failed (${res.status}): ${await res.text()}`);
  }
}

async function handleCreateOrder(request, env) {
  const user = await getAuthenticatedUser(request, env);
  if (!user?.id) {
    return jsonResponse(request, { error: "Unauthorized" }, 401);
  }

  let body = {};
  try {
    body = await request.json();
  } catch {
    return jsonResponse(request, { error: "Invalid JSON" }, 400);
  }

  const plan = PLAN_PRICES_USD[body.plan] ? body.plan : "standard";
  const amountUsd = PLAN_PRICES_USD[plan];
  const orderId = `ord_${crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`;
  const requestUrl = new URL(request.url);

  const created = await insertOrder(env, {
    order_id: orderId,
    user_id: user.id,
    plan,
    status: "pending",
    expected_currency: "usd",
    expected_amount: amountUsd,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  });

  let invoiceUrl = null;
  let invoiceId = null;

  if (env.NOWPAYMENTS_API_KEY) {
    const npRes = await fetch("https://api.nowpayments.io/v1/invoice", {
      method: "POST",
      headers: {
        "x-api-key": env.NOWPAYMENTS_API_KEY,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        price_amount: amountUsd,
        price_currency: "usd",
        order_id: orderId,
        order_description: `COMPLEX ${plan} subscription`,
        ipn_callback_url: `${requestUrl.origin}/api/webhooks/nowpayments`,
        success_url: body.success_url || `${requestUrl.origin}/?checkout=success`,
        cancel_url: body.cancel_url || `${requestUrl.origin}/?checkout=cancelled`,
      }),
    });

    if (!npRes.ok) {
      return jsonResponse(
        request,
        { error: "Failed to create payment invoice", details: await npRes.text() },
        502
      );
    }

    const invoice = await npRes.json();
    invoiceUrl = invoice.invoice_url ?? null;
    invoiceId = invoice.id ?? null;
  }

  return jsonResponse(request, {
    order_id: created.order_id,
    plan,
    amount_usd: amountUsd,
    invoice_id: invoiceId,
    invoice_url: invoiceUrl,
  });
}

async function handleEntitlement(request, env) {
  const user = await getAuthenticatedUser(request, env);
  if (!user?.id) {
    return jsonResponse(request, { error: "Unauthorized" }, 401);
  }

  const sub = await fetchSubscriptionByUserId(env, user.id);
  const now = Date.now();
  const endMs = sub?.current_period_end ? Date.parse(sub.current_period_end) : 0;
  const entitled = Boolean(sub && sub.status === "active" && endMs > now);

  return jsonResponse(request, {
    entitled,
    subscription: sub
      ? {
          plan: sub.plan,
          status: sub.status,
          current_period_start: sub.current_period_start,
          current_period_end: sub.current_period_end,
        }
      : null,
  });
}

async function fetchCachedTmdb(request, env, ctx, path, searchParams = {}, ttlSeconds = 3600) {
  const tmdbUrl = new URL(`https://api.themoviedb.org/3${path}`);
  for (const [k, v] of Object.entries(searchParams)) {
    if (v !== undefined && v !== null && v !== "") {
      tmdbUrl.searchParams.set(k, String(v));
    }
  }
  if (!env.TMDB_READ_ACCESS_TOKEN && env.TMDB_API_KEY) {
    tmdbUrl.searchParams.set("api_key", env.TMDB_API_KEY);
  }

  const cacheKey = new Request(tmdbUrl.toString(), { method: "GET" });
  const cache = caches.default;
  const cached = await cache.match(cacheKey);
  if (cached) {
    const body = await cached.text();
    return new Response(body, {
      status: cached.status,
      headers: {
        "Content-Type": "application/json",
        "X-Cache": "HIT",
        ...corsHeaders(request),
      },
    });
  }

  const headers = { Accept: "application/json" };
  if (env.TMDB_READ_ACCESS_TOKEN) {
    headers.Authorization = `Bearer ${env.TMDB_READ_ACCESS_TOKEN}`;
  }

  const res = await fetch(tmdbUrl.toString(), { headers });
  const text = await res.text();

  if (res.ok) {
    const cacheRes = new Response(text, {
      status: 200,
      headers: {
        "Content-Type": "application/json",
        "Cache-Control": `public, max-age=${ttlSeconds}`,
      },
    });
    ctx.waitUntil(cache.put(cacheKey, cacheRes));
  }

  return new Response(text, {
    status: res.status,
    headers: {
      "Content-Type": "application/json",
      "X-Cache": "MISS",
      ...corsHeaders(request),
    },
  });
}

async function handleSubtitles(request, env) {
  const url = new URL(request.url);
  const tmdbId = url.searchParams.get("tmdb_id");
  const lang = url.searchParams.get("languages") || "en";

  if (!tmdbId) {
    return jsonResponse(request, { error: "tmdb_id is required" }, 400);
  }

  const osUrl = new URL("https://api.opensubtitles.com/api/v1/subtitles");
  osUrl.searchParams.set("tmdb_id", tmdbId);
  osUrl.searchParams.set("languages", lang);

  const headers = { Accept: "application/json" };
  if (env.OPENSUBTITLES_API_KEY) {
    headers["Api-Key"] = env.OPENSUBTITLES_API_KEY;
  }

  const res = await fetch(osUrl.toString(), { headers });
  const text = await res.text();

  return new Response(text, {
    status: res.status,
    headers: {
      "Content-Type": "application/json",
      ...corsHeaders(request),
    },
  });
}

let openSubtitlesToken = null;
let openSubtitlesTokenExpiresAt = 0;
let openSubtitlesLoginPromise = null;

async function getOpenSubtitlesToken(env) {
  if (openSubtitlesToken && Date.now() < openSubtitlesTokenExpiresAt - 60_000) {
    return openSubtitlesToken;
  }
  if (openSubtitlesLoginPromise) return openSubtitlesLoginPromise;
  openSubtitlesLoginPromise = (async () => {
    const response = await fetch("https://api.opensubtitles.com/api/v1/login", {
      method: "POST",
      headers: {
        "Api-Key": env.OPENSUBTITLES_API_KEY,
        "User-Agent": env.OPENSUBTITLES_USER_AGENT || "complex",
        Accept: "application/json",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        username: env.OPENSUBTITLES_USERNAME,
        password: env.OPENSUBTITLES_PASSWORD,
      }),
    });
    if (!response.ok) throw new Error(`OpenSubtitles login failed (${response.status})`);
    const result = await response.json();
    if (!result.token) throw new Error("OpenSubtitles login returned no token");
    openSubtitlesToken = result.token;
    openSubtitlesTokenExpiresAt = Date.now() + 23 * 60 * 60 * 1000;
    return openSubtitlesToken;
  })();
  try {
    return await openSubtitlesLoginPromise;
  } finally {
    openSubtitlesLoginPromise = null;
  }
}

async function handleSubtitleDownload(request, env) {
  const user = await getAuthenticatedUser(request, env);
  if (!user?.id) return jsonResponse(request, { error: "Unauthorized" }, 401);

  const subscription = await fetchSubscriptionByUserId(env, user.id);
  const periodEnd = subscription?.current_period_end
    ? Date.parse(subscription.current_period_end)
    : 0;
  if (subscription?.status !== "active" || !Number.isFinite(periodEnd) || periodEnd <= Date.now()) {
    return jsonResponse(request, { error: "Active subscription required" }, 403);
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse(request, { error: "Invalid JSON" }, 400);
  }
  const fileId = body?.file_id;
  if (!(typeof fileId === "string" || (typeof fileId === "number" && Number.isSafeInteger(fileId))) || String(fileId).length === 0) {
    return jsonResponse(request, { error: "file_id is required" }, 400);
  }
  if (!env.OPENSUBTITLES_API_KEY || !env.OPENSUBTITLES_USERNAME || !env.OPENSUBTITLES_PASSWORD) {
    return jsonResponse(request, { error: "OpenSubtitles is not configured" }, 503);
  }

  const token = await getOpenSubtitlesToken(env);
  const response = await fetch("https://api.opensubtitles.com/api/v1/download", {
    method: "POST",
    headers: {
      "Api-Key": env.OPENSUBTITLES_API_KEY,
      "User-Agent": env.OPENSUBTITLES_USER_AGENT || "complex",
      Authorization: `Bearer ${token}`,
      Accept: "application/json",
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ file_id: fileId }),
  });
  const text = await response.text();
  return new Response(text, {
    status: response.status,
    headers: { "Content-Type": "application/json", ...corsHeaders(request) },
  });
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
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders(request) });
    }

    const url = new URL(request.url);

    try {
      if (url.pathname === "/api/webhooks/nowpayments") {
        return handleNowPaymentsWebhook(request, env);
      }

      if (url.pathname === "/api/orders/create" && request.method === "POST") {
        return await handleCreateOrder(request, env);
      }

      if (url.pathname === "/api/entitlement" && request.method === "GET") {
        return await handleEntitlement(request, env);
      }

      if (url.pathname === "/api/subtitles/download" && request.method === "POST") {
        return await handleSubtitleDownload(request, env);
      }

      if (url.pathname === "/api/catalog/trending" && request.method === "GET") {
        return await fetchCachedTmdb(request, env, ctx, "/trending/all/week", {
          page: url.searchParams.get("page") || "1",
        });
      }

      if (url.pathname === "/api/catalog/search" && request.method === "GET") {
        const q = url.searchParams.get("q") || "";
        if (!q.trim()) {
          return jsonResponse(request, { error: "q is required" }, 400);
        }
        return await fetchCachedTmdb(
          request,
          env,
          ctx,
          "/search/multi",
          { query: q, page: url.searchParams.get("page") || "1" },
          600
        );
      }

      const titleMatch = url.pathname.match(/^\/api\/title\/(movie|tv)\/(\d+)$/);
      if (titleMatch && request.method === "GET") {
        const [, mediaType, id] = titleMatch;
        return await fetchCachedTmdb(
          request,
          env,
          ctx,
          `/${mediaType}/${id}`,
          { append_to_response: "credits,videos" },
          21600
        );
      }

      if (url.pathname === "/api/subtitles" && request.method === "GET") {
        return await handleSubtitles(request, env);
      }

      return jsonResponse(request, { ok: true, service: "complex-api" }, 200);
    } catch (err) {
      return jsonResponse(request, { error: err?.message || "Internal Server Error" }, 500);
    }
  },
};

