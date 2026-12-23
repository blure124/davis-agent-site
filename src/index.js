/**
 * Davis Agent - Cloudflare Worker Backend for TikTok OAuth v2 & Content Posting API
 *
 * Required Cloudflare Worker Secrets (Settings -> Variables and Secrets):
 *   - TIKTOK_CLIENT_KEY      : TikTok App Client Key
 *   - TIKTOK_CLIENT_SECRET   : TikTok App Client Secret
 *
 * Optional Variables:
 *   - SESSION_SECRET         : Random 32+ char secret for AES-GCM cookie encryption
 *                              (falls back to TIKTOK_CLIENT_SECRET if omitted)
 *   - TIKTOK_SCOPES          : Defaults to "user.info.basic,video.publish,video.upload"
 *   - TIKTOK_REDIRECT_URI    : Defaults to "<request-origin>/api/callback"
 */

const SESSION_COOKIE = "davis_tt_session";
const STATE_COOKIE = "davis_tt_state";
const DEFAULT_SCOPES = "user.info.basic,video.publish,video.upload";

const TIKTOK_AUTH_URL = "https://www.tiktok.com/v2/auth/authorize/";
const TIKTOK_TOKEN_URL = "https://open.tiktokapis.com/v2/oauth/token/";
const TIKTOK_REVOKE_URL = "https://open.tiktokapis.com/v2/oauth/revoke/";
const TIKTOK_USER_INFO_URL =
  "https://open.tiktokapis.com/v2/user/info/?fields=open_id,union_id,avatar_url,display_name";
const TIKTOK_CREATOR_INFO_URL =
  "https://open.tiktokapis.com/v2/post/publish/creator_info/query/";
const TIKTOK_DIRECT_INIT_URL =
  "https://open.tiktokapis.com/v2/post/publish/video/init/";
const TIKTOK_INBOX_INIT_URL =
  "https://open.tiktokapis.com/v2/post/publish/inbox/video/init/";
const TIKTOK_STATUS_URL =
  "https://open.tiktokapis.com/v2/post/publish/status/fetch/";

const MIN_CHUNK_SIZE = 5 * 1024 * 1024; // 5 MB
const MAX_CHUNK_SIZE = 64 * 1024 * 1024; // 64 MB
const DEFAULT_CHUNK_SIZE = 10 * 1024 * 1024; // 10 MB

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    try {
      if (path === "/api/auth/tiktok" && request.method === "GET") {
        return await handleAuthStart(request, env, url);
      }
      if (path === "/api/callback" && request.method === "GET") {
        return await handleAuthCallback(request, env, url);
      }
      if (path === "/api/auth/logout" && request.method === "POST") {
        return await handleLogout(request, env);
      }
      if (path === "/api/me" && request.method === "GET") {
        return await handleMe(request, env);
      }
      if (path === "/api/publish/init" && request.method === "POST") {
        return await handlePublishInit(request, env);
      }
      if (path === "/api/publish/upload" && request.method === "PUT") {
        return await handlePublishUpload(request, env);
      }
      if (path === "/api/publish/status" && request.method === "POST") {
        return await handlePublishStatus(request, env);
      }
      if (path === "/api/health" && request.method === "GET") {
        return jsonResponse({
          ok: true,
          configured: Boolean(env.TIKTOK_CLIENT_KEY && env.TIKTOK_CLIENT_SECRET),
        });
      }
      if (path.startsWith("/api/")) {
        return jsonResponse({ error: "API route not found" }, 404);
      }
    } catch (err) {
      return jsonResponse(
        {
          error: "Internal server error",
          message: err instanceof Error ? err.message : String(err),
        },
        500
      );
    }

    return env.ASSETS.fetch(request);
  },
};

function getRedirectUri(env, url) {
  return env.TIKTOK_REDIRECT_URI || `${url.origin}/api/callback`;
}

function getEncryptionSecret(env) {
  const secret = env.SESSION_SECRET || env.TIKTOK_CLIENT_SECRET;
  if (!secret) {
    throw new Error("Missing TIKTOK_CLIENT_SECRET or SESSION_SECRET in Worker secrets.");
  }
  return secret;
}

function assertTikTokEnv(env) {
  if (!env.TIKTOK_CLIENT_KEY || !env.TIKTOK_CLIENT_SECRET) {
    throw new Error(
      "Missing TIKTOK_CLIENT_KEY or TIKTOK_CLIENT_SECRET in Cloudflare Worker secrets."
    );
  }
}

async function handleAuthStart(request, env, url) {
  assertTikTokEnv(env);

  const scopes = (env.TIKTOK_SCOPES || DEFAULT_SCOPES)
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
    .join(",");

  const state = crypto.randomUUID().replace(/-/g, "");
  const redirectUri = getRedirectUri(env, url);

  const authUrl = new URL(TIKTOK_AUTH_URL);
  authUrl.searchParams.set("client_key", env.TIKTOK_CLIENT_KEY);
  authUrl.searchParams.set("scope", scopes);
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("redirect_uri", redirectUri);
  authUrl.searchParams.set("state", state);

  const headers = new Headers({
    Location: authUrl.toString(),
  });
  headers.append("Set-Cookie", buildCookie(STATE_COOKIE, state, 600));

  return new Response(null, { status: 302, headers });
}

async function handleAuthCallback(request, env, url) {
  assertTikTokEnv(env);

  const error = url.searchParams.get("error");
  const errorDesc = url.searchParams.get("error_description");
  if (error) {
    return redirectWithClearState(
      `/app.html?auth_error=${encodeURIComponent(errorDesc || error)}`
    );
  }

  const code = url.searchParams.get("code");
  const state = url.searchParams.get("state");
  const savedState = getCookie(request, STATE_COOKIE);

  if (!code) {
    return redirectWithClearState(
      `/app.html?auth_error=${encodeURIComponent("Missing authorization code from TikTok.")}`
    );
  }
  if (!state || !savedState || state !== savedState) {
    return redirectWithClearState(
      `/app.html?auth_error=${encodeURIComponent("Invalid OAuth state. Please try connecting again.")}`
    );
  }

  const redirectUri = getRedirectUri(env, url);
  const body = new URLSearchParams({
    client_key: env.TIKTOK_CLIENT_KEY,
    client_secret: env.TIKTOK_CLIENT_SECRET,
    code,
    grant_type: "authorization_code",
    redirect_uri: redirectUri,
  });

  const tokenRes = await fetch(TIKTOK_TOKEN_URL, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: body.toString(),
  });

  const tokenData = await tokenRes.json().catch(() => null);
  if (!tokenRes.ok || !tokenData || !tokenData.access_token) {
    const msg =
      tokenData?.error_description ||
      tokenData?.error ||
      `Token exchange failed (HTTP ${tokenRes.status})`;
    return redirectWithClearState(
      `/app.html?auth_error=${encodeURIComponent(msg)}`
    );
  }

  const sessionPayload = {
    access_token: tokenData.access_token,
    refresh_token: tokenData.refresh_token || "",
    open_id: tokenData.open_id || "",
    scope: tokenData.scope || "",
    expires_at: Date.now() + (Number(tokenData.expires_in) || 86400) * 1000,
    refresh_expires_at:
      Date.now() + (Number(tokenData.refresh_expires_in) || 86400 * 30) * 1000,
  };

  const encrypted = await encryptJSON(sessionPayload, getEncryptionSecret(env));
  const maxAge = Math.max(3600, Math.min(86400 * 30, Number(tokenData.refresh_expires_in) || 86400 * 7));

  const headers = new Headers({ Location: "/app.html?auth=success" });
  headers.append("Set-Cookie", buildCookie(SESSION_COOKIE, encrypted, maxAge));
  headers.append("Set-Cookie", buildCookie(STATE_COOKIE, "", 0));

  return new Response(null, { status: 302, headers });
}

async function handleLogout(request, env) {
  const session = await loadSession(request, env);
  if (session?.access_token && env.TIKTOK_CLIENT_KEY && env.TIKTOK_CLIENT_SECRET) {
    try {
      const body = new URLSearchParams({
        client_key: env.TIKTOK_CLIENT_KEY,
        client_secret: env.TIKTOK_CLIENT_SECRET,
        token: session.access_token,
      });
      await fetch(TIKTOK_REVOKE_URL, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: body.toString(),
      });
    } catch {
      // Ignore revoke network errors on logout
    }
  }

  const headers = new Headers({ "Content-Type": "application/json; charset=UTF-8" });
  headers.append("Set-Cookie", buildCookie(SESSION_COOKIE, "", 0));
  return new Response(JSON.stringify({ ok: true }), { status: 200, headers });
}

async function handleMe(request, env) {
  const { session, refreshedCookie } = await getActiveSession(request, env);
  if (!session) {
    return jsonResponse({ authenticated: false });
  }

  const headers = new Headers({ "Content-Type": "application/json; charset=UTF-8" });
  if (refreshedCookie) headers.append("Set-Cookie", refreshedCookie);

  const scopes = parseScopes(session.scope);

  // 1. Fetch User Info (uses user.info.basic)
  let user = null;
  let userError = null;
  try {
    const userRes = await fetch(TIKTOK_USER_INFO_URL, {
      method: "GET",
      headers: { Authorization: `Bearer ${session.access_token}` },
    });
    const userJson = await userRes.json().catch(() => null);
    if (userRes.ok && userJson?.error?.code === "ok") {
      user = userJson.data?.user || null;
    } else {
      userError = formatTikTokError(userJson, userRes.status);
    }
  } catch (err) {
    userError = err instanceof Error ? err.message : String(err);
  }

  // 2. Fetch Creator Info (required by TikTok UX guidelines for video.publish)
  let creatorInfo = null;
  let creatorInfoError = null;
  if (scopes.includes("video.publish")) {
    try {
      const ciRes = await fetch(TIKTOK_CREATOR_INFO_URL, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${session.access_token}`,
          "Content-Type": "application/json; charset=UTF-8",
        },
        body: "{}",
      });
      const ciJson = await ciRes.json().catch(() => null);
      if (ciRes.ok && ciJson?.error?.code === "ok") {
        creatorInfo = ciJson.data || null;
      } else {
        creatorInfoError = formatTikTokError(ciJson, ciRes.status);
      }
    } catch (err) {
      creatorInfoError = err instanceof Error ? err.message : String(err);
    }
  }

  return new Response(
    JSON.stringify({
      authenticated: true,
      open_id: session.open_id,
      scopes,
      expires_at: session.expires_at,
      user,
      user_error: userError,
      creator_info: creatorInfo,
      creator_info_error: creatorInfoError,
    }),
    { status: 200, headers }
  );
}

async function handlePublishInit(request, env) {
  const { session, refreshedCookie } = await getActiveSession(request, env);
  if (!session) {
    return jsonResponse({ error: "Not authenticated. Please connect your TikTok account." }, 401);
  }

  const payload = await request.json().catch(() => null);
  if (!payload) {
    return jsonResponse({ error: "Invalid JSON body." }, 400);
  }

  const mode = payload.mode === "draft" ? "draft" : "direct";
  const scopes = parseScopes(session.scope);

  if (mode === "direct" && !scopes.includes("video.publish")) {
    return jsonResponse(
      { error: "Your connected account did not grant the video.publish scope. Reconnect and approve Direct Post." },
      403
    );
  }
  if (mode === "draft" && !scopes.includes("video.upload")) {
    return jsonResponse(
      { error: "Your connected account did not grant the video.upload scope." },
      403
    );
  }

  const videoSize = Number(payload.video_size);
  if (!Number.isFinite(videoSize) || videoSize <= 0) {
    return jsonResponse({ error: "Invalid video_size." }, 400);
  }

  // TikTok chunk rules:
  // - Video <= 64 MB: single chunk (chunk_size = videoSize, total_chunk_count = 1)
  // - Video > 64 MB: chunks of 10 MB (5 MB <= chunk_size <= 64 MB), final chunk may run up to 128 MB
  let chunkSize = videoSize;
  let totalChunkCount = 1;
  if (videoSize > MAX_CHUNK_SIZE) {
    chunkSize = Math.max(MIN_CHUNK_SIZE, Math.min(MAX_CHUNK_SIZE, DEFAULT_CHUNK_SIZE));
    totalChunkCount = Math.floor(videoSize / chunkSize);
    if (totalChunkCount < 1) totalChunkCount = 1;
  }

  const sourceInfo = {
    source: "FILE_UPLOAD",
    video_size: videoSize,
    chunk_size: chunkSize,
    total_chunk_count: totalChunkCount,
  };

  let initUrl = TIKTOK_INBOX_INIT_URL;
  let tiktokBody = { source_info: sourceInfo };

  if (mode === "direct") {
    const privacyLevel = String(payload.privacy_level || "").trim();
    if (!privacyLevel) {
      return jsonResponse({ error: "Please select a privacy level before publishing." }, 400);
    }

    const brandContent = Boolean(payload.brand_content_toggle);
    const brandOrganic = Boolean(payload.brand_organic_toggle);
    if (brandContent && privacyLevel === "SELF_ONLY") {
      return jsonResponse(
        { error: "Branded content cannot be posted with Private (Only me) visibility." },
        400
      );
    }

    initUrl = TIKTOK_DIRECT_INIT_URL;
    tiktokBody = {
      post_info: {
        title: String(payload.title || "").slice(0, 2200),
        privacy_level: privacyLevel,
        disable_comment: Boolean(payload.disable_comment),
        disable_duet: Boolean(payload.disable_duet),
        disable_stitch: Boolean(payload.disable_stitch),
        brand_content_toggle: brandContent,
        brand_organic_toggle: brandOrganic,
      },
      source_info: sourceInfo,
    };
  }

  const res = await fetch(initUrl, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${session.access_token}`,
      "Content-Type": "application/json; charset=UTF-8",
    },
    body: JSON.stringify(tiktokBody),
  });

  const data = await res.json().catch(() => null);
  const headers = new Headers({ "Content-Type": "application/json; charset=UTF-8" });
  if (refreshedCookie) headers.append("Set-Cookie", refreshedCookie);

  if (!res.ok || data?.error?.code !== "ok") {
    return new Response(
      JSON.stringify({
        ok: false,
        error: formatTikTokError(data, res.status),
        error_code: data?.error?.code || "init_failed",
        raw: data?.error || null,
      }),
      { status: res.status >= 400 ? res.status : 400, headers }
    );
  }

  return new Response(
    JSON.stringify({
      ok: true,
      mode,
      publish_id: data.data?.publish_id,
      upload_url: data.data?.upload_url,
      chunk_size: chunkSize,
      total_chunk_count: totalChunkCount,
    }),
    { status: 200, headers }
  );
}

async function handlePublishUpload(request, env) {
  const { session } = await getActiveSession(request, env);
  if (!session) {
    return jsonResponse({ error: "Not authenticated." }, 401);
  }

  const uploadUrlRaw = request.headers.get("X-TikTok-Upload-Url") || "";
  if (!isAllowedTikTokUploadUrl(uploadUrlRaw)) {
    return jsonResponse({ error: "Invalid or disallowed TikTok upload_url." }, 400);
  }

  const contentType = request.headers.get("Content-Type") || "video/mp4";
  const contentLength = request.headers.get("Content-Length");
  const contentRange = request.headers.get("Content-Range");

  const forwardHeaders = new Headers({
    "Content-Type": contentType,
  });
  if (contentLength) forwardHeaders.set("Content-Length", contentLength);
  if (contentRange) forwardHeaders.set("Content-Range", contentRange);

  const uploadRes = await fetch(uploadUrlRaw, {
    method: "PUT",
    headers: forwardHeaders,
    body: request.body,
  });

  const text = await uploadRes.text().catch(() => "");
  if (uploadRes.status >= 200 && uploadRes.status < 300) {
    return jsonResponse({ ok: true, status: uploadRes.status });
  }

  return jsonResponse(
    {
      ok: false,
      status: uploadRes.status,
      error: text || `Upload chunk failed with HTTP ${uploadRes.status}`,
    },
    uploadRes.status >= 400 ? uploadRes.status : 502
  );
}

async function handlePublishStatus(request, env) {
  const { session, refreshedCookie } = await getActiveSession(request, env);
  if (!session) {
    return jsonResponse({ error: "Not authenticated." }, 401);
  }

  const body = await request.json().catch(() => null);
  const publishId = String(body?.publish_id || "").trim();
  if (!publishId) {
    return jsonResponse({ error: "Missing publish_id." }, 400);
  }

  const res = await fetch(TIKTOK_STATUS_URL, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${session.access_token}`,
      "Content-Type": "application/json; charset=UTF-8",
    },
    body: JSON.stringify({ publish_id: publishId }),
  });

  const data = await res.json().catch(() => null);
  const headers = new Headers({ "Content-Type": "application/json; charset=UTF-8" });
  if (refreshedCookie) headers.append("Set-Cookie", refreshedCookie);

  if (!res.ok || data?.error?.code !== "ok") {
    return new Response(
      JSON.stringify({
        ok: false,
        error: formatTikTokError(data, res.status),
        error_code: data?.error?.code || "status_failed",
      }),
      { status: res.status >= 400 ? res.status : 400, headers }
    );
  }

  return new Response(
    JSON.stringify({
      ok: true,
      ...data.data,
    }),
    { status: 200, headers }
  );
}

// --- Session & Crypto Helpers ---

async function getActiveSession(request, env) {
  const session = await loadSession(request, env);
  if (!session) return { session: null, refreshedCookie: null };

  // Refresh token if expiring within 2 minutes
  if (session.expires_at && Date.now() > session.expires_at - 120_000) {
    if (!session.refresh_token || !env.TIKTOK_CLIENT_KEY || !env.TIKTOK_CLIENT_SECRET) {
      return { session: null, refreshedCookie: buildCookie(SESSION_COOKIE, "", 0) };
    }

    const body = new URLSearchParams({
      client_key: env.TIKTOK_CLIENT_KEY,
      client_secret: env.TIKTOK_CLIENT_SECRET,
      grant_type: "refresh_token",
      refresh_token: session.refresh_token,
    });
    const res = await fetch(TIKTOK_TOKEN_URL, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: body.toString(),
    });
    const data = await res.json().catch(() => null);
    if (!res.ok || !data?.access_token) {
      return { session: null, refreshedCookie: buildCookie(SESSION_COOKIE, "", 0) };
    }

    const refreshed = {
      access_token: data.access_token,
      refresh_token: data.refresh_token || session.refresh_token,
      open_id: data.open_id || session.open_id,
      scope: data.scope || session.scope,
      expires_at: Date.now() + (Number(data.expires_in) || 86400) * 1000,
      refresh_expires_at:
        Date.now() + (Number(data.refresh_expires_in) || 86400 * 30) * 1000,
    };

    const encrypted = await encryptJSON(refreshed, getEncryptionSecret(env));
    const maxAge = Math.max(3600, Math.min(86400 * 30, Number(data.refresh_expires_in) || 86400 * 7));
    return { session: refreshed, refreshedCookie: buildCookie(SESSION_COOKIE, encrypted, maxAge) };
  }

  return { session, refreshedCookie: null };
}

async function loadSession(request, env) {
  const cookieVal = getCookie(request, SESSION_COOKIE);
  if (!cookieVal) return null;
  try {
    return await decryptJSON(cookieVal, getEncryptionSecret(env));
  } catch {
    return null;
  }
}

async function deriveAesKey(secret) {
  const enc = new TextEncoder();
  const hash = await crypto.subtle.digest("SHA-256", enc.encode(secret));
  return crypto.subtle.importKey("raw", hash, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

async function encryptJSON(obj, secret) {
  const key = await deriveAesKey(secret);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = new TextEncoder().encode(JSON.stringify(obj));
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plaintext)
  );
  const combined = new Uint8Array(iv.length + ciphertext.length);
  combined.set(iv, 0);
  combined.set(ciphertext, iv.length);
  return toBase64Url(combined);
}

async function decryptJSON(b64url, secret) {
  const key = await deriveAesKey(secret);
  const combined = fromBase64Url(b64url);
  if (combined.length < 13) throw new Error("Invalid session token");
  const iv = combined.slice(0, 12);
  const ciphertext = combined.slice(12);
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv },
    key,
    ciphertext
  );
  return JSON.parse(new TextDecoder().decode(plaintext));
}

function toBase64Url(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(str) {
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function getCookie(request, name) {
  const cookieHeader = request.headers.get("Cookie") || "";
  const parts = cookieHeader.split(";");
  for (const part of parts) {
    const [rawKey, ...rest] = part.trim().split("=");
    if (rawKey === name) return decodeURIComponent(rest.join("="));
  }
  return null;
}

function buildCookie(name, value, maxAgeSeconds) {
  return `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAgeSeconds}`;
}

function redirectWithClearState(location) {
  const headers = new Headers({ Location: location });
  headers.append("Set-Cookie", buildCookie(STATE_COOKIE, "", 0));
  return new Response(null, { status: 302, headers });
}

function jsonResponse(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json; charset=UTF-8" },
  });
}

function parseScopes(scopeStr) {
  if (!scopeStr) return [];
  return String(scopeStr)
    .split(/[,\s]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function formatTikTokError(data, httpStatus) {
  if (data?.error?.message) return `${data.error.message} (${data.error.code})`;
  if (data?.error?.code && data.error.code !== "ok") return data.error.code;
  return `TikTok API error (HTTP ${httpStatus})`;
}

function isAllowedTikTokUploadUrl(rawUrl) {
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== "https:") return false;
    const host = u.hostname.toLowerCase();
    return (
      host.endsWith(".tiktokapis.com") ||
      host.endsWith(".tiktok.com") ||
      host.endsWith(".tiktokv.com")
    );
  } catch {
    return false;
  }
}
