const COOKIE_NAME = "ac_session";
const SESSION_SECONDS = 60 * 60 * 24 * 30;
const MAX_BODY_BYTES = 150_000;

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      ...headers
    }
  });
}

function cookieValue(request) {
  const cookies = request.headers.get("Cookie") || "";
  const prefix = `${COOKIE_NAME}=`;
  const entry = cookies.split(";").map(part => part.trim()).find(part => part.startsWith(prefix));
  if (!entry) return null;
  try { return decodeURIComponent(entry.slice(prefix.length)); } catch { return null; }
}

function setSessionCookie(id) {
  return `${COOKIE_NAME}=${encodeURIComponent(id)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${SESSION_SECONDS}`;
}

function clearSessionCookie() {
  return `${COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`;
}

function isHexColor(value) {
  return typeof value === "string" && /^#[\da-f]{6}$/i.test(value);
}

function validSchedule(value) {
  if (typeof value !== "string" || value.length > 100_000) return false;
  let parsed;
  try { parsed = JSON.parse(value); } catch { return false; }
  if (!parsed || typeof parsed !== "object' || Array.isArray(parsed)) return false;
  for (const week of ["Week 1", "Week 2"]) {
    const days = parsed[week];
    if (!days || typeof days !== "object" || Array.isArray(days)) return false;
    for (const day of ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday"]) {
      const periods = days[day];
      if (!periods || typeof periods !== "object" || Array.isArray(periods)) return false;
      const count = day === "Wednesday" ? 4 : 5;
      for (let i = 1; i <= count; i++) {
        const lesson = periods[`Period ${i}`];
        if (!lesson || typeof lesson !== "object" || Array.isArray(lesson)) return false;
        if (typeof lesson.name !== "string" || lesson.name.length > 120) return false;
        if (typeof lesson.link !== "string" || lesson.link.length > 2048) return false;
        if (lesson.link) {
          try {
            const url = new URL(lesson.link);
            if (url.protocol !== "https:" && url.protocol !== "http:") return false;
          } catch { return false; }
        }
      }
    }
  }
  return true;
}

async function hashPassword(password, saltHex, pepper) {
  if (typeof pepper !== "string" || pepper.length < 32) {
    throw new Error("PEPPER_SECRET must be set to a strong secret (32+ characters).");
  }
  const encoder = new TextEncoder();
  let salt;
  if (saltHex) {
    if (!/^(?:[\da-f]{2}){16}$/i.test(saltHex)) throw new Error("Invalid stored salt.");
    salt = new Uint8Array(saltHex.match(/.{2}/g).map(byte => parseInt(byte, 16)));
  } else {
    salt = crypto.getRandomValues(new Uint8Array(16));
    saltHex = Array.from(salt, byte => byte.toString(16).padStart(2, "0")).join("");
  }
  const key = await crypto.subtle.importKey("raw", encoder.encode(password + pepper), { name: "PBKDF2" }, false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: 100_000, hash: "SHA-256" }, key, 256);
  const hash = Array.from(new Uint8Array(bits), byte => byte.toString(16).padStart(2, "0")).join("");
  return { hash, salt: saltHex };
}

function hashesMatch(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let mismatch = 0;
  for (let i = 0; i < a.length; i++) mismatch |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return mismatch === 0;
}

async function authenticatedUser(request, env) {
  const sessionId = cookieValue(request);
  if (!sessionId || sessionId.length > 100) return null;
  const now = Math.floor(Date.now() / 1000);
  return env.DB.prepare(`
    SELECT users.username, users.schedule, users.theme_color, users.bg_color,
           users.siri_token, users.autolinks_enabled
    FROM sessions
    JOIN users ON users.username = sessions.username
    WHERE sessions.id = ? AND sessions.expires_at > ?
  `).bind(sessionId, now).first();
}

export async function onRequestPost({ request, env }) {
  const requestOrigin = request.headers.get("Origin");
  if (!requestOrigin || requestOrigin !== new URL(request.url).origin) {
    return json({ success: false, error: "Request origin not allowed." }, 403);
  }

  const contentLength = Number(request.headers.get("Content-Length") || 0);
  if (contentLength > MAX_BODY_BYTES) return json({ success: false, error: "Request too large." }, 413);

  let body;
  try { body = await request.json(); } catch { return json({ success: false, error: "Invalid JSON." }, 400); }
  if (!body || typeof body !== "object" || Array.isArray(body)) return json({ success: false, error: "Invalid request." }, 400);

  const { action } = body;
  try {
    if (action === "register") {
      const username = typeof body.username === "string" ? body.username.trim() : "";
      const password = body.password;
      if (!/^[A-Za-z0-9_.-]{3,30}$/.test(username)) return json({ success: false, error: "Username must be 3–30 letters, numbers, dots, underscores, or hyphens." }, 400);
      if (typeof password !== "string" || password.length < 6 || password.length > 128) return json({ success: false, error: "Password must be 6–128 characters." }, 400);
      const { hash, salt } = await hashPassword(password, null, env.PEPPER_SECRET);
      await env.DB.prepare(`INSERT INTO users (username, password_hash, salt, schedule, theme_color, bg_color, autolinks_enabled) VALUES (?, ?, ?, '{}', '#ffffff', '#000000', 1)`)
        .bind(username, hash, salt).run();
      return json({ success: true, message: "Account created. Please log in." }, 201);
    }

    if (action === "login") {
      const username = typeof body.username === "string" ? body.username.trim() : "";
      const password = body.password;
      if (!username || typeof password !== "string" || password.length > 128) return json({ success: false, error: "Invalid username or password." }, 401);
      const user = await env.DB.prepare("SELECT username, password_hash, salt FROM users WHERE username = ?").bind(username).first();
      if (!user || !user.salt) return json({ success: false, error: "Invalid username or password." }, 401);
      const { hash } = await hashPassword(password, user.salt, env.PEPPER_SECRET);
      if (!hashesMatch(hash, user.password_hash)) return json({ success: false, error: "Invalid username or password." }, 401);

      const priorSession = cookieValue(request);
      if (priorSession) await env.DB.prepare("DELETE FROM sessions WHERE id = ?").bind(priorSession).run();
      const sessionId = crypto.randomUUID();
      const expiresAt = Math.floor(Date.now() / 1000) + SESSION_SECONDS;
      await env.DB.prepare("DELETE FROM sessions WHERE expires_at <= ?").bind(Math.floor(Date.now() / 1000)).run();
      await env.DB.prepare("INSERT INTO sessions (id, username, expires_at) VALUES (?, ?, ?)").bind(sessionId, user.username, expiresAt).run();
      return json({ success: true, message: "Login successful." }, 200, { "Set-Cookie": setSessionCookie(sessionId) });
    }

    if (action === "logout") {
      const sessionId = cookieValue(request);
      if (sessionId) await env.DB.prepare("DELETE FROM sessions WHERE id = ?").bind(sessionId).run();
      return json({ success: true }, 200, { "Set-Cookie": clearSessionCookie() });
    }

    const user = await authenticatedUser(request, env);
    if (!user) return json({ success: false, error: "Not logged in." }, 401);

    if (action === "get_user") {
      return json({ success: true, schedule: user.schedule, theme_color: user.theme_color || "#ffffff", bg_color: user.bg_color || "#000000", autolinks_enabled: user.autolinks_enabled !== 0 });
    }

    if (action === "update_data") {
      const fields = [];
      const values = [];
      if (Object.hasOwn(body, "schedule")) {
        if (!validSchedule(body.schedule)) return json({ success: false, error: "Schedule is invalid. Check that lesson names and http(s) links are valid." }, 400);
        fields.push("schedule = ?"); values.push(body.schedule);
      }
      if (Object.hasOwn(body, "theme_color")) {
        if (!isHexColor(body.theme_color)) return json({ success: false, error: "Accent color must be a six-digit hex color." }, 400);
        fields.push("theme_color = ?"); values.push(body.theme_color);
      }
      if (Object.hasOwn(body, "bg_color")) {
        if (!isHexColor(body.bg_color)) return json({ success: false, error: "Background color must be a six-digit hex color." }, 400);
        fields.push("bg_color = ?"); values.push(body.bg_color);
      }
      if (Object.hasOwn(body, "autolinks_enabled")) {
        if (typeof body.autolinks_enabled !== "boolean") return json({ success: false, error: "Auto-links setting must be true or false." }, 400);
        fields.push("autolinks_enabled = ?"); values.push(body.autolinks_enabled ? 1 : 0);
      }
      if (!fields.length) return json({ success: false, error: "No settings supplied." }, 400);
      values.push(user.username);
      await env.DB.prepare(`UPDATE users SET ${fields.join(", ")} WHERE username = ?`).bind(...values).run();
      return json({ success: true });
    }

    if (action === "get_siri_links") {
      let token = user.siri_token;
      if (!token) {
        token = crypto.randomUUID();
        await env.DB.prepare("UPDATE users SET siri_token = ? WHERE username = ?").bind(token, user.username).run();
      }
      const base = "https://siri-timetable.darktimestudios.online";
      return json({ success: true, links: { today: `${base}/today?token=${token}`, tomorrow: `${base}/tomorrow?token=${token}`, next: `${base}/next?token=${token}` } });
    }

    if (action === "revoke_siri_links") {
      await env.DB.prepare("UPDATE users SET siri_token = NULL WHERE username = ?").bind(user.username).run();
      return json({ success: true, message: "Old Siri links have been revoked. Generate new links to use shortcuts again." });
    }

    return json({ success: false, error: "Invalid action." }, 400);
  } catch (error) {
    console.error("Auth API error:", error);
    if (String(error?.message || "").includes("UNIQUE constraint failed")) return json({ success: false, error: "Username already taken." }, 409);
    if (String(error?.message || "").includes("PEPPER_SECRET")) return json({ success: false, error: "Server configuration error. Contact the site administrator." }, 500);
    return json({ success: false, error: "Server error." }, 500);
  }
}
