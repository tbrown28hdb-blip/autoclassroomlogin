async function hashPassword(password, saltHex = null) {
    const encoder = new TextEncoder();
    const pepper = globalThis.PEPPER_SECRET || "fallback-secret-if-missing";
    
    // Generate or parse salt
    let salt;
    if (!saltHex) {
        salt = crypto.getRandomValues(new Uint8Array(16));
        saltHex = Array.from(salt).map(b => b.toString(16).padStart(2, '0')).join('');
    } else {
        salt = new Uint8Array(saltHex.match(/.{1,2}/g).map(byte => parseInt(byte, 16)));
    }

    // Combine password with pepper
    const saltedPassword = password + pepper;
    const keyMaterial = await crypto.subtle.importKey(
        "raw",
        encoder.encode(saltedPassword),
        { name: "PBKDF2" },
        false,
        ["deriveBits"]
    );

    const derivedBits = await crypto.subtle.deriveBits(
        {
            name: "PBKDF2",
            salt: salt,
            iterations: 100000,
            hash: "SHA-256"
        },
        keyMaterial,
        256
    );

    const hashHex = Array.from(new Uint8Array(derivedBits))
        .map(b => b.toString(16).padStart(2, '0'))
        .join('');

    return { hash: hashHex, salt: saltHex };
}

export async function onRequestPost(context) {
    const { request, env } = context;
    globalThis.PEPPER_SECRET = env.PEPPER_SECRET;
    
    try {
        const { action, username, password, custom_link, schedule } = await request.json();

        if (!username) {
            return new Response(JSON.stringify({ success: false, error: "Missing username" }), { status: 400, headers: { "Content-Type": "application/json" } });
        }

        // --- REGISTRATION ---
        if (action === 'register') {
            if (!password || password.length < 6) {
                return new Response(JSON.stringify({ success: false, error: "Password must be at least 6 characters." }), { status: 400, headers: { "Content-Type": "application/json" } });
            }

            const { hash, salt } = await hashPassword(password);

            try {
                await env.DB.prepare("INSERT INTO users (username, password_hash, salt, custom_link, schedule) VALUES (?, ?, ?, '', '{}')")
                    .bind(username, hash, salt)
                    .run();

                return new Response(JSON.stringify({ success: true, message: "Account created!" }), { status: 201, headers: { "Content-Type": "application/json" } });
            } catch (dbErr) {
                if (dbErr.message.includes("UNIQUE constraint failed")) {
                    return new Response(JSON.stringify({ success: false, error: "Username already taken." }), { status: 409, headers: { "Content-Type": "application/json" } });
                }
                return new Response(JSON.stringify({ success: false, error: "Database error." }), { status: 500, headers: { "Content-Type": "application/json" } });
            }
        }

        // --- LOGIN ---
        if (action === 'login') {
            const user = await env.DB.prepare("SELECT * FROM users WHERE username = ?")
                .bind(username)
                .first();

            if (!user || !user.salt) {
                return new Response(JSON.stringify({ success: false, error: "Invalid username or password." }), { status: 401, headers: { "Content-Type": "application/json" } });
            }

            const { hash } = await hashPassword(password, user.salt);

            if (hash !== user.password_hash) {
                return new Response(JSON.stringify({ success: false, error: "Invalid username or password." }), { status: 401, headers: { "Content-Type": "application/json" } });
            }

            return new Response(JSON.stringify({ success: true, message: "Login successful!" }), { status: 200, headers: { "Content-Type": "application/json" } });
        }

        // --- GET & UPDATE USER DATA (Keep existing logic) ---
        if (action === 'get_user') {
            const user = await env.DB.prepare("SELECT custom_link, schedule FROM users WHERE username = ?").bind(username).first();
            if (!user) return new Response(JSON.stringify({ success: false, error: "User not found" }), { status: 404, headers: { "Content-Type": "application/json" } });
            return new Response(JSON.stringify({ success: true, custom_link: user.custom_link, schedule: user.schedule }), { status: 200, headers: { "Content-Type": "application/json" } });
        }

        if (action === 'update_data') {
            await env.DB.prepare("UPDATE users SET custom_link = COALESCE(?, custom_link), schedule = COALESCE(?, schedule) WHERE username = ?")
                .bind(custom_link || null, schedule || null, username)
                .run();
            return new Response(JSON.stringify({ success: true }), { status: 200, headers: { "Content-Type": "application/json" } });
        }

        return new Response(JSON.stringify({ success: false, error: "Invalid action" }), { status: 400, headers: { "Content-Type": "application/json" } });

    } catch (err) {
        return new Response(JSON.stringify({ success: false, error: "Server error." }), { status: 500, headers: { "Content-Type": "application/json" } });
    }
}
