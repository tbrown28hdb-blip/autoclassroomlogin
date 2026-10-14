export async function onRequestPost(context) {
    const { request, env } = context;
    
    try {
        const { action, username, password, custom_link, schedule } = await request.json();

        if (!username) {
            return new Response(JSON.stringify({ success: false, error: "Missing username" }), { status: 400, headers: { "Content-Type": "application/json" } });
        }

        // --- REGISTRATION ---
        if (action === 'register') {
            try {
                await env.DB.prepare("INSERT INTO users (username, password_hash, custom_link, schedule) VALUES (?, ?, '', '{}')")
                    .bind(username, password)
                    .run();

                return new Response(JSON.stringify({ success: true, message: "Account created!" }), { status: 201, headers: { "Content-Type": "application/json" } });
            } catch (dbErr) {
                if (dbErr.message.includes("UNIQUE constraint failed")) {
                    return new Response(JSON.stringify({ success: false, error: "Username already taken." }), { status: 409, headers: { "Content-Type": "application/json" } });
                }
                return new Response(JSON.stringify({ success: false, error: "Database error: " + dbErr.message }), { status: 500, headers: { "Content-Type": "application/json" } });
            }
        }

        // --- LOGIN ---
        if (action === 'login') {
            const user = await env.DB.prepare("SELECT * FROM users WHERE username = ?")
                .bind(username)
                .first();

            if (!user || user.password_hash !== password) {
                return new Response(JSON.stringify({ success: false, error: "Invalid username or password." }), { status: 401, headers: { "Content-Type": "application/json" } });
            }

            return new Response(JSON.stringify({ success: true, message: "Login successful!" }), { status: 200, headers: { "Content-Type": "application/json" } });
        }

        // --- GET USER DATA ---
        if (action === 'get_user') {
            const user = await env.DB.prepare("SELECT custom_link, schedule FROM users WHERE username = ?")
                .bind(username)
                .first();

            if (!user) {
                return new Response(JSON.stringify({ success: false, error: "User not found" }), { status: 404, headers: { "Content-Type": "application/json" } });
            }

            return new Response(JSON.stringify({ success: true, custom_link: user.custom_link, schedule: user.schedule }), { status: 200, headers: { "Content-Type": "application/json" } });
        }

        // --- UPDATE USER DATA ---
        if (action === 'update_data') {
            await env.DB.prepare("UPDATE users SET custom_link = COALESCE(?, custom_link), schedule = COALESCE(?, schedule) WHERE username = ?")
                .bind(custom_link || null, schedule || null, username)
                .run();

            return new Response(JSON.stringify({ success: true }), { status: 200, headers: { "Content-Type": "application/json" } });
        }

        return new Response(JSON.stringify({ success: false, error: "Invalid action" }), { status: 400, headers: { "Content-Type": "application/json" } });

    } catch (err) {
        return new Response(JSON.stringify({ success: false, error: "Server error: " + err.message }), { status: 500, headers: { "Content-Type": "application/json" } });
    }
}
