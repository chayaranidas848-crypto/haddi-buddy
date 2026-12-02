import bcrypt from "bcryptjs";

const COOKIE = "haddibuddy.sid";
const WEEK = 7 * 24 * 60 * 60;

const json = (data, status = 200, extra = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      ...extra
    }
  });

const error = (message, status = 400) => json({ error: message }, status);

function validText(value, max = 5000) {
  return typeof value === "string" &&
    value.trim().length > 0 && value.length <= max;
}

function safeUser(user) {
  return {
    id: user.id,
    name: user.name,
    email: user.email,
    role: user.role
  };
}

function cookieValue(request) {
  const cookies = request.headers.get("Cookie") || "";
  const item = cookies.split(";").map(x => x.trim())
    .find(x => x.startsWith(COOKIE + "="));
  return item ? item.slice(COOKIE.length + 1) : null;
}

async function hashToken(token) {
  const bytes = new TextEncoder().encode(token);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)]
    .map(x => x.toString(16).padStart(2, "0")).join("");
}

function newToken() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return [...bytes].map(x => x.toString(16).padStart(2, "0")).join("");
}

function setCookie(token) {
  return `${COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${WEEK}`;
}

function clearCookie() {
  return `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`;
}

async function getSession(request, env) {
  const token = cookieValue(request);
  if (!token) return null;

  const tokenHash = await hashToken(token);
  const row = await env.DB.prepare(`
    SELECT s.token_hash, s.education_unlocked, u.id, u.name, u.email, u.role
    FROM sessions s JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = ? AND s.expires_at > ?
  `).bind(tokenHash, new Date().toISOString()).first();

  return row ? {
    tokenHash,
    educationUnlocked: !!row.education_unlocked,
    user: safeUser(row)
  } : null;
}

async function createSession(user, env) {
  const token = newToken();
  const tokenHash = await hashToken(token);
  const expires = new Date(Date.now() + WEEK * 1000).toISOString();

  await env.DB.prepare(`
    INSERT INTO sessions(token_hash, user_id, expires_at)
    VALUES(?, ?, ?)
  `).bind(tokenHash, user.id, expires).run();

  return token;
}

async function body(request) {
  try {
    return await request.json();
  } catch {
    return {};
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    if (!path.startsWith("/api/")) {
      return env.ASSETS.fetch(request);
    }

    try {
      const session = await getSession(request, env);
      const user = session?.user || null;

      if (method === "GET" && path === "/api/health") {
        return json({ ok: true, name: "Haddi Buddy" });
      }

      if (method === "GET" && path === "/api/me") {
        return json({ user });
      }

      if (method === "POST" && path === "/api/register") {
        const data = await body(request);
        const { name, email, password } = data;

        if (!validText(name, 80) || !validText(email, 180) ||
            !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
            typeof password !== "string" ||
            password.length < 10 || password.length > 128) {
          return error("Enter a name, valid email and password of at least 10 characters.");
        }

        const hash = await bcrypt.hash(password, 12);
        let result;

        try {
          result = await env.DB.prepare(`
            INSERT INTO users(name, email, password_hash)
            VALUES(?, ?, ?)
          `).bind(name.trim(), email.trim().toLowerCase(), hash).run();
        } catch {
          return error("An account with that email already exists.", 409);
        }

        const newUser = await env.DB.prepare(
          "SELECT id, name, email, role FROM users WHERE id = ?"
        ).bind(result.meta.last_row_id).first();

        const token = await createSession(newUser, env);
        return json({ user: safeUser(newUser) }, 201, {
          "Set-Cookie": setCookie(token)
        });
      }

      if (method === "POST" && path === "/api/login") {
        const data = await body(request);
        const { email, password } = data;

        if (!validText(email, 180) || typeof password !== "string") {
          return error("Enter your email and password.");
        }

        const found = await env.DB.prepare(
          "SELECT * FROM users WHERE email = ? COLLATE NOCASE"
        ).bind(email.trim()).first();

        if (!found || !(await bcrypt.compare(password, found.password_hash))) {
          return error("Email or password is incorrect.", 401);
        }

        if (session) {
          await env.DB.prepare(
            "DELETE FROM sessions WHERE token_hash = ?"
          ).bind(session.tokenHash).run();
        }

        const token = await createSession(found, env);
        return json({ user: safeUser(found) }, 200, {
          "Set-Cookie": setCookie(token)
        });
      }

      if (method === "POST" && path === "/api/logout") {
        if (!session) return error("Please sign in first.", 401);

        await env.DB.prepare(
          "DELETE FROM sessions WHERE token_hash = ?"
        ).bind(session.tokenHash).run();

        return json({ ok: true }, 200, {
          "Set-Cookie": clearCookie()
        });
      }

      if (method === "POST" && path === "/api/education/unlock") {
        if (!user) return error("Please sign in first.", 401);

        const data = await body(request);
        if (typeof data.key !== "string" ||
            !env.EDUCATION_SHARED_KEY ||
            data.key !== env.EDUCATION_SHARED_KEY) {
          return error("The shared education key is incorrect.", 403);
        }

        await env.DB.prepare(
          "UPDATE sessions SET education_unlocked = 1 WHERE token_hash = ?"
        ).bind(session.tokenHash).run();

        return json({ unlocked: true });
      }

      if (method === "GET" && path.startsWith("/api/posts/")) {
        const section = path.slice("/api/posts/".length);

        if (!["news", "education", "help", "ideas"].includes(section)) {
          return error("Section not found.", 404);
        }

        if (section === "education" && !session?.educationUnlocked) {
          return error("Unlock the Education section first.", 403);
        }

        const result = await env.DB.prepare(`
          SELECT id, section, title, body, link, created_at
          FROM posts WHERE section = ?
          ORDER BY created_at DESC, id DESC
        `).bind(section).all();

        return json({ posts: result.results });
      }

      if (method === "POST" && path === "/api/posts") {
        if (!user) return error("Please sign in first.", 401);
        if (user.role !== "admin") return error("Administrator access required.", 403);

        const data = await body(request);
        const { section, title, body: content, link } = data;

        if (!["news", "education", "help", "ideas"].includes(section) ||
            !validText(title, 160) || !validText(content, 5000)) {
          return error("Check the section, title and content.");
        }

        if (link && (typeof link !== "string" || !/^https:\/\/\S+$/i.test(link))) {
          return error("Links must use https://");
        }

        const result = await env.DB.prepare(`
          INSERT INTO posts(section, title, body, link, is_protected, created_by)
          VALUES(?, ?, ?, ?, ?, ?)
        `).bind(section, title.trim(), content.trim(), link || null,
          section === "education" ? 1 : 0, user.id).run();

        return json({ id: result.meta.last_row_id }, 201);
      }

      if (method === "DELETE" && /^\/api\/posts\/\d+$/.test(path)) {
        if (!user) return error("Please sign in first.", 401);
        if (user.role !== "admin") return error("Administrator access required.", 403);

        const id = Number(path.split("/").pop());
        const result = await env.DB.prepare(
          "DELETE FROM posts WHERE id = ?"
        ).bind(id).run();

        if (!result.meta.changes) return error("Post not found.", 404);
        return json({ ok: true });
      }

      if (method === "GET" && path === "/api/products") {
        const result = await env.DB.prepare(`
          SELECT id, name, description, price_paise, image_url
          FROM products WHERE active = 1 ORDER BY id DESC
        `).all();

        return json({ products: result.results });
      }

      if (method === "POST" && path === "/api/products") {
        if (!user) return error("Please sign in first.", 401);
        if (user.role !== "admin") return error("Administrator access required.", 403);

        const data = await body(request);
        const { name, description = "", price, image_url } = data;
        const amount = Number(price);

        if (!validText(name, 140) ||
            typeof description !== "string" || description.length > 1500 ||
            !Number.isFinite(amount) || amount < 0 || amount > 10000000) {
          return error("Enter a product name, description and valid price.");
        }

        if (image_url && (typeof image_url !== "string" ||
            !/^https:\/\/\S+$/i.test(image_url))) {
          return error("Image URL must use https://");
        }

        const result = await env.DB.prepare(`
          INSERT INTO products(name, description, price_paise, image_url)
          VALUES(?, ?, ?, ?)
        `).bind(name.trim(), description, Math.round(amount * 100),
          image_url || null).run();

        return json({ id: result.meta.last_row_id }, 201);
      }

      if (method === "POST" && path === "/api/orders") {
        if (!user) return error("Please sign in first.", 401);

        const data = await body(request);
        const productId = Number(data.product_id);
        const quantity = Number(data.quantity || 1);

        if (!Number.isInteger(productId) || !Number.isInteger(quantity) ||
            quantity < 1 || quantity > 20) {
          return error("Invalid product or quantity.");
        }

        const product = await env.DB.prepare(
          "SELECT id FROM products WHERE id = ? AND active = 1"
        ).bind(productId).first();

        if (!product) return error("Product not found.", 404);

        const result = await env.DB.prepare(`
          INSERT INTO orders(user_id, product_id, quantity)
          VALUES(?, ?, ?)
        `).bind(user.id, productId, quantity).run();

        return json({
          order_id: result.meta.last_row_id,
          status: "Request received",
          message: "This demo records an order request; no payment has been taken."
        }, 201);
      }

      if (method === "GET" && path === "/api/orders") {
        if (!user) return error("Please sign in first.", 401);

        const result = await env.DB.prepare(`
          SELECT o.id, o.quantity, o.status, o.created_at,
                 p.name, p.price_paise
          FROM orders o JOIN products p ON p.id = o.product_id
          WHERE o.user_id = ? ORDER BY o.id DESC
        `).bind(user.id).all();

        return json({ orders: result.results });
      }

      if (method === "GET" && path === "/api/admin/summary") {
        if (!user) return error("Please sign in first.", 401);
        if (user.role !== "admin") return error("Administrator access required.", 403);

        const [users, posts, products, orders] = await Promise.all([
          env.DB.prepare("SELECT COUNT(*) AS n FROM users").first(),
          env.DB.prepare("SELECT COUNT(*) AS n FROM posts").first(),
          env.DB.prepare("SELECT COUNT(*) AS n FROM products WHERE active = 1").first(),
          env.DB.prepare("SELECT COUNT(*) AS n FROM orders").first()
        ]);

        return json({
          users: users.n,
          posts: posts.n,
          products: products.n,
          orders: orders.n
        });
      }

      return error("API endpoint not found.", 404);
    } catch (err) {
      return error("A server error occurred. Please try again.", 500);
    }
  }
};
