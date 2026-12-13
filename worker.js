export default {
  async fetch(request, env) {
    const corsHeaders = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, HEAD, PUT, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, apikey, Authorization",
    };

    // จัดการ Preflight Request (CORS)
    if (request.method === "OPTIONS") {
      return new Response(null, { headers: corsHeaders });
    }

    const reqUrl = new URL(request.url);

    // ---------------------------------------------------------
    // รายการสินค้าแนะนำ (เก็บใน KV: binding ชื่อ PRODUCTS, รหัสผู้ดูแล: secret ADMIN_TOKEN)
    //   GET  /products       อ่านได้ทุกคน
    //   GET  /products/auth  ตรวจรหัสผู้ดูแล (204 = ถูกต้อง)
    //   PUT  /products       บันทึกรายการ ต้องแนบ Authorization: Bearer <ADMIN_TOKEN>
    // ---------------------------------------------------------
    if (reqUrl.pathname === "/products" || reqUrl.pathname === "/products/auth") {
      const jsonRes = (obj, status = 200) => new Response(JSON.stringify(obj), {
        status,
        headers: { ...corsHeaders, "Content-Type": "application/json; charset=utf-8" },
      });

      const isAdmin = () => {
        const given = (request.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "").trim();
        const real = String(env.ADMIN_TOKEN || "").trim();
        if (!real || given.length !== real.length) return false;
        let diff = 0;
        for (let i = 0; i < real.length; i++) diff |= given.charCodeAt(i) ^ real.charCodeAt(i);
        return diff === 0;
      };

      if (reqUrl.pathname === "/products/auth") {
        if (!env.ADMIN_TOKEN) return jsonRes({ error: "ADMIN_TOKEN is not set in Worker Secrets" }, 500);
        return isAdmin() ? new Response(null, { status: 204, headers: corsHeaders }) : jsonRes({ error: "Unauthorized" }, 401);
      }

      if (!env.PRODUCTS) return jsonRes({ error: "KV binding PRODUCTS is not configured" }, 500);

      if (request.method === "GET" || request.method === "HEAD") {
        const raw = await env.PRODUCTS.get("list");
        if (raw === null) return jsonRes({ error: "No products saved yet" }, 404);
        return new Response(raw, {
          headers: { ...corsHeaders, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "public, max-age=60" },
        });
      }

      if (request.method === "PUT") {
        if (!env.ADMIN_TOKEN) return jsonRes({ error: "ADMIN_TOKEN is not set in Worker Secrets" }, 500);
        if (!isAdmin()) return jsonRes({ error: "Unauthorized" }, 401);

        let body;
        try { body = await request.json(); } catch { return jsonRes({ error: "Invalid JSON" }, 400); }
        if (!Array.isArray(body) || body.length > 200) return jsonRes({ error: "Body must be an array (max 200 items)" }, 400);

        const str = (v, max) => String(v == null ? "" : v).trim().slice(0, max);
        const clean = [];
        for (const p of body) {
          if (!p || typeof p !== "object") return jsonRes({ error: "Invalid item" }, 400);
          const item = {
            category: str(p.category, 80),
            badge: str(p.badge, 80),
            name: str(p.name, 200),
            desc: str(p.desc, 300),
            price: str(p.price, 80),
            img: str(p.img, 500),
            link: str(p.link, 1000),
          };
          if (!item.name || !/^https?:\/\//i.test(item.link)) return jsonRes({ error: "Each item needs a name and an http(s) link" }, 400);
          clean.push(item);
        }
        await env.PRODUCTS.put("list", JSON.stringify(clean));
        return jsonRes({ ok: true, count: clean.length });
      }

      return jsonRes({ error: "Method not allowed" }, 405);
    }

    const targetParam = reqUrl.searchParams.get("url");
    
    if (!targetParam) {
      return new Response("Missing ?url= parameter", { status: 400, headers: corsHeaders });
    }

    let targetUrl;
    try {
      targetUrl = new URL(targetParam);
    } catch {
      return new Response("Invalid target URL", { status: 400, headers: corsHeaders });
    }

    // Whitelist รายชื่อโดเมนที่อนุญาตให้ดึงข้อมูล
    const allowedHosts = [
      "air4thai.pcd.go.th",
      "firms.modaps.eosdis.nasa.gov",
      "api-gateway.gistda.or.th",
      "sphere.gistda.or.th"
    ];
    
    if (!allowedHosts.includes(targetUrl.hostname)) {
      return new Response("Host not allowed", { status: 403, headers: corsHeaders });
    }

    const forwardHeaders = new Headers();
    forwardHeaders.set("Accept", "application/json, text/csv, */*");

    // ---------------------------------------------------------
    // ส่วนจัดการ API Key ของ GISTDA (แก้ไขให้ส่งผ่าน URL Parameter)
    // ---------------------------------------------------------
    if (targetUrl.hostname.endsWith("gistda.or.th")) {
      // ดึงคีย์จาก Query string หรือจาก Cloudflare Secret
      const keyFromQuery = targetUrl.searchParams.get("apikey") || targetUrl.searchParams.get("api_key");
      const finalKey = (keyFromQuery || env.GISTDA_KEY || "").trim();
      
      if (!finalKey) {
        return new Response(JSON.stringify({ error: "GISTDA_KEY is empty in Worker Secrets" }), {
          status: 500,
          headers: { ...corsHeaders, "Content-Type": "application/json" }
        });
      }
      
      // ✅ จุดสำคัญ: ใส่คีย์ลงใน URL Parameter ตามที่ GISTDA กำหนด ไม่ใช่ใส่ใน Header
      targetUrl.searchParams.set("api_key", finalKey);
      
      // ลบ parameter เก่าออกเพื่อไม่ให้ซ้ำซ้อน
      targetUrl.searchParams.delete("apikey");
    }

    // ---------------------------------------------------------
    // ส่วนจัดการ API Key ของ NASA FIRMS
    // ---------------------------------------------------------
    if (targetUrl.hostname === "firms.modaps.eosdis.nasa.gov" && env.FIRMS_KEY) {
      // แทนที่คำว่า PROXY_MANAGED ด้วยคีย์จริงจาก Cloudflare Secret
      targetUrl.pathname = targetUrl.pathname.replace("PROXY_MANAGED", encodeURIComponent(env.FIRMS_KEY.trim()));
    }

    try {
      // ทำการ Fetch ข้อมูลจากปลายทาง
      const resp = await fetch(targetUrl.toString(), {
        method: "GET",
        headers: forwardHeaders,
      });

      // ส่งข้อมูลกลับไปให้หน้าเว็บ พร้อมแนบ CORS Header
      const body = await resp.arrayBuffer();
      const outHeaders = new Headers(corsHeaders);
      outHeaders.set("Content-Type", resp.headers.get("Content-Type") || "application/json; charset=utf-8");

      return new Response(body, {
        status: resp.status,
        headers: outHeaders,
      });
      
    } catch (err) {
      // ดักจับ Error กรณีที่ Fetch ล้มเหลว
      return new Response(JSON.stringify({ error: err.message }), {
        status: 502,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }
  },
};