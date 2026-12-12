export default {
  async fetch(request, env) {
    const corsHeaders = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, apikey, Authorization",
    };

    if (request.method === "OPTIONS") {
      return new Response(null, { headers: corsHeaders });
    }

    const reqUrl = new URL(request.url);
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

    if (targetUrl.hostname.endsWith("gistda.or.th")) {
      const keyFromQuery = targetUrl.searchParams.get("apikey");
      const finalKey = (keyFromQuery || env.GISTDA_KEY || "").trim();
      if (!finalKey) {
        return new Response(JSON.stringify({ error: "GISTDA_KEY is empty in Worker Secrets" }), {
          status: 500,
          headers: { ...corsHeaders, "Content-Type": "application/json" }
        });
      }
      forwardHeaders.set("apikey", finalKey);
      targetUrl.searchParams.delete("apikey");
    }

    if (targetUrl.hostname === "firms.modaps.eosdis.nasa.gov" && env.FIRMS_KEY) {
      targetUrl.pathname = targetUrl.pathname.replace("PROXY_MANAGED", encodeURIComponent(env.FIRMS_KEY.trim()));
    }

    try {
      const resp = await fetch(targetUrl.toString(), {
        method: "GET",
        headers: forwardHeaders,
      });

      const body = await resp.arrayBuffer();
      const outHeaders = new Headers(corsHeaders);
      outHeaders.set("Content-Type", resp.headers.get("Content-Type") || "application/json; charset=utf-8");

      return new Response(body, {
        status: resp.status,
        headers: outHeaders,
      });
    } catch (err) {
      return new Response(JSON.stringify({ error: err.message }), {
        status: 502,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }
  },
};