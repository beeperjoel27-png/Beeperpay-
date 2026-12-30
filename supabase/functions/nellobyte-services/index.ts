
import "jsr:@supabase/functions-js/edge-runtime.d.ts";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers":
    "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "GET, OPTIONS",
};

const jsonHeaders = {
  ...corsHeaders,
  "Content-Type": "application/json",
};

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  if (req.method !== "GET") {
    return new Response(
      JSON.stringify({ error: "METHOD_NOT_ALLOWED" }),
      { status: 405, headers: jsonHeaders },
    );
  }

  try {
    const response = await fetch(
      "https://api.nellobytesystems.com/v1/health",
      {
        method: "GET",
        headers: { "Accept": "application/json" },
        signal: AbortSignal.timeout(10000),
      },
    );

    return new Response(
      JSON.stringify({
        success: response.ok,
        service: "Beeperpay Airtime and Data",
        provider: "Nellobyte REST API v1",
        status: response.ok ? "PROVIDER_REACHABLE" : "PROVIDER_UNAVAILABLE",
        http_status: response.status,
        purchases_enabled: false,
        message: response.ok
          ? "Provider health check completed. Wallet authentication has not yet been tested."
          : "Provider health check did not succeed. No purchase was attempted.",
      }),
      {
        status: 200,
        headers: jsonHeaders,
      },
    );
  } catch {
    return new Response(
      JSON.stringify({
        success: false,
        service: "Beeperpay Airtime and Data",
        provider: "Nellobyte REST API v1",
        status: "CONNECTION_ERROR",
        purchases_enabled: false,
        message: "Could not reach the provider health endpoint.",
      }),
      { status: 200, headers: jsonHeaders },
    );
  }
});
