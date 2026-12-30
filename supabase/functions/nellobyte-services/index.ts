
import "jsr:@supabase/functions-js/edge-runtime.d.ts";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers":
    "authorization, x-client-info, apikey, content-type, x-diagnostic-secret",
  "Access-Control-Allow-Methods": "GET, OPTIONS",
};

const jsonHeaders = {
  ...corsHeaders,
  "Content-Type": "application/json",
};

function reply(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: jsonHeaders,
  });
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  if (req.method !== "GET") {
    return reply({ error: "METHOD_NOT_ALLOWED" }, 405);
  }

  const diagnosticSecret = Deno.env.get("NELLOBYTE_DIAGNOSTIC_SECRET");
  const suppliedSecret = req.headers.get("x-diagnostic-secret");

  if (!diagnosticSecret || !suppliedSecret ||
      suppliedSecret !== diagnosticSecret) {
    return reply({ error: "UNAUTHORIZED" }, 401);
  }

  const memberId = Deno.env.get("NELLOBYTE_MEMBER_ID");
  const apiKey = Deno.env.get("NELLOBYTE_API_KEY");

  if (!memberId || !apiKey) {
    return reply({ error: "PROVIDER_CREDENTIALS_NOT_CONFIGURED" }, 503);
  }

  try {
    const response = await fetch(
      "https://api.nellobytesystems.com/v1/wallet",
      {
        method: "GET",
        headers: {
          "Authorization": `Bearer ${apiKey}`,
          "X-User-ID": memberId,
          "Accept": "application/json",
        },
        signal: AbortSignal.timeout(15000),
      },
    );

    let result: Record<string, unknown>;

    try {
      result = await response.json();
    } catch {
      return reply({
        success: false,
        status: "INVALID_PROVIDER_RESPONSE",
        purchases_enabled: false,
      }, 502);
    }

    if (!response.ok || result.status !== "WALLET_SUCCESS") {
      return reply({
        success: false,
        status: "WALLET_AUTHENTICATION_FAILED",
        provider_http_status: response.status,
        provider_status:
          typeof result.status === "string" ? result.status : "UNKNOWN",
        purchases_enabled: false,
        message:
          "Wallet access was not confirmed. Check credentials and provider account restrictions.",
      }, 502);
    }

    return reply({
      success: true,
      service: "Beeperpay Airtime and Data",
      provider: "Nellobyte REST API v1",
      status: "WALLET_AUTHENTICATED",
      wallet_status: result.status,
      balance: result.balance,
      currency: result.currency,
      date: result.date,
      purchases_enabled: false,
      message: "Provider wallet read completed. No purchase was made.",
    });
  } catch {
    return reply({
      success: false,
      status: "PROVIDER_CONNECTION_ERROR",
      purchases_enabled: false,
      message: "Could not complete the provider wallet enquiry.",
    }, 502);
  }
});
