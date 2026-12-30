
import "jsr:@supabase/functions-js/edge-runtime.d.ts";

const corsHeaders = {
  "Access-Control-Allow-Origin": "https://beeperjoel27-png.github.io",
  "Access-Control-Allow-Headers":
    "authorization, apikey, x-client-info, content-type",
  "Access-Control-Allow-Methods": "GET, OPTIONS",
  "Content-Type": "application/json",
};

function reply(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: corsHeaders,
  });
}

async function fetchCatalogue(url: string, memberId: string, apiKey: string) {
  const response = await fetch(url, {
    method: "GET",
    headers: {
      "Authorization": `Bearer ${apiKey}`,
      "X-User-ID": memberId,
      "Accept": "application/json",
    },
    signal: AbortSignal.timeout(15000),
  });

  if (!response.ok) {
    throw new Error("PROVIDER_CATALOGUE_UNAVAILABLE");
  }

  return await response.json();
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  if (req.method !== "GET") {
    return reply({ error: "METHOD_NOT_ALLOWED" }, 405);
  }

  const authorization = req.headers.get("authorization");
  const token = authorization?.replace(/^Bearer\s+/i, "");

  if (!token || token === authorization) {
    return reply({ error: "UNAUTHORIZED" }, 401);
  }

  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  const anonKey = Deno.env.get("SUPABASE_ANON_KEY");
  const memberId = Deno.env.get("NELLOBYTE_MEMBER_ID");
  const apiKey = Deno.env.get("NELLOBYTE_API_KEY");

  if (!supabaseUrl || !anonKey || !memberId || !apiKey) {
    return reply({ error: "SERVER_CONFIGURATION_INCOMPLETE" }, 503);
  }

  try {
    // Verify that the caller has a valid signed-in Supabase session.
    const authResponse = await fetch(
      `${supabaseUrl}/auth/v1/user`,
      {
        method: "GET",
        headers: {
          "apikey": anonKey,
          "Authorization": `Bearer ${token}`,
        },
        signal: AbortSignal.timeout(10000),
      },
    );

    if (!authResponse.ok) {
      return reply({ error: "UNAUTHORIZED" }, 401);
    }

    const [airtimeNetworks, dataNetworks, dataPlans] =
      await Promise.all([
        fetchCatalogue(
          "https://api.nellobytesystems.com/v1/airtime/networks",
          memberId,
          apiKey,
        ),
        fetchCatalogue(
          "https://api.nellobytesystems.com/v1/databundle/networks",
          memberId,
          apiKey,
        ),
        fetchCatalogue(
          "https://api.nellobytesystems.com/v1/databundle/plans",
          memberId,
          apiKey,
        ),
      ]);

    return reply({
      success: true,
      service: "Beeperpay Airtime and Data",
      provider: "Nellobyte REST API v1",
      status: "CATALOGUES_LOADED",
      catalogues: {
        airtime_networks: airtimeNetworks,
        data_networks: dataNetworks,
        data_plans: dataPlans,
      },
      purchases_enabled: false,
      message: "Live catalogues retrieved. No purchase was made.",
    });
  } catch {
    return reply({
      success: false,
      status: "CATALOGUE_FETCH_FAILED",
      purchases_enabled: false,
      message:
        "The provider catalogues could not be retrieved. No purchase was made.",
    }, 502);
  }
});
