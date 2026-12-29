
import { createClient } from "npm:@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "https://beeperjoel27-png.github.io",
  "Access-Control-Allow-Headers":
    "authorization, apikey, content-type, x-client-info",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

const response = (status: number, data: object) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      ...corsHeaders,
      "Content-Type": "application/json",
    },
  });

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  if (req.method !== "POST") {
    return response(405, { error: "METHOD_NOT_ALLOWED" });
  }

  try {
    const supabaseUrl = Deno.env.get("SUPABASE_URL");
    const anonKey = Deno.env.get("SUPABASE_ANON_KEY");
    const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");

    if (!supabaseUrl || !anonKey || !serviceKey) {
      return response(500, { error: "SERVER_CONFIGURATION_ERROR" });
    }

    const authorization = req.headers.get("Authorization");

    if (!authorization?.startsWith("Bearer ")) {
      return response(401, { error: "AUTHENTICATION_REQUIRED" });
    }

    const token = authorization.slice(7);

    const authClient = createClient(supabaseUrl, anonKey, {
      auth: {
        persistSession: false,
        autoRefreshToken: false,
      },
    });

    const { data: authData, error: authError } =
      await authClient.auth.getUser(token);

    if (authError || !authData.user) {
      return response(401, { error: "INVALID_USER_SESSION" });
    }

    let body: { transaction_id?: string };

    try {
      body = await req.json();
    } catch {
      return response(400, { error: "INVALID_JSON" });
    }

    const transactionId = body.transaction_id;

    if (
      typeof transactionId !== "string" ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(
        transactionId
      )
    ) {
      return response(400, { error: "INVALID_TRANSACTION_ID" });
    }

    const admin = createClient(supabaseUrl, serviceKey, {
      auth: {
        persistSession: false,
        autoRefreshToken: false,
      },
    });

    const { data: transaction, error: transactionError } = await admin
      .from("transaction_requests")
      .select("id, user_id, status, amount, recipient_name, recipient_account_number, recipient_bank, reference")
      .eq("id", transactionId)
      .maybeSingle();

    if (transactionError) {
      return response(500, { error: "TRANSACTION_LOOKUP_FAILED" });
    }

    if (!transaction) {
      return response(404, { error: "TRANSACTION_NOT_FOUND" });
    }

    if (transaction.user_id !== authData.user.id) {
      return response(403, { error: "TRANSACTION_ACCESS_DENIED" });
    }

    if (transaction.status !== "Pending") {
      return response(409, { error: "TRANSACTION_NOT_PENDING" });
    }

    return response(423, {
      success: false,
      code: "PAYOUTS_DISABLED",
      message:
        "Transaction verified. Real-money payouts remain disabled pending Paga production approval.",
      transaction_id: transaction.id,
      transaction_status: transaction.status,
    });
  } catch {
    return response(500, { error: "INTERNAL_SERVER_ERROR" });
  }
});
