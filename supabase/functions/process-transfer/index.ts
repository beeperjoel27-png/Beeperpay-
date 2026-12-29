
import { createClient } from "npm:@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "https://beeperjoel27-png.github.io",
  "Access-Control-Allow-Headers":
    "authorization, apikey, content-type, x-client-info",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

const reply = (status: number, data: object) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      ...corsHeaders,
      "Content-Type": "application/json",
    },
  });

function toKobo(value: unknown): bigint | null {
  const text = String(value ?? "").trim();

  if (!/^\d+(\.\d{1,2})?$/.test(text)) {
    return null;
  }

  const [naira, fraction = ""] = text.split(".");
  return BigInt(naira) * 100n + BigInt(fraction.padEnd(2, "0"));
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  if (req.method !== "POST") {
    return reply(405, { error: "METHOD_NOT_ALLOWED" });
  }

  try {
    const supabaseUrl = Deno.env.get("SUPABASE_URL");
    const anonKey = Deno.env.get("SUPABASE_ANON_KEY");
    const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");

    if (!supabaseUrl || !anonKey || !serviceKey) {
      return reply(500, { error: "SERVER_CONFIGURATION_ERROR" });
    }

    const authorization = req.headers.get("Authorization");

    if (!authorization?.startsWith("Bearer ")) {
      return reply(401, { error: "AUTHENTICATION_REQUIRED" });
    }

    const authClient = createClient(supabaseUrl, anonKey, {
      auth: {
        persistSession: false,
        autoRefreshToken: false,
      },
    });

    const { data: authData, error: authError } =
      await authClient.auth.getUser(authorization.slice(7));

    if (authError || !authData.user) {
      return reply(401, { error: "INVALID_USER_SESSION" });
    }

    let body: { transaction_id?: string };

    try {
      body = await req.json();
    } catch {
      return reply(400, { error: "INVALID_JSON" });
    }

    const transactionId = body.transaction_id;

    if (
      typeof transactionId !== "string" ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(
        transactionId,
      )
    ) {
      return reply(400, { error: "INVALID_TRANSACTION_ID" });
    }

    const admin = createClient(supabaseUrl, serviceKey, {
      auth: {
        persistSession: false,
        autoRefreshToken: false,
      },
    });

    const { data: transaction, error: transactionError } = await admin
      .from("transaction_requests")
      .select(
        "id, user_id, status, amount, recipient_name, recipient_account_number, recipient_bank, reference",
      )
      .eq("id", transactionId)
      .maybeSingle();

    if (transactionError) {
      return reply(500, { error: "TRANSACTION_LOOKUP_FAILED" });
    }

    if (!transaction) {
      return reply(404, { error: "TRANSACTION_NOT_FOUND" });
    }

    if (transaction.user_id !== authData.user.id) {
      return reply(403, { error: "TRANSACTION_ACCESS_DENIED" });
    }

    if (transaction.status !== "Pending") {
      return reply(409, { error: "TRANSACTION_NOT_PENDING" });
    }

    const { data: approval, error: approvalError } = await admin
      .from("transfer_auth_approvals")
      .select(
        "id, user_id, transaction_id, amount, recipient_account_number, authentication_method, approved_at, consumed_at",
      )
      .eq("transaction_id", transactionId)
      .maybeSingle();

    if (approvalError) {
      return reply(500, { error: "APPROVAL_LOOKUP_FAILED" });
    }

    if (!approval) {
      return reply(403, { error: "TRANSFER_APPROVAL_REQUIRED" });
    }

    if (
      approval.user_id !== authData.user.id ||
      approval.transaction_id !== transaction.id
    ) {
      return reply(403, { error: "APPROVAL_OWNERSHIP_MISMATCH" });
    }

    if (
      approval.authentication_method !== "pin" &&
      approval.authentication_method !== "biometric"
    ) {
      return reply(403, { error: "INVALID_AUTHENTICATION_METHOD" });
    }

    if (!approval.approved_at) {
      return reply(403, { error: "APPROVAL_NOT_CONFIRMED" });
    }

    if (approval.consumed_at !== null) {
      return reply(409, { error: "APPROVAL_ALREADY_CONSUMED" });
    }

    const transactionAmount = toKobo(transaction.amount);
    const approvalAmount = toKobo(approval.amount);

    if (
      transactionAmount === null ||
      approvalAmount === null ||
      transactionAmount <= 0n ||
      transactionAmount !== approvalAmount
    ) {
      return reply(403, { error: "APPROVAL_AMOUNT_MISMATCH" });
    }

    if (
      !transaction.recipient_account_number ||
      approval.recipient_account_number !==
        transaction.recipient_account_number
    ) {
      return reply(403, { error: "APPROVAL_RECIPIENT_MISMATCH" });
    }

    return reply(423, {
      success: false,
      code: "PAYOUTS_DISABLED",
      message:
        "Transaction and authorization verified. Real-money payouts remain disabled pending Paga production approval.",
      transaction_id: transaction.id,
      transaction_status: transaction.status,
      authentication_method: approval.authentication_method,
      payout_enabled: false,
    });
  } catch {
    return reply(500, { error: "INTERNAL_SERVER_ERROR" });
  }
});
