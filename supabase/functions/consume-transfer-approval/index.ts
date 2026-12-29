
import { createClient } from "npm:@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "https://beeperjoel27-png.github.io",
  "Access-Control-Allow-Headers":
    "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

const json = (status: number, body: Record<string, unknown>) =>
  new Response(JSON.stringify(body), {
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
    return json(405, { error: "METHOD_NOT_ALLOWED" });
  }

  const origin = req.headers.get("origin");

  if (origin && origin !== "https://beeperjoel27-png.github.io") {
    return json(403, { error: "ORIGIN_NOT_ALLOWED" });
  }

  const authorization = req.headers.get("Authorization");

  if (!authorization?.startsWith("Bearer ")) {
    return json(401, { error: "UNAUTHORIZED" });
  }

  const token = authorization.slice(7).trim();

  if (!token) {
    return json(401, { error: "UNAUTHORIZED" });
  }

  const url = Deno.env.get("SUPABASE_URL");
  const anonKey = Deno.env.get("SUPABASE_ANON_KEY");
  const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");

  if (!url || !anonKey || !serviceKey) {
    return json(500, { error: "SERVER_CONFIGURATION_ERROR" });
  }

  const authClient = createClient(url, anonKey, {
    global: {
      headers: { Authorization: `Bearer ${token}` },
    },
    auth: {
      persistSession: false,
      autoRefreshToken: false,
    },
  });

  const admin = createClient(url, serviceKey, {
    auth: {
      persistSession: false,
      autoRefreshToken: false,
    },
  });

  try {
    const { data: userData, error: userError } =
      await authClient.auth.getUser();

    if (userError || !userData.user) {
      return json(401, { error: "INVALID_USER_SESSION" });
    }

    const body = await req.json();
    const approvalId = body?.approval_id;

    if (
      typeof approvalId !== "string" ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(
        approvalId
      )
    ) {
      return json(400, { error: "INVALID_APPROVAL_ID" });
    }

    const { data: approval, error: lookupError } = await admin
      .from("transfer_auth_approvals")
      .select("id, user_id, transaction_id, consumed_at")
      .eq("id", approvalId)
      .eq("user_id", userData.user.id)
      .maybeSingle();

    if (lookupError) {
      return json(500, { error: "APPROVAL_LOOKUP_FAILED" });
    }

    if (!approval) {
      return json(404, { error: "APPROVAL_NOT_FOUND" });
    }

    if (approval.consumed_at !== null) {
      return json(409, { error: "APPROVAL_ALREADY_CONSUMED" });
    }

    const { data: result, error: consumeError } = await admin.rpc(
      "bp_consume_transfer_auth_approval",
      { p_approval_id: approvalId }
    );

    if (consumeError) {
      return json(500, { error: "APPROVAL_CONSUMPTION_FAILED" });
    }

    if (!result?.success) {
      return json(409, {
        error: result?.error || "APPROVAL_NOT_CONSUMED",
      });
    }

    return json(200, {
      success: true,
      consumed: true,
      approval_id: result.approval_id,
      transaction_id: result.transaction_id,
      authentication_method: result.authentication_method,
      consumed_at: result.consumed_at,
      message: "Demo authorization consumed. No money was transferred.",
    });
  } catch {
    return json(400, { error: "INVALID_REQUEST" });
  }
});
