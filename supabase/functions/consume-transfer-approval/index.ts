
import { createClient } from "npm:@supabase/supabase-js@2";

const json = (status: number, body: Record<string, unknown>) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });

function constantTimeEqual(a: string, b: string): boolean {
  const length = Math.max(a.length, b.length);
  let difference = a.length ^ b.length;

  for (let i = 0; i < length; i++) {
    difference |=
      (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  }

  return difference === 0;
}

Deno.serve(async (req) => {
  if (req.method !== "POST") {
    return json(405, { error: "METHOD_NOT_ALLOWED" });
  }

  const expectedSecret =
    Deno.env.get("BEEPERPAY_INTERNAL_CONSUME_SECRET");
  const serviceKey =
    Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  const url = Deno.env.get("SUPABASE_URL");

  if (!expectedSecret || !serviceKey || !url) {
    return json(500, { error: "SERVER_CONFIGURATION_ERROR" });
  }

  const authorization = req.headers.get("Authorization") || "";
  const suppliedSecret = authorization.startsWith("Bearer ")
    ? authorization.slice(7).trim()
    : "";

  if (!constantTimeEqual(suppliedSecret, expectedSecret)) {
    return json(401, { error: "UNAUTHORIZED" });
  }

  try {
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

    const admin = createClient(url, serviceKey, {
      auth: {
        persistSession: false,
        autoRefreshToken: false,
      },
    });

    const { data, error } = await admin.rpc(
      "bp_consume_transfer_auth_approval",
      { p_approval_id: approvalId }
    );

    if (error) {
      return json(500, {
        error: "APPROVAL_CONSUMPTION_FAILED",
      });
    }

    if (!data?.success) {
      return json(409, {
        error: data?.error || "APPROVAL_NOT_CONSUMED",
      });
    }

    return json(200, {
      success: true,
      consumed: true,
      approval_id: data.approval_id,
      transaction_id: data.transaction_id,
      authentication_method: data.authentication_method,
      consumed_at: data.consumed_at,
      message: "Authorization consumed. No money was transferred.",
    });
  } catch {
    return json(400, { error: "INVALID_REQUEST" });
  }
});
