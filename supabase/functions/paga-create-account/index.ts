
import { createClient } from "npm:@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "https://beeperjoel27-png.github.io",
  "Access-Control-Allow-Headers":
    "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

function reply(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      ...corsHeaders,
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
    },
  });
}

async function sha512(value: string) {
  const bytes = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-512", bytes);

  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") {
    return new Response(null, { headers: corsHeaders });
  }

  if (req.method !== "POST") {
    return reply({ error: "Method not allowed" }, 405);
  }

  try {
    const publicKey = Deno.env.get("PAGA_PUBLIC_KEY");
    const secretKey = Deno.env.get("PAGA_SECRET_KEY");
    const hashKey = Deno.env.get("PAGA_HASH_KEY");

    const supabaseUrl = Deno.env.get("SUPABASE_URL");
    const serviceKey = Deno.env.get(
      "SUPABASE_SERVICE_ROLE_KEY"
    );

    if (
      !publicKey || !secretKey || !hashKey ||
      !supabaseUrl || !serviceKey
    ) {
      return reply({
        error: "Server configuration incomplete"
      }, 500);
    }

    const supabase = createClient(
      supabaseUrl,
      serviceKey,
      {
        auth: {
          persistSession: false,
          autoRefreshToken: false,
        },
      }
    );

    const authorization =
      req.headers.get("Authorization");

    if (!authorization?.startsWith("Bearer ")) {
      return reply({ error: "Login required" }, 401);
    }

    const token = authorization.slice(7);

    const { data: authData, error: authError } =
      await supabase.auth.getUser(token);

    if (authError || !authData.user) {
      return reply({ error: "Invalid session" }, 401);
    }

    const user = authData.user;

    const { data: profile, error: profileError } =
      await supabase
        .from("customer_profiles")
        .select("*")
        .eq("id", user.id)
        .single();

    if (profileError || !profile) {
      return reply({
        error: "Customer profile not found"
      }, 404);
    }

    if (
      profile.account_status !== "Active" ||
      profile.verification_status !== "Verified"
    ) {
      return reply({
        error: "Active and verified profile required"
      }, 403);
    }

    const { data: existing, error: lookupError } =
      await supabase
        .from("paga_customer_accounts")
        .select("*")
        .eq("user_id", user.id)
        .maybeSingle();

    if (lookupError) {
      return reply({
        error: "Account lookup failed"
      }, 500);
    }

    if (existing?.account_number) {
      return reply({
        success: true,
        environment: "SANDBOX",
        account: existing,
      });
    }

    const fullName =
      String(profile.full_name || "").trim();

    const names = fullName.split(/\s+/);

    if (names.length < 2) {
      return reply({
        error: "First and last name required"
      }, 400);
    }

    const phone = profile.phone_number;
    const email = user.email_confirmed_at
      ? user.email
      : null;

    if (!phone && !email) {
      return reply({
        error: "Customer contact details required"
      }, 400);
    }

    const identifier = user.id
      .replace(/-/g, "")
      .slice(0, 26);

    const accountReference =
      existing?.account_reference ||
      `BP-${identifier}`;

    const referenceNumber =
      existing?.reference_number ||
      `BP-${crypto.randomUUID()}`;

    if (!existing) {
      const { error: insertError } =
        await supabase
          .from("paga_customer_accounts")
          .insert({
            user_id: user.id,
            account_reference: accountReference,
            reference_number: referenceNumber,
            account_name: fullName,
            account_status: "PENDING",
            currency: "NGN",
          });

      if (insertError) {
        return reply({
          error: "Account preparation failed. Retry."
        }, 409);
      }
    }

    const baseUrl =
      "https://beta-collect.paga.com/subsidiary-accounts";

    const basicAuth =
      "Basic " + btoa(`${publicKey}:${secretKey}`);

    async function retrieveAccount() {
      const ref = crypto.randomUUID();

      const hash = await sha512(
        ref + accountReference + hashKey
      );

      const response = await fetch(
        `${baseUrl}/${encodeURIComponent(accountReference)}?referenceNumber=${encodeURIComponent(ref)}`,
        {
          headers: {
            Authorization: basicAuth,
            hash,
            Accept: "application/json",
          },
          signal: AbortSignal.timeout(20000),
        }
      );

      if (!response.ok) return null;

      const result = await response.json();

      return String(result.statusCode) === "0"
        ? result
        : null;
    }

    let result = existing
      ? await retrieveAccount()
      : null;

    if (!result) {
      const hash = await sha512(
        referenceNumber +
        accountReference +
        hashKey
      );

      const response = await fetch(baseUrl, {
        method: "POST",
        headers: {
          Authorization: basicAuth,
          hash,
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: JSON.stringify({
          referenceNumber,
          accountReference,
          accountName: fullName,
          firstName: names[0],
          lastName: names.slice(1).join(" "),
          ...(phone ? { phoneNumber: phone } : {}),
          ...(email ? { email } : {}),
          status: "ACTIVE",
        }),
        signal: AbortSignal.timeout(20000),
      });

      result = await response.json();

      if (String(result.statusCode) === "102") {
        result = await retrieveAccount();
      } else if (!response.ok) {
        result = null;
      }
    }

    if (
      !result ||
      String(result.statusCode) !== "0" ||
      result.accountReference !== accountReference ||
      !/^\d{10}$/.test(
        String(result.accountNumber || "")
      ) ||
      result.currency !== "NGN"
    ) {
      return reply({
        success: false,
        error: "Paga account not confirmed. Retry later."
      }, 502);
    }

    const { data: account, error: updateError } =
      await supabase
        .from("paga_customer_accounts")
        .update({
          account_number: result.accountNumber,
          account_name: fullName,
          account_status: result.status,
          updated_at: new Date().toISOString(),
        })
        .eq("user_id", user.id)
        .select()
        .single();

    if (updateError) {
      return reply({
        error: "Account reconciliation required"
      }, 500);
    }

    return reply({
      success: true,
      environment: "SANDBOX",
      account,
    });

  } catch {
    return reply({
      success: false,
      error: "Service temporarily unavailable"
    }, 500);
  }
});

