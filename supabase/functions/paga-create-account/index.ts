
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

async function sha512(value: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-512",
    new TextEncoder().encode(value),
  );

  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function readPagaResponse(response: Response) {
  const raw = await response.text();

  try {
    return JSON.parse(raw);
  } catch {
    return {
      statusCode: "INVALID_RESPONSE",
      statusMessage: raw.slice(0, 180),
    };
  }
}

function safePagaLog(
  operation: string,
  httpStatus: number,
  result: Record<string, unknown>,
) {
  console.info("PAGA_ACCOUNT_DIAGNOSTIC", {
    operation,
    httpStatus,
    statusCode: String(result.statusCode ?? "MISSING"),
    statusMessage: String(
      result.statusMessage ?? "No message returned",
    ).slice(0, 180),
  });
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
    const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");

    if (
      !publicKey || !secretKey || !hashKey ||
      !supabaseUrl || !serviceKey
    ) {
      console.error("Paga account configuration incomplete");
      return reply({ error: "Server configuration incomplete" }, 500);
    }

    const authorization = req.headers.get("Authorization");

    if (!authorization?.startsWith("Bearer ")) {
      return reply({ error: "Login required" }, 401);
    }

    const token = authorization.slice(7);

    const supabase = createClient(
      supabaseUrl,
      serviceKey,
      {
        auth: {
          persistSession: false,
          autoRefreshToken: false,
        },
      },
    );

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
      return reply({ error: "Customer profile not found" }, 404);
    }

    if (
      profile.account_status !== "Active" ||
      profile.verification_status !== "Verified"
    ) {
      return reply({
        error: "Active and verified profile required",
      }, 403);
    }

    const { data: existing, error: lookupError } =
      await supabase
        .from("paga_customer_accounts")
        .select("*")
        .eq("user_id", user.id)
        .maybeSingle();

    if (lookupError) {
      console.error("Paga account database lookup failed");
      return reply({ error: "Account lookup failed" }, 500);
    }

    if (
      existing?.account_number &&
      /^\d{10}$/.test(String(existing.account_number)) &&
      existing.account_status === "ACTIVE"
    ) {
      return reply({
        success: true,
        environment: "SANDBOX",
        account: existing,
      });
    }

    const fullName = String(profile.full_name || "").trim();
    const names = fullName.split(/\s+/).filter(Boolean);

    if (names.length < 2) {
      return reply({ error: "First and last name required" }, 400);
    }

    const phone = String(profile.phone_number || "").trim();
    const email = user.email_confirmed_at ? user.email : null;

    if (!phone && !email) {
      return reply({
        error: "A verified email or phone number is required",
      }, 400);
    }

    // Keep the same account references when retrying an existing request.
    const identifier = user.id.replace(/-/g, "").slice(0, 26);

    const accountReference =
      existing?.account_reference || `BP-${identifier}`;

    const referenceNumber =
      existing?.reference_number || `BP-${crypto.randomUUID()}`;

    if (
      accountReference.length < 11 ||
      accountReference.length > 30
    ) {
      return reply({ error: "Invalid account reference" }, 500);
    }

    if (!existing) {
      const { error: insertError } = await supabase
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
        console.error("Paga account preparation failed");
        return reply({
          error: "Account preparation failed. Please retry.",
        }, 409);
      }
    }

    const baseUrl =
      "https://beta-collect.paga.com/subsidiary-accounts";

    const basicAuth =
      "Basic " + btoa(`${publicKey}:${secretKey}`);

    async function retrieveAccount() {
      const retrieveReference = crypto.randomUUID();

      const hash = await sha512(
        retrieveReference + accountReference + hashKey,
      );

      const response = await fetch(
        `${baseUrl}/${encodeURIComponent(accountReference)}?referenceNumber=${encodeURIComponent(retrieveReference)}`,
        {
          method: "GET",
          headers: {
            Authorization: basicAuth,
            hash,
            Accept: "application/json",
          },
          signal: AbortSignal.timeout(20000),
        },
      );

      const result = await readPagaResponse(response);

      safePagaLog("RETRIEVE", response.status, result);

      if (
        response.ok &&
        String(result.statusCode) === "0"
      ) {
        return result;
      }

      return null;
    }

    // First check whether a previous attempt already created the account.
    let result = existing ? await retrieveAccount() : null;

    if (!result) {
      // Paga's documented creation hash order:
      // referenceNumber + accountReference + iifiNumber
      // + bankPublicId + destination + accountNumber
      // + callbackUrl + hashKey.
      //
      // Optional fields not being sent must be empty strings.
      const createHashInput = [
        referenceNumber,
        accountReference,
        "", // iifiNumber
        "", // autoSweep.bankPublicId
        "", // autoSweep.destination
        "", // autoSweep.accountNumber
        "", // callbackUrl
        hashKey,
      ].join("");

      const hash = await sha512(createHashInput);

      const requestBody = {
        referenceNumber,
        accountReference,
        accountName: fullName,
        firstName: names[0],
        lastName: names.slice(1).join(" "),
        ...(phone ? { phoneNumber: phone } : {}),
        ...(email ? { email } : {}),
        status: "ACTIVE",
      };

      const response = await fetch(baseUrl, {
        method: "POST",
        headers: {
          Authorization: basicAuth,
          hash,
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: JSON.stringify(requestBody),
        signal: AbortSignal.timeout(20000),
      });

      result = await readPagaResponse(response);

      safePagaLog("CREATE", response.status, result);

      // A duplicate response can mean a previous request succeeded.
      if (String(result.statusCode) === "102") {
        result = await retrieveAccount();
      }

      if (!response.ok && !result) {
        return reply({
          success: false,
          error: "Paga rejected the account request.",
          pagaHttpStatus: response.status,
          pagaStatusCode: "REQUEST_FAILED",
        }, 502);
      }
    }

    if (
      !result ||
      String(result.statusCode) !== "0" ||
      result.accountReference !== accountReference ||
      !/^\d{10}$/.test(String(result.accountNumber || "")) ||
      result.currency !== "NGN" ||
      result.status !== "ACTIVE"
    ) {
      const statusCode = String(result?.statusCode ?? "UNKNOWN");
      const statusMessage = String(
        result?.statusMessage ?? "Paga did not confirm the account",
      ).slice(0, 180);

      console.warn("PAGA_ACCOUNT_NOT_CONFIRMED", {
        statusCode,
        statusMessage,
      });

      return reply({
        success: false,
        error: "Paga has not confirmed the account yet.",
        pagaStatusCode: statusCode,
        pagaStatusMessage: statusMessage,
      }, 502);
    }

    const { data: account, error: updateError } =
      await supabase
        .from("paga_customer_accounts")
        .update({
          account_number: result.accountNumber,
          account_name: fullName,
          account_status: result.status,
          currency: "NGN",
          updated_at: new Date().toISOString(),
        })
        .eq("user_id", user.id)
        .select()
        .single();

    if (updateError) {
      console.error("Paga account database reconciliation failed");
      return reply({
        success: false,
        error: "Paga account created but database reconciliation is required.",
      }, 500);
    }

    return reply({
      success: true,
      environment: "SANDBOX",
      account,
    });

  } catch (error) {
    console.error("Paga account function failed", {
      errorName: error instanceof Error ? error.name : "UnknownError",
    });

    return reply({
      success: false,
      error: "Service temporarily unavailable. Check function logs.",
    }, 500);
  }
});
