
import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
} from "npm:@simplewebauthn/server@13.3.0";

const SUPABASE_URL = Deno.env.get("SUPABASE_URL")!;
const SERVICE_KEY =
  Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ??
  Deno.env.get("BEEPERPAY_SUPABASE_SECRET_KEY");

const RP_NAME = "Beeperpay";
const RP_ID = "beeperjoel27-png.github.io";
const EXPECTED_ORIGIN = "https://beeperjoel27-png.github.io";

const corsHeaders = {
  "Access-Control-Allow-Origin": EXPECTED_ORIGIN,
  "Access-Control-Allow-Headers":
    "authorization, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Content-Type": "application/json",
  "Vary": "Origin",
};

function reply(status: number, data: unknown) {
  return new Response(JSON.stringify(data), {
    status,
    headers: corsHeaders,
  });
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

async function database(
  path: string,
  method = "GET",
  body?: unknown,
) {
  const response = await fetch(`${SUPABASE_URL}/rest/v1/${path}`, {
    method,
    headers: {
      apikey: SERVICE_KEY!,
      Authorization: `Bearer ${SERVICE_KEY}`,
      "Content-Type": "application/json",
      Prefer: "return=representation",
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });

  const text = await response.text();

  if (!response.ok) {
    console.error("Database error:", text);
    throw new Error("Secure database operation failed");
  }

  return text ? JSON.parse(text) : [];
}

async function getAuthenticatedUser(req: Request) {
  const authorization = req.headers.get("Authorization");

  if (!authorization?.startsWith("Bearer ")) {
    throw new Error("Please sign in first");
  }

  const response = await fetch(`${SUPABASE_URL}/auth/v1/user`, {
    headers: {
      apikey: SERVICE_KEY!,
      Authorization: authorization,
    },
  });

  if (!response.ok) {
    throw new Error("Your login session is invalid");
  }

  return await response.json();
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") {
    return new Response(null, { headers: corsHeaders });
  }

  if (req.method !== "POST") {
    return reply(405, { error: "POST required" });
  }

  if (req.headers.get("Origin") !== EXPECTED_ORIGIN) {
    return reply(403, { error: "Unapproved website origin" });
  }

  if (!SUPABASE_URL || !SERVICE_KEY) {
    return reply(500, { error: "Server configuration is incomplete" });
  }

  try {
    const user = await getAuthenticatedUser(req);
    const body = await req.json();

    if (body.action === "options") {
      const existing = await database(
        `user_biometric_credentials?select=credential_id&user_id=eq.${encodeURIComponent(user.id)}`,
      );

      const options = await generateRegistrationOptions({
        rpName: RP_NAME,
        rpID: RP_ID,
        userName: user.email ?? user.id,
        userDisplayName: user.user_metadata?.full_name ?? user.email ?? "Beeperpay customer",
        userID: new TextEncoder().encode(user.id),
        attestationType: "none",
        authenticatorSelection: {
          authenticatorAttachment: "platform",
          residentKey: "preferred",
          userVerification: "required",
        },
        excludeCredentials: existing.map((item: { credential_id: string }) => ({
          id: item.credential_id,
        })),
        supportedAlgorithmIDs: [-7, -257],
      });

      await database("webauthn_challenges", "POST", {
        user_id: user.id,
        challenge: options.challenge,
        purpose: "registration",
        expires_at: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
      });

      return reply(200, options);
    }

    if (body.action === "verify") {
      if (!body.response || typeof body.response !== "object") {
        return reply(400, { error: "Missing device registration response" });
      }

      const query = new URLSearchParams({
        select: "id,challenge",
        user_id: `eq.${user.id}`,
        purpose: "eq.registration",
        used_at: "is.null",
        expires_at: `gt.${new Date().toISOString()}`,
        order: "created_at.desc",
        limit: "1",
      });

      const challenges = await database(
        `webauthn_challenges?${query.toString()}`,
      );

      if (!challenges.length) {
        return reply(400, {
          error: "Registration expired. Please start again.",
        });
      }

      const savedChallenge = challenges[0];

      // Consume the challenge before verification to prevent replay.
      const consumeQuery = new URLSearchParams({
        id: `eq.${savedChallenge.id}`,
        user_id: `eq.${user.id}`,
        used_at: "is.null",
      });

      const consumed = await database(
        `webauthn_challenges?${consumeQuery.toString()}`,
        "PATCH",
        { used_at: new Date().toISOString() },
      );

      if (!consumed.length) {
        return reply(400, { error: "Challenge already used. Start again." });
      }

      const verification = await verifyRegistrationResponse({
        response: body.response,
        expectedChallenge: savedChallenge.challenge,
        expectedOrigin: EXPECTED_ORIGIN,
        expectedRPID: RP_ID,
        requireUserVerification: true,
      });

      if (!verification.verified || !verification.registrationInfo) {
        return reply(400, { error: "Device verification failed" });
      }

      const info = verification.registrationInfo;
      const credential = info.credential;

      await database("user_biometric_credentials", "POST", {
        user_id: user.id,
        credential_id: credential.id,
        public_key: toBase64Url(credential.publicKey),
        sign_count: credential.counter,
        transports: body.response.response?.transports ?? [],
        device_type: info.credentialDeviceType,
        backed_up: info.credentialBackedUp,
      });

      return reply(200, {
        verified: true,
        message: "Biometric device registered successfully",
      });
    }

    return reply(400, { error: "Unknown action" });
  } catch (error) {
    console.error("Biometric registration error:", error);
    return reply(400, {
      error: error instanceof Error ? error.message : "Request failed",
    });
  }
});
