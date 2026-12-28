
import {
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} from "npm:@simplewebauthn/server@13.3.0";

const SUPABASE_URL = Deno.env.get("SUPABASE_URL")!;
const SERVICE_KEY =
  Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ??
  Deno.env.get("BEEPERPAY_SUPABASE_SECRET_KEY");

const RP_ID = "beeperjoel27-png.github.io";
const EXPECTED_ORIGIN = "https://beeperjoel27-png.github.io";

const corsHeaders = {
  "Access-Control-Allow-Origin": EXPECTED_ORIGIN,
  "Access-Control-Allow-Headers": "authorization, apikey, content-type",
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

function fromBase64Url(value: string): Uint8Array {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - base64.length % 4) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

async function database(path: string, method = "GET", body?: unknown) {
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

  const result = await response.text();

  if (!response.ok) {
    console.error("Database error:", result);
    throw new Error("Secure database operation failed");
  }

  return result ? JSON.parse(result) : [];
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
      const credentials = await database(
        `user_biometric_credentials?select=credential_id,transports&user_id=eq.${encodeURIComponent(user.id)}`,
      );

      if (!credentials.length) {
        return reply(404, {
          error: "No biometric device is registered for this account",
        });
      }

      const options = await generateAuthenticationOptions({
        rpID: RP_ID,
        userVerification: "required",
        allowCredentials: credentials.map(
          (credential: { credential_id: string; transports: string[] | null }) => ({
            id: credential.credential_id,
            transports: credential.transports ?? [],
          }),
        ),
      });

      await database("webauthn_challenges", "POST", {
        user_id: user.id,
        challenge: options.challenge,
        purpose: "authentication",
        expires_at: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
      });

      return reply(200, options);
    }

    if (body.action === "verify") {
      const deviceResponse = body.response;

      if (!deviceResponse?.id) {
        return reply(400, { error: "Missing device authentication response" });
      }

      const challengeQuery = new URLSearchParams({
        select: "id,challenge",
        user_id: `eq.${user.id}`,
        purpose: "eq.authentication",
        used_at: "is.null",
        expires_at: `gt.${new Date().toISOString()}`,
        order: "created_at.desc",
        limit: "1",
      });

      const challenges = await database(
        `webauthn_challenges?${challengeQuery.toString()}`,
      );

      if (!challenges.length) {
        return reply(400, {
          error: "Authentication expired. Please try again.",
        });
      }

      const savedChallenge = challenges[0];

      // Consume this challenge once, before verification.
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
        return reply(400, { error: "Challenge already used. Try again." });
      }

      const credentialQuery = new URLSearchParams({
        select: "id,credential_id,public_key,sign_count,transports",
        user_id: `eq.${user.id}`,
        credential_id: `eq.${deviceResponse.id}`,
        limit: "1",
      });

      const storedCredentials = await database(
        `user_biometric_credentials?${credentialQuery.toString()}`,
      );

      if (!storedCredentials.length) {
        return reply(403, { error: "This device is not registered" });
      }

      const stored = storedCredentials[0];

      const verification = await verifyAuthenticationResponse({
        response: deviceResponse,
        expectedChallenge: savedChallenge.challenge,
        expectedOrigin: EXPECTED_ORIGIN,
        expectedRPID: RP_ID,
        credential: {
          id: stored.credential_id,
          publicKey: fromBase64Url(stored.public_key),
          counter: Number(stored.sign_count),
          transports: stored.transports ?? [],
        },
        requireUserVerification: true,
      });

      if (!verification.verified) {
        return reply(401, { error: "Biometric verification failed" });
      }

      const updateQuery = new URLSearchParams({
        id: `eq.${stored.id}`,
        user_id: `eq.${user.id}`,
      });

      await database(
        `user_biometric_credentials?${updateQuery.toString()}`,
        "PATCH",
        {
          sign_count: verification.authenticationInfo.newCounter,
          updated_at: new Date().toISOString(),
        },
      );

      return reply(200, {
        verified: true,
        message: "Biometric authentication successful",
      });
    }

    return reply(400, { error: "Unknown action" });
  } catch (error) {
    console.error("Biometric authentication error:", error);
    return reply(400, {
      error: error instanceof Error ? error.message : "Request failed",
    });
  }
});
