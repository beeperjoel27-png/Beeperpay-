
import { createClient } from "npm:@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers":
    "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

const ITERATIONS = 310000;
const MAX_ATTEMPTS = 5;
const LOCK_MINUTES = 15;

const supabaseUrl = Deno.env.get("SUPABASE_URL")!;
const anonKey = Deno.env.get("SUPABASE_ANON_KEY")!;
const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
const pepper = Deno.env.get("BEEPERPAY_PIN_PEPPER");

function response(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      ...corsHeaders,
      "Content-Type": "application/json",
    },
  });
}

function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function fromBase64(value: string): Uint8Array {
  return Uint8Array.from(atob(value), (c) => c.charCodeAt(0));
}

async function hashPin(pin: string): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(16));

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(pin + pepper),
    "PBKDF2",
    false,
    ["deriveBits"],
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations: ITERATIONS,
      hash: "SHA-256",
    },
    key,
    256,
  );

  return `pbkdf2$${ITERATIONS}$${toBase64(salt)}$${toBase64(
    new Uint8Array(bits),
  )}`;
}

async function verifyHash(pin: string, stored: string): Promise<boolean> {
  const parts = stored.split("$");
  if (parts.length !== 4 || parts[0] !== "pbkdf2") return false;

  const iterations = Number(parts[1]);
  if (!Number.isInteger(iterations) || iterations < 100000 ||
      iterations > 1000000) return false;

  const salt = fromBase64(parts[2]);
  const expected = fromBase64(parts[3]);

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(pin + pepper),
    "PBKDF2",
    false,
    ["deriveBits"],
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations,
      hash: "SHA-256",
    },
    key,
    256,
  );

  const actual = new Uint8Array(bits);
  if (actual.length !== expected.length) return false;

  let difference = 0;
  for (let i = 0; i < actual.length; i++) {
    difference |= actual[i] ^ expected[i];
  }

  return difference === 0;
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  if (req.method !== "POST") {
    return response({ error: "POST requests only." }, 405);
  }

  if (!pepper || !supabaseUrl || !anonKey || !serviceKey) {
    return response({ error: "Server security configuration is incomplete." }, 500);
  }

  try {
    const authHeader = req.headers.get("Authorization");

    if (!authHeader?.startsWith("Bearer ")) {
      return response({ error: "Please sign in first." }, 401);
    }

    const token = authHeader.slice(7);

    const authClient = createClient(supabaseUrl, anonKey);
    const { data: authData, error: authError } =
      await authClient.auth.getUser(token);

    if (authError || !authData.user) {
      return response({ error: "Your session is invalid. Please sign in again." }, 401);
    }

    const userId = authData.user.id;

    const admin = createClient(supabaseUrl, serviceKey, {
      auth: {
        autoRefreshToken: false,
        persistSession: false,
      },
    });

    const body = await req.json();
    const action = body.action;
    const pin = String(body.pin ?? "");
    const currentPin = String(body.currentPin ?? "");

    if (!["set", "verify", "change"].includes(action)) {
      return response({ error: "Invalid PIN action." }, 400);
    }

    if (action === "set" || action === "change") {
      if (!/^\d{4}$/.test(pin)) {
        return response({ error: "Your new PIN must contain exactly four digits." }, 400);
      }

      if (/^(\d)\1{3}$/.test(pin)) {
        return response({ error: "Please choose a less predictable PIN." }, 400);
      }

      if (action === "change" && !/^\d{4}$/.test(currentPin)) {
        return response({ error: "Enter your current four-digit PIN." }, 400);
      }
    }

    if (action === "verify" && !/^\d{4}$/.test(pin)) {
      return response({ error: "Enter your four-digit PIN." }, 400);
    }

    const { data: record, error: readError } = await admin
      .schema("private")
      .from("transaction_pins")
      .select("pin_hash, failed_attempts, locked_until")
      .eq("user_id", userId)
      .maybeSingle();

    if (readError) {
      return response({ error: "Could not access PIN settings." }, 500);
    }

    if (action === "set") {
      if (record) {
        return response({ error: "A transaction PIN already exists. Use change instead." }, 409);
      }

      const pinHash = await hashPin(pin);

      const { error } = await admin
        .schema("private")
        .from("transaction_pins")
        .insert({ user_id: userId, pin_hash: pinHash });

      if (error) {
        return response({ error: "Could not create your PIN. Please try again." }, 500);
      }

      return response({ success: true, message: "Transaction PIN created successfully." });
    }

    if (!record) {
      return response({ error: "You have not created a transaction PIN yet." }, 404);
    }

    if (record.locked_until &&
        new Date(record.locked_until).getTime() > Date.now()) {
      return response({
        error: "PIN verification is temporarily locked. Please try again later.",
      }, 423);
    }

    const suppliedPin = action === "change" ? currentPin : pin;
    const correct = await verifyHash(suppliedPin, record.pin_hash);

    if (!correct) {
      const attempts = Number(record.failed_attempts || 0) + 1;
      const lockedUntil = attempts >= MAX_ATTEMPTS
        ? new Date(Date.now() + LOCK_MINUTES * 60 * 1000).toISOString()
        : null;

      await admin
        .schema("private")
        .from("transaction_pins")
        .update({
          failed_attempts: attempts,
          locked_until: lockedUntil,
          updated_at: new Date().toISOString(),
        })
        .eq("user_id", userId);

      if (lockedUntil) {
        return response({
          error: "Too many incorrect attempts. PIN verification is locked for 15 minutes.",
        }, 423);
      }

      return response({ error: "Incorrect PIN." }, 401);
    }

    if (action === "verify") {
      await admin
        .schema("private")
        .from("transaction_pins")
        .update({
          failed_attempts: 0,
          locked_until: null,
          updated_at: new Date().toISOString(),
        })
        .eq("user_id", userId);

      return response({ success: true, message: "PIN verified." });
    }

    const newHash = await hashPin(pin);

    const { error: updateError } = await admin
      .schema("private")
      .from("transaction_pins")
      .update({
        pin_hash: newHash,
        failed_attempts: 0,
        locked_until: null,
        updated_at: new Date().toISOString(),
      })
      .eq("user_id", userId);

    if (updateError) {
      return response({ error: "Could not change your PIN." }, 500);
    }

    return response({ success: true, message: "Transaction PIN changed successfully." });

  } catch (_error) {
    return response({ error: "Something went wrong. Please try again." }, 500);
  }
});
