
import { createClient } from "npm:@supabase/supabase-js@2";

const SITE_ORIGIN = "https://beeperjoel27-png.github.io";

const cors = {
  "Access-Control-Allow-Origin": SITE_ORIGIN,
  "Access-Control-Allow-Headers":
    "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Vary": "Origin",
};

const URL = Deno.env.get("SUPABASE_URL")!;
const ANON = Deno.env.get("SUPABASE_ANON_KEY")!;
const SERVICE = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
const PEPPER = Deno.env.get("BEEPERPAY_PIN_PEPPER");
const ITERATIONS = 310000;

function reply(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      ...cors,
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
    },
  });
}

function encode(bytes: Uint8Array) {
  return btoa(String.fromCharCode(...bytes));
}

function decode(value: string) {
  return Uint8Array.from(atob(value), c => c.charCodeAt(0));
}

async function derive(
  pin: string,
  salt: Uint8Array,
  iterations: number
) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(pin + PEPPER),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations,
      hash: "SHA-256",
    },
    key,
    256
  );

  return new Uint8Array(bits);
}

async function hashPin(pin: string) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await derive(pin, salt, ITERATIONS);

  return [
    "pbkdf2",
    ITERATIONS,
    encode(salt),
    encode(hash),
  ].join("$");
}

async function checkPin(pin: string, stored: string) {
  const parts = stored.split("$");

  if (parts.length !== 4 || parts[0] !== "pbkdf2") {
    return false;
  }

  const iterations = Number(parts[1]);

  if (
    !Number.isInteger(iterations) ||
    iterations < 100000 ||
    iterations > 1000000
  ) {
    return false;
  }

  const expected = decode(parts[3]);
  const actual = await derive(pin, decode(parts[2]), iterations);

  if (actual.length !== expected.length) return false;

  let difference = 0;

  for (let i = 0; i < actual.length; i++) {
    difference |= actual[i] ^ expected[i];
  }

  return difference === 0;
}

function validPin(pin: unknown): pin is string {
  return typeof pin === "string" && /^\d{4}$/.test(pin);
}

function weakPin(pin: string) {
  return /^(\d)\1{3}$/.test(pin) ||
    [
      "1234", "4321", "0123",
      "9876", "1212", "1122",
      "2580", "1230",
    ].includes(pin);
}

function validUuid(value: unknown): value is string {
  return typeof value === "string" &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
      .test(value);
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: cors });
  }

  if (req.method !== "POST") {
    return reply({ error: "Method not allowed." }, 405);
  }

  const origin = req.headers.get("Origin");

  if (origin && origin !== SITE_ORIGIN) {
    return reply({ error: "Origin not allowed." }, 403);
  }

  if (
    !PEPPER ||
    PEPPER.length < 64 ||
    !URL ||
    !ANON ||
    !SERVICE
  ) {
    return reply({
      error: "Server configuration incomplete.",
    }, 500);
  }

  try {
    const authorization = req.headers.get("Authorization");

    if (!authorization?.startsWith("Bearer ")) {
      return reply({ error: "Please sign in." }, 401);
    }

    const token = authorization.slice(7);

    const auth = createClient(URL, ANON, {
      auth: {
        persistSession: false,
        autoRefreshToken: false,
      },
    });

    const {
      data: authData,
      error: authError,
    } = await auth.auth.getUser(token);

    if (authError || !authData.user) {
      return reply({ error: "Invalid session." }, 401);
    }

    // Always derive the customer ID from the verified session.
    const userId = authData.user.id;

    const admin = createClient(URL, SERVICE, {
      auth: {
        persistSession: false,
        autoRefreshToken: false,
      },
    });

    const body = await req.json();

    if (!body || typeof body !== "object") {
      return reply({ error: "Invalid request." }, 400);
    }

    const action = body.action;
    const pin = body.pin;
    const currentPin = body.currentPin;

    if (
      !["status", "set", "verify", "change", "authorize-transfer"]
        .includes(action)
    ) {
      return reply({ error: "Invalid action." }, 400);
    }

    // A transfer authorization must identify an existing database
    // transaction. Never trust amount or recipient details from the browser.
    if (
      action === "authorize-transfer" &&
      !validUuid(body.transaction_id)
    ) {
      return reply({ error: "Invalid transfer reference." }, 400);
    }

    const {
      data: record,
      error: readError,
    } = await admin.rpc("bp_pin_read", {
      p_user_id: userId,
    });

    if (readError) {
      return reply({
        error: "Unable to access PIN settings.",
      }, 500);
    }

    const locked = Boolean(
      record?.locked_until &&
      new Date(record.locked_until).getTime() > Date.now()
    );

    if (action === "status") {
      return reply({
        success: true,
        hasPin: Boolean(record),
        locked,
      });
    }

    if (!validPin(pin)) {
      return reply({
        error: "Enter exactly four digits.",
      }, 400);
    }

    if (
      ["set", "change"].includes(action) &&
      weakPin(pin)
    ) {
      return reply({
        error: "Choose a less predictable PIN.",
      }, 400);
    }

    if (action === "set") {
      if (record) {
        return reply({
          error: "Transaction PIN already exists.",
        }, 409);
      }

      const pinHash = await hashPin(pin);

      const {
        data: created,
        error,
      } = await admin.rpc("bp_pin_create", {
        p_user_id: userId,
        p_pin_hash: pinHash,
      });

      if (error) {
        return reply({ error: "Unable to create PIN." }, 500);
      }

      if (!created) {
        return reply({ error: "PIN already exists." }, 409);
      }

      return reply({
        success: true,
        message: "Transaction PIN created.",
      });
    }

    if (!record) {
      return reply({
        error: "Create your transaction PIN first.",
      }, 404);
    }

    if (locked) {
      return reply({ error: "PIN temporarily locked." }, 423);
    }

    if (
      action === "change" &&
      !validPin(currentPin)
    ) {
      return reply({
        error: "Enter your current PIN.",
      }, 400);
    }

    const suppliedPin =
      action === "change" ? currentPin : pin;

    const correct = await checkPin(
      suppliedPin,
      record.pin_hash
    );

    const newHash =
      correct && action === "change"
        ? await hashPin(pin)
        : null;

    const {
      data: result,
      error: attemptError,
    } = await admin.rpc("bp_pin_attempt", {
      p_user_id: userId,
      p_expected_hash: record.pin_hash,
      p_correct: correct,
      p_new_hash: newHash,
    });

    if (attemptError) {
      return reply({
        error: "PIN verification unavailable.",
      }, 500);
    }

    if (result === "LOCKED") {
      return reply({
        error: "Too many attempts. Try again later.",
      }, 423);
    }

    if (result === "INCORRECT") {
      return reply({
        error: "Incorrect transaction PIN.",
      }, 403);
    }

    if (result === "RETRY") {
      return reply({
        error: "PIN settings changed. Try again.",
      }, 409);
    }

    if (result === "NOT_FOUND") {
      return reply({
        error: "Transaction PIN not found.",
      }, 404);
    }

    if (result !== "VERIFIED") {
      return reply({
        error: "Verification unsuccessful.",
      }, 500);
    }

    // Only a successfully verified PIN can reach this section.
    // The database function obtains the transfer details from
    // transaction_requests using the authenticated user's ID.
    if (action === "authorize-transfer") {
      const {
        data: approval,
        error: approvalError,
      } = await admin.rpc("bp_create_transfer_auth_approval", {
        p_user_id: userId,
        p_transaction_id: body.transaction_id,
        p_authentication_method: "pin",
      });

      if (approvalError || !approval?.success || !approval?.approval_id) {
        return reply({
          error: "PIN verified, but transfer authorization could not be created. Please check the transfer status.",
        }, 409);
      }

      return reply({
        success: true,
        authorized: true,
        approval_id: approval.approval_id,
        transaction_id: approval.transaction_id,
        authentication_method: "pin",
        message: "Transfer authorization recorded.",
      });
    }

    return reply({
      success: true,
      message: action === "change"
        ? "Transaction PIN changed successfully."
        : "Transaction PIN verified.",
    });

  } catch {
    return reply({
      error: "Unable to process request.",
    }, 500);
  }
});
