import { timingSafeEqual } from "node:crypto";

Deno.serve(async (req) => {
  const reply = (status: number, message: string) =>
    new Response(
      JSON.stringify({ status: message }),
      {
        status,
        headers: {
          "Content-Type": "application/json",
        },
      },
    );

  if (req.method !== "POST") {
    return reply(405, "METHOD_NOT_ALLOWED");
  }

  try {
    const hashKey = Deno.env.get("PAGA_HASH_KEY");

    if (!hashKey) {
      return reply(503, "CONFIGURATION_ERROR");
    }

    const receivedHash =
      req.headers.get("x-paga-hash-v3");

    const parameters =
      req.headers.get("x-paga-hash-v3-parameters");

    if (
      !receivedHash ||
      !/^[a-fA-F0-9]{128}$/.test(receivedHash) ||
      !parameters
    ) {
      return reply(401, "INVALID_SIGNATURE");
    }

    const body = await req.json();

    if (!body || typeof body !== "object") {
      return reply(400, "INVALID_BODY");
    }

    const fields = parameters
      .split(",")
      .map((field) => field.trim());

    if (fields.at(-1) === "hashKey") {
      fields.pop();
    }

    const required = [
      "transactionReference",
      "transactionDate",
      "amount",
      "accountNumber",
    ];

    const allowed = [...required, "timestamp"];

    if (
      new Set(fields).size !== fields.length ||
      fields.some((field) => !allowed.includes(field)) ||
      required.some((field) => !fields.includes(field))
    ) {
      return reply(400, "INVALID_HASH_PARAMETERS");
    }

    if (
      !Object.hasOwn(body, "transactionReference") ||
      typeof body.transactionDate !== "string" ||
      !body.transactionDate ||
      typeof body.accountNumber !== "string" ||
      !/^\d{10}$/.test(body.accountNumber) ||
      typeof body.amount !== "number" ||
      !Number.isFinite(body.amount) ||
      body.amount <= 0
    ) {
      return reply(400, "INVALID_PAYMENT");
    }

    if (
      body.transactionReference !== null &&
      typeof body.transactionReference !== "string"
    ) {
      return reply(400, "INVALID_REFERENCE");
    }

    let hashInput = "";

    for (const field of fields) {
      const value = body[field];

      if (field === "timestamp" && value == null) {
        continue;
      }

      if (
        field === "transactionReference" &&
        value === null
      ) {
        continue;
      }

      if (
        typeof value !== "string" &&
        typeof value !== "number"
      ) {
        return reply(400, "INVALID_FIELD");
      }

      hashInput += String(value);
    }

    hashInput += hashKey;

    const encoder = new TextEncoder();

    const digest = await crypto.subtle.digest(
      "SHA-512",
      encoder.encode(hashInput),
    );

    const calculatedHash = Array.from(
      new Uint8Array(digest),
    )
      .map((byte) => byte.toString(16).padStart(2, "0"))
      .join("");

    const verified = timingSafeEqual(
      encoder.encode(calculatedHash),
      encoder.encode(receivedHash.toLowerCase()),
    );

    if (!verified) {
      console.warn("Paga signature rejected");
      return reply(401, "INVALID_SIGNATURE");
    }

    if (String(body.statusCode) !== "0") {
      return reply(400, "PAYMENT_NOT_SUCCESSFUL");
    }

    console.info("Paga sandbox signature verified");

    // Verification only.
    // No customer balance is credited.
    // Do not acknowledge payment processing
    // until durable transaction storage is ready.

    return reply(503, "VERIFIED_TEST_ONLY");

  } catch {
    console.error("Paga webhook processing failed");
    return reply(400, "PROCESSING_ERROR");
  }
});
