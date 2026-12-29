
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

    const receivedHash = req.headers.get("x-paga-hash-v3");
    const parameters = req.headers.get(
      "x-paga-hash-v3-parameters",
    );

    if (
      !receivedHash ||
      !/^[a-fA-F0-9]{128}$/.test(receivedHash) ||
      !parameters
    ) {
      return reply(401, "INVALID_SIGNATURE");
    }

    const body = await req.json();

    if (
      !body ||
      typeof body !== "object" ||
      Array.isArray(body)
    ) {
      return reply(400, "INVALID_BODY");
    }

    // Paga's exact header format is still awaiting confirmation.
    // This version retains the comma-separated format
    // currently assumed by our implementation.
    const fields = parameters
      .split(",")
      .map((field) => field.trim());

    if (fields.includes("hashKey")) {
      if (fields.at(-1) !== "hashKey") {
        return reply(400, "INVALID_HASH_PARAMETERS");
      }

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
      fields.length === 0 ||
      new Set(fields).size !== fields.length ||
      fields.some((field) => !allowed.includes(field)) ||
      required.some((field) => !fields.includes(field))
    ) {
      return reply(400, "INVALID_HASH_PARAMETERS");
    }

    if (
      typeof body.transactionReference !== "string" ||
      body.transactionReference.trim() === "" ||
      typeof body.transactionDate !== "string" ||
      body.transactionDate.trim() === "" ||
      typeof body.accountNumber !== "string" ||
      !/^\d{10}$/.test(body.accountNumber) ||
      typeof body.amount !== "number" ||
      !Number.isFinite(body.amount) ||
      body.amount <= 0
    ) {
      return reply(400, "INVALID_PAYMENT");
    }

    let hashInput = "";

    for (const field of fields) {
      const value = body[field];

      // Paga confirmed timestamp is optional.
      // If it is absent, it is not added to the hash input.
      if (field === "timestamp" && value == null) {
        continue;
      }

      if (
        typeof value !== "string" &&
        typeof value !== "number"
      ) {
        return reply(400, "INVALID_HASH_FIELD");
      }

      hashInput += String(value);
    }

    // Paga's hash key is appended after the selected fields.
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

    const expected = calculatedHash.toLowerCase();
    const received = receivedHash.toLowerCase();

    // Constant-time comparison of the two fixed-length hashes.
    let difference = 0;

    for (let i = 0; i < expected.length; i++) {
      difference |=
        expected.charCodeAt(i) ^ received.charCodeAt(i);
    }

    if (difference !== 0) {
      console.warn("Paga signature rejected");
      return reply(401, "INVALID_SIGNATURE");
    }

    if (String(body.statusCode) !== "0") {
      return reply(400, "PAYMENT_NOT_SUCCESSFUL");
    }

    console.info("Paga sandbox signature verified", {
      transactionReference: body.transactionReference,
      accountNumber: body.accountNumber,
    });

    // SAFETY MODE:
    // Signature verification only.
    // No customer balance is credited.
    // No successful payment acknowledgement is sent
    // until durable event storage and processing are implemented.

    return reply(503, "VERIFIED_TEST_ONLY");
  } catch (error) {
    console.error("Paga webhook processing failed", error);
    return reply(400, "PROCESSING_ERROR");
  }
});
