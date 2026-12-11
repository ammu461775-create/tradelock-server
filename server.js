require("dotenv").config();
const express = require("express");
const crypto = require("crypto");
const cors = require("cors");
const { MongoClient } = require("mongodb");

const app = express();
const PORT = process.env.PORT || 3000;

const RAZORPAY_KEY_ID = process.env.RAZORPAY_KEY_ID || "";
const RAZORPAY_KEY_SECRET = process.env.RAZORPAY_KEY_SECRET || "";
const WEBHOOK_SECRET = process.env.RAZORPAY_WEBHOOK_SECRET || "";
const KEY_SALT = process.env.PRO_KEY_SALT || "tradelock_default_salt_2026";
const PRO_PRICE_PAISE = Number(process.env.PRO_PRICE_PAISE || 29900);
const PRO_VALIDITY_DAYS = Number(process.env.PRO_VALIDITY_DAYS || 30);
const PRO_VALIDITY_MS = PRO_VALIDITY_DAYS * 24 * 60 * 60 * 1000;
const MONGODB_URI = process.env.MONGODB_URI || "";

app.use(cors());

app.use(
  express.json({
    verify: (req, _res, buf) => {
      req.rawBody = buf;
    },
  })
);

let dbInstance = null;
let mongoClient = null;
let connectingPromise = null;

async function getDb() {
  if (dbInstance) return dbInstance;

  if (!MONGODB_URI) {
    throw new Error("MONGODB_URI is missing in environment variables");
  }

  if (connectingPromise) {
    return connectingPromise;
  }

  connectingPromise = (async () => {
    try {
      const client = new MongoClient(MONGODB_URI, {
        maxPoolSize: 10,
        serverSelectionTimeoutMS: 10000,
      });
      await client.connect();
      const db = client.db("tradelock");

      await db.collection("users").createIndex({ mobile: 1 }, { unique: true });
      await db.collection("day_locks").createIndex({ lockKey: 1 }, { unique: true });
      await db.collection("licenses_by_device").createIndex({ deviceId: 1 }, { unique: true });
      await db.collection("licenses_by_key").createIndex({ key: 1 }, { unique: true });
      await db.collection("licenses_by_mobile").createIndex({ mobile: 1 }, { unique: true });
      await db.collection("processed_events").createIndex({ eventId: 1 }, { unique: true });

      mongoClient = client;
      dbInstance = db;
      console.log("Connected to MongoDB Atlas (tradelock)");
      return db;
    } catch (err) {
      dbInstance = null;
      mongoClient = null;
      throw err;
    } finally {
      connectingPromise = null;
    }
  })();

  return connectingPromise;
}

function normalizeMobile(mobile) {
  return String(mobile || "").replace(/\D/g, "").trim();
}

function generateProKey(seedId, paymentId) {
  const hash = crypto
    .createHmac("sha256", KEY_SALT)
    .update(`${seedId}:${paymentId}`)
    .digest("hex")
    .substring(0, 12)
    .toUpperCase();
  return `TLPRO-${hash.slice(0, 4)}-${hash.slice(4, 8)}-${hash.slice(8, 12)}`;
}

function verifyRazorpaySignature(rawBodyBuffer, signatureHeader, secret) {
  if (!rawBodyBuffer || !signatureHeader || !secret) return false;
  const expected = crypto
    .createHmac("sha256", secret)
    .update(rawBodyBuffer)
    .digest("hex");
  const sigBuf = Buffer.from(signatureHeader, "utf8");
  const expBuf = Buffer.from(expected, "utf8");
  if (sigBuf.length !== expBuf.length) return false;
  return crypto.timingSafeEqual(sigBuf, expBuf);
}

app.get("/health", async (_req, res) => {
  try {
    await getDb();
    res.json({ ok: true, service: "tradelock-server", db: "connected" });
  } catch (err) {
    res.status(500).json({ ok: false, service: "tradelock-server", db: "disconnected", error: err.message });
  }
});

// --- AUTH: REGISTER ---
app.post("/api/register", async (req, res) => {
  try {
    const mobile = normalizeMobile(req.body?.mobile);
    const password = String(req.body?.password || "");
    const name = String(req.body?.name || "").trim();

    if (mobile.length < 10) {
      return res.status(400).json({ ok: false, message: "Valid mobile number daalo" });
    }
    if (!password || password.length < 4) {
      return res.status(400).json({ ok: false, message: "Password kam se kam 4 characters ka hona chahiye" });
    }

    const db = await getDb();
    const users = db.collection("users");

    const existing = await users.findOne({ mobile });
    if (existing) {
      return res.status(409).json({ ok: false, message: "Ye mobile number pehle se registered hai" });
    }

    const now = new Date().toISOString();
    const userDoc = {
      mobile,
      name,
      password,
      createdAt: now,
      updatedAt: now,
    };

    await users.insertOne(userDoc);

    return res.status(201).json({
      ok: true,
      message: "Account create ho gaya",
      user: {
        mobile: userDoc.mobile,
        name: userDoc.name,
        createdAt: userDoc.createdAt,
      },
    });
  } catch (err) {
    if (err.code === 11000) {
      return res.status(409).json({ ok: false, message: "Ye mobile number pehle se registered hai" });
    }
    console.error("Register error:", err);
    return res.status(500).json({ ok: false, message: "Server error during registration" });
  }
});

// --- AUTH: LOGIN ---
app.post("/api/login", async (req, res) => {
  try {
    const mobile = normalizeMobile(req.body?.mobile);
    const password = String(req.body?.password || "");

    if (!mobile || !password) {
      return res.status(400).json({ ok: false, message: "Mobile number aur password dono daalo" });
    }

    const db = await getDb();
    const users = db.collection("users");

    const user = await users.findOne({ mobile });
    if (!user) {
      return res.status(404).json({ ok: false, message: "Account nahi mila, pehle register karo" });
    }

    if (user.password !== password) {
      return res.status(401).json({ ok: false, message: "Galat password hai" });
    }

    return res.json({
      ok: true,
      message: "Login successful",
      user: {
        mobile: user.mobile,
        name: user.name || "",
        createdAt: user.createdAt,
      },
    });
  } catch (err) {
    console.error("Login error:", err);
    return res.status(500).json({ ok: false, message: "Server error during login" });
  }
});

// --- AUTH: OTP-LESS PASSWORD RECOVERY ---
app.post("/api/recover-password", async (req, res) => {
  try {
    const mobile = normalizeMobile(req.body?.mobile);
    if (mobile.length < 10) {
      return res.status(400).json({ ok: false, message: "Valid mobile number daalo" });
    }

    const db = await getDb();
    const users = db.collection("users");

    const user = await users.findOne({ mobile });
    if (!user) {
      return res.status(404).json({ ok: false, message: "Is mobile number se koi account nahi mila" });
    }

    return res.json({
      ok: true,
      message: "Saved password mil gaya",
      mobile: user.mobile,
      password: user.password,
    });
  } catch (err) {
    console.error("Recover password error:", err);
    return res.status(500).json({ ok: false, message: "Server error during password recovery" });
  }
});

// --- AUTH: CHANGE / UPDATE PASSWORD ---
app.post("/api/change-password", async (req, res) => {
  try {
    const mobile = normalizeMobile(req.body?.mobile);
    const oldPassword = String(req.body?.oldPassword || "");
    const newPassword = String(req.body?.newPassword || "");
    const confirmPassword = String(req.body?.confirmPassword || "");

    if (!mobile || !oldPassword || !newPassword || !confirmPassword) {
      return res.status(400).json({
        ok: false,
        message: "Mobile, old password, new password aur confirm password sab zaroori hain",
      });
    }

    if (newPassword.length < 4) {
      return res.status(400).json({
        ok: false,
        message: "Naya password kam se kam 4 characters ka hona chahiye",
      });
    }

    if (newPassword !== confirmPassword) {
      return res.status(400).json({
        ok: false,
        message: "New password aur confirm password match nahi kar rahe",
      });
    }

    const db = await getDb();
    const users = db.collection("users");

    const user = await users.findOne({ mobile });
    if (!user) {
      return res.status(404).json({ ok: false, message: "Account nahi mila" });
    }

    if (user.password !== oldPassword) {
      return res.status(401).json({ ok: false, message: "Purana password galat hai" });
    }

    const now = new Date().toISOString();
    await users.updateOne(
      { mobile },
      { $set: { password: newPassword, updatedAt: now } }
    );

    return res.json({
      ok: true,
      message: "Password successfully update ho gaya",
    });
  } catch (err) {
    console.error("Change password error:", err);
    return res.status(500).json({ ok: false, message: "Server error while updating password" });
  }
});

// --- RAZORPAY PAYMENT LINK ---
app.get("/pay", async (req, res) => {
  try {
    const deviceId = String(req.query.deviceId || "").trim();
    const mobile = normalizeMobile(req.query.mobile || req.query.contact || "");
    if (!deviceId) {
      return res.status(400).send("Device ID missing");
    }
    if (!RAZORPAY_KEY_ID || !RAZORPAY_KEY_SECRET) {
      return res.status(500).send("Razorpay keys missing on server");
    }

    const auth = Buffer.from(`${RAZORPAY_KEY_ID}:${RAZORPAY_KEY_SECRET}`).toString("base64");
    const payload = {
      amount: PRO_PRICE_PAISE,
      currency: "INR",
      description: "TradeLock Pro Activation (1 Month)",
      notes: {
        deviceId,
        mobile,
      },
      reminder_enable: false,
    };

    if (mobile.length >= 10) {
      payload.customer = {
        contact: `+91${mobile.slice(-10)}`,
      };
    }

    const response = await fetch("https://api.razorpay.com/v1/payment_links", {
      method: "POST",
      headers: {
        Authorization: `Basic ${auth}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(payload),
    });

    const data = await response.json();
    if (!response.ok || !data.short_url) {
      return res.status(500).json({ ok: false, error: data });
    }

    return res.redirect(data.short_url);
  } catch (err) {
    return res.status(500).send("Error creating payment link");
  }
});

// --- RAZORPAY WEBHOOK ---
app.post("/webhook/razorpay", async (req, res) => {
  try {
    const signature = req.get("X-Razorpay-Signature");
    const eventId = req.get("X-Razorpay-Event-Id") || "";

    if (!verifyRazorpaySignature(req.rawBody, signature, WEBHOOK_SECRET)) {
      return res.status(401).json({ ok: false, error: "Invalid signature" });
    }

    const payload = req.body || {};
    const eventName = payload.event || "";
    const db = await getDb();
    const eventsCol = db.collection("processed_events");
    const byDeviceCol = db.collection("licenses_by_device");
    const byKeyCol = db.collection("licenses_by_key");
    const byMobileCol = db.collection("licenses_by_mobile");

    if (eventId) {
      const alreadyProcessed = await eventsCol.findOne({ eventId });
      if (alreadyProcessed) {
        return res.status(200).json({ ok: true, duplicate: true });
      }
    }

    const paymentEntity = payload?.payload?.payment?.entity || {};
    const paymentLinkEntity = payload?.payload?.payment_link?.entity || {};
    const orderEntity = payload?.payload?.order?.entity || {};

    const notes =
      paymentEntity.notes ||
      paymentLinkEntity.notes ||
      orderEntity.notes ||
      {};

    const deviceId = String(
      notes.deviceId ||
        notes.device_id ||
        paymentLinkEntity.reference_id ||
        ""
    ).trim();

    const mobile = normalizeMobile(
      notes.mobile ||
        paymentEntity.contact ||
        paymentLinkEntity?.customer?.contact ||
        ""
    );

    const paymentId = String(
      paymentEntity.id || paymentLinkEntity.id || orderEntity.id || ""
    ).trim();

    if (
      (eventName === "payment_link.paid" ||
        eventName === "order.paid" ||
        eventName === "payment.captured") &&
      paymentId &&
      (deviceId || mobile)
    ) {
      const existingDeviceRec = deviceId ? await byDeviceCol.findOne({ deviceId }) : null;
      const existingMobileRec = mobile ? await byMobileCol.findOne({ mobile }) : null;
      const existingRec = existingDeviceRec || existingMobileRec;

      const seedId = deviceId || mobile;
      const licenseKey = existingRec?.key || generateProKey(seedId, paymentId);
      const nowMs = Date.now();

      // Key is generated upon payment, but 30-day timer starts only when user clicks ACTIVATE KEY in app
      const activated = Boolean(existingRec?.activated);
      const purchasedAtMillis = Number(existingRec?.purchasedAtMillis || 0);
      const expiresAtMillis = Number(existingRec?.expiresAtMillis || 0);

      const record = {
        ok: true,
        key: licenseKey,
        deviceId: deviceId || existingRec?.deviceId || "",
        mobile: mobile || existingRec?.mobile || "",
        paymentId,
        eventName,
        activated,
        purchasedAtMillis,
        expiresAtMillis,
        updatedAt: new Date(nowMs).toISOString(),
      };

      if (record.deviceId) {
        await byDeviceCol.updateOne({ deviceId: record.deviceId }, { $set: record }, { upsert: true });
      }
      if (record.mobile) {
        await byMobileCol.updateOne({ mobile: record.mobile }, { $set: record }, { upsert: true });
      }
      await byKeyCol.updateOne({ key: licenseKey }, { $set: record }, { upsert: true });

      if (eventId) {
        await eventsCol.updateOne(
          { eventId },
          { $set: { eventId, processedAt: new Date().toISOString() } },
          { upsert: true }
        );
      }
    }

    return res.status(200).json({ ok: true });
  } catch (err) {
    console.error("Webhook error:", err);
    return res.status(500).json({ ok: false, error: "Webhook processing error" });
  }
});

// --- PRO: CHECK DEVICE / SUBSCRIPTION ---
app.post("/api/pro/check-device", async (req, res) => {
  try {
    const deviceId = String(req.body?.deviceId || "").trim();
    const mobile = normalizeMobile(req.body?.mobile || "");

    if (!deviceId && !mobile) {
      return res.status(400).json({ ok: false, active: false, message: "Device ID or mobile required" });
    }

    const db = await getDb();
    let record = null;
    if (deviceId) {
      record = await db.collection("licenses_by_device").findOne({ deviceId });
    }
    if (!record && mobile) {
      record = await db.collection("licenses_by_mobile").findOne({ mobile });
    }

    if (record && record.key) {
      const nowMs = Date.now();
      const activated = Boolean(record.activated || Number(record.purchasedAtMillis || 0) > 0);
      const expiresAtMillis = Number(record.expiresAtMillis || 0);
      const purchasedAtMillis = Number(record.purchasedAtMillis || 0);

      if (!activated) {
        return res.json({
          ok: true,
          active: false,
          key: record.key,
          mobile: record.mobile || mobile,
          purchasedAtMillis: 0,
          expiresAtMillis: 0,
          message: "Key generated. Enter key & tap ACTIVATE KEY to start 30-day timer.",
        });
      }

      const isValidNow = expiresAtMillis <= 0 || expiresAtMillis > nowMs;
      if (isValidNow) {
        return res.json({
          ok: true,
          active: true,
          key: record.key,
          mobile: record.mobile || mobile,
          purchasedAtMillis,
          expiresAtMillis,
          message: "Pro license active",
        });
      }

      return res.json({
        ok: true,
        active: false,
        expired: true,
        key: record.key,
        mobile: record.mobile || mobile,
        purchasedAtMillis,
        expiresAtMillis,
        message: "Pro subscription expired",
      });
    }

    return res.json({
      ok: true,
      active: false,
      key: null,
      message: "Payment pending",
    });
  } catch (err) {
    console.error("Check device error:", err);
    return res.status(500).json({ ok: false, active: false, message: "Server error" });
  }
});

// --- PRO: RECOVER KEY BY MOBILE ---
app.post("/api/pro/recover-key", async (req, res) => {
  try {
    const mobile = normalizeMobile(req.body?.mobile || "");
    const deviceId = String(req.body?.deviceId || "").trim();

    if (mobile.length < 10) {
      return res.status(400).json({ ok: false, active: false, message: "Valid mobile number required" });
    }

    const db = await getDb();
    const byMobileCol = db.collection("licenses_by_mobile");
    const byDeviceCol = db.collection("licenses_by_device");
    const byKeyCol = db.collection("licenses_by_key");

    const record = await byMobileCol.findOne({ mobile });
    if (!record || !record.key) {
      return res.status(404).json({
        ok: false,
        active: false,
        message: "No Pro license found for this mobile number",
      });
    }

    if (record.deviceId && deviceId && record.deviceId !== deviceId) {
      return res.status(403).json({
        ok: false,
        active: false,
        message: "This Pro key is already bound to another device",
      });
    }

    const nowMs = Date.now();
    const activated = Boolean(record.activated || Number(record.purchasedAtMillis || 0) > 0);
    const purchasedAtMillis = activated ? Number(record.purchasedAtMillis || 0) : 0;
    const expiresAtMillis = activated
      ? Number(record.expiresAtMillis || (purchasedAtMillis + PRO_VALIDITY_MS))
      : 0;

    const updatedRecord = {
      ...record,
      mobile,
      deviceId: deviceId || record.deviceId || "",
      activated,
      purchasedAtMillis,
      expiresAtMillis,
      updatedAt: new Date(nowMs).toISOString(),
    };

    if (updatedRecord.deviceId) {
      await byDeviceCol.updateOne({ deviceId: updatedRecord.deviceId }, { $set: updatedRecord }, { upsert: true });
    }
    await byMobileCol.updateOne({ mobile }, { $set: updatedRecord }, { upsert: true });
    await byKeyCol.updateOne({ key: updatedRecord.key }, { $set: updatedRecord }, { upsert: true });

    const isValidNow = activated && expiresAtMillis > nowMs;
    return res.json({
      ok: true,
      active: isValidNow,
      expired: activated && expiresAtMillis <= nowMs,
      key: updatedRecord.key,
      mobile,
      purchasedAtMillis,
      expiresAtMillis,
      message: isValidNow
        ? "Already key active! Pro key recovered."
        : "Key recovered. Enter it & tap ACTIVATE KEY to start 30-day timer.",
    });
  } catch (err) {
    console.error("Recover key error:", err);
    return res.status(500).json({ ok: false, active: false, message: "Server error during key recovery" });
  }
});

// --- PRO: ACTIVATE KEY ---
app.post("/api/pro/activate-key", async (req, res) => {
  try {
    const key = String(req.body?.key || "").trim().toUpperCase();
    const deviceId = String(req.body?.deviceId || "").trim();
    const mobile = normalizeMobile(req.body?.mobile || "");

    if (!key) {
      return res.status(400).json({ ok: false, active: false, message: "Key is required" });
    }

    const db = await getDb();
    const byKeyCol = db.collection("licenses_by_key");
    const byDeviceCol = db.collection("licenses_by_device");
    const byMobileCol = db.collection("licenses_by_mobile");

    const record = await byKeyCol.findOne({ key });

    if (!record) {
      return res.status(404).json({ ok: false, active: false, message: "Invalid Pro key" });
    }

    if (record.deviceId && deviceId && record.deviceId !== deviceId) {
      return res.status(403).json({
        ok: false,
        active: false,
        message: "This key is registered to another device",
      });
    }

    const nowMs = Date.now();
    const alreadyActivated = Boolean(record.activated || Number(record.purchasedAtMillis || 0) > 0);
    const existingExpiry = Number(record.expiresAtMillis || 0);

    if (alreadyActivated && existingExpiry > 0 && existingExpiry > nowMs) {
      return res.json({
        ok: true,
        active: true,
        alreadyActive: true,
        key: record.key,
        mobile: mobile || record.mobile || "",
        purchasedAtMillis: Number(record.purchasedAtMillis || nowMs),
        expiresAtMillis: existingExpiry,
        message: "Already key active! Pro timer is already running.",
      });
    }

    if (alreadyActivated && existingExpiry > 0 && existingExpiry <= nowMs) {
      return res.json({
        ok: false,
        active: false,
        expired: true,
        key: record.key,
        purchasedAtMillis: Number(record.purchasedAtMillis || 0),
        expiresAtMillis: existingExpiry,
        message: "This Pro key has expired (30 days validity completed)",
      });
    }

    const purchasedAtMillis = nowMs;
    const expiresAtMillis = purchasedAtMillis + PRO_VALIDITY_MS;

    const updatedRecord = {
      ...record,
      deviceId: deviceId || record.deviceId || "",
      mobile: mobile || record.mobile || "",
      activated: true,
      purchasedAtMillis,
      expiresAtMillis,
      updatedAt: new Date(nowMs).toISOString(),
    };

    await byKeyCol.updateOne({ key }, { $set: updatedRecord }, { upsert: true });
    if (updatedRecord.deviceId) {
      await byDeviceCol.updateOne({ deviceId: updatedRecord.deviceId }, { $set: updatedRecord }, { upsert: true });
    }
    if (updatedRecord.mobile) {
      await byMobileCol.updateOne({ mobile: updatedRecord.mobile }, { $set: updatedRecord }, { upsert: true });
    }

    return res.json({
      ok: true,
      active: true,
      key: updatedRecord.key,
      mobile: updatedRecord.mobile,
      purchasedAtMillis,
      expiresAtMillis,
      message: "Key activated! 30-day Pro timer started.",
    });
  } catch (err) {
    console.error("Activate key error:", err);
    return res.status(500).json({ ok: false, active: false, message: "Server error" });
  }
});

// --- PRO: SYNC SUBSCRIPTION TIMESTAMPS ---
app.post("/api/pro/sync-subscription", async (req, res) => {
  try {
    const key = String(req.body?.key || req.body?.licenseKey || "").trim().toUpperCase();
    const deviceId = String(req.body?.deviceId || "").trim();
    const mobile = normalizeMobile(req.body?.mobile || req.body?.contact || "");
    const purchasedAtMillis = Number(req.body?.purchasedAtMillis || 0);
    const expiresAtMillis = Number(req.body?.expiresAtMillis || 0);

    if (!key && !deviceId && !mobile) {
      return res.status(400).json({ ok: false, message: "Key, deviceId, or mobile required" });
    }

    const db = await getDb();
    const updateFields = {
      activated: purchasedAtMillis > 0,
      purchasedAtMillis,
      expiresAtMillis,
      updatedAt: new Date().toISOString(),
    };
    if (deviceId) updateFields.deviceId = deviceId;
    if (mobile) updateFields.mobile = mobile;

    if (key) {
      await db.collection("licenses_by_key").updateOne({ key }, { $set: updateFields }, { upsert: true });
    }
    if (deviceId) {
      await db.collection("licenses_by_device").updateOne({ deviceId }, { $set: updateFields }, { upsert: true });
    }
    if (mobile) {
      await db.collection("licenses_by_mobile").updateOne({ mobile }, { $set: updateFields }, { upsert: true });
    }

    return res.json({ ok: true, message: "Subscription synced" });
  } catch (err) {
    console.error("Sync subscription error:", err);
    return res.status(500).json({ ok: false, message: "Server error while syncing subscription" });
  }
});

// --- DAY LOCK & COOLDOWN: SAVE ---
app.post("/api/day-lock/save", async (req, res) => {
  try {
    const {
      deviceId,
      date,
      maxDailyRisk = 0,
      isDailyRiskLocked = false,
      isDayLocked = false,
      sessionLoss = 0,
      sessionProfit = 0,
      consecutiveLosses = 0,
      tradeCount = 0,
      maxTradesPerSession = 0,
      cooldownMinutes = 15,
      cooldownEndMillis = 0,
    } = req.body || {};

    const cleanDeviceId = String(deviceId || "").trim();
    const cleanDate = String(date || "").trim();

    if (!cleanDeviceId || !cleanDate) {
      return res.status(400).json({ ok: false, message: "deviceId and date are required" });
    }

    const db = await getDb();
    const dayLocksCol = db.collection("day_locks");
    const lockKey = `${cleanDeviceId}_${cleanDate}`;

    const existing = (await dayLocksCol.findOne({ lockKey })) || {
      maxDailyRisk: 0,
      isDailyRiskLocked: false,
      isDayLocked: false,
      cooldownMinutes: 15,
    };

    const nextRisk = Math.max(Number(existing.maxDailyRisk) || 0, Number(maxDailyRisk) || 0);
    const nextRiskLocked = Boolean(existing.isDailyRiskLocked || isDailyRiskLocked);
    const nextDayLocked = Boolean(existing.isDayLocked || isDayLocked);

    const updatedState = {
      lockKey,
      deviceId: cleanDeviceId,
      date: cleanDate,
      maxDailyRisk: nextRisk,
      isDailyRiskLocked: nextRiskLocked,
      isDayLocked: nextDayLocked,
      sessionLoss: Math.max(0, Number(sessionLoss) || 0),
      sessionProfit: Math.max(0, Number(sessionProfit) || 0),
      consecutiveLosses: Math.max(0, Number(consecutiveLosses) || 0),
      tradeCount: Math.max(0, Number(tradeCount) || 0),
      maxTradesPerSession: Math.max(0, Number(maxTradesPerSession) || 0),
      cooldownMinutes: Number(cooldownMinutes) || Number(existing.cooldownMinutes) || 15,
      cooldownEndMillis: Math.max(0, Number(cooldownEndMillis) || 0),
      updatedAt: new Date().toISOString(),
    };

    await dayLocksCol.updateOne({ lockKey }, { $set: updatedState }, { upsert: true });

    return res.json({ ok: true, lockState: updatedState });
  } catch (err) {
    console.error("Day lock save error:", err);
    return res.status(500).json({ ok: false, message: "Server error while saving day lock state" });
  }
});

// --- DAY LOCK & COOLDOWN: STATUS ---
app.get("/api/day-lock/status", async (req, res) => {
  try {
    const deviceId = String(req.query.deviceId || "").trim();
    const date = String(req.query.date || "").trim();

    if (!deviceId || !date) {
      return res.status(400).json({ ok: false, message: "deviceId and date are required" });
    }

    const db = await getDb();
    const lockKey = `${deviceId}_${date}`;
    const state = await db.collection("day_locks").findOne({ lockKey });

    if (!state) {
      return res.json({
        ok: true,
        found: false,
        maxDailyRisk: 0,
        isDailyRiskLocked: false,
        isDayLocked: false,
        sessionLoss: 0,
        sessionProfit: 0,
        consecutiveLosses: 0,
        tradeCount: 0,
        maxTradesPerSession: 0,
        cooldownMinutes: 15,
        cooldownEndMillis: 0,
      });
    }

    return res.json({
      ok: true,
      found: true,
      maxDailyRisk: Number(state.maxDailyRisk) || 0,
      isDailyRiskLocked: Boolean(state.isDailyRiskLocked),
      isDayLocked: Boolean(state.isDayLocked),
      sessionLoss: Number(state.sessionLoss) || 0,
      sessionProfit: Number(state.sessionProfit) || 0,
      consecutiveLosses: Number(state.consecutiveLosses) || 0,
      tradeCount: Number(state.tradeCount) || 0,
      maxTradesPerSession: Number(state.maxTradesPerSession) || 0,
      cooldownMinutes: Number(state.cooldownMinutes) || 15,
      cooldownEndMillis: Number(state.cooldownEndMillis) || 0,
    });
  } catch (err) {
    console.error("Day lock status error:", err);
    return res.status(500).json({ ok: false, message: "Server error while fetching day lock status" });
  }
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
