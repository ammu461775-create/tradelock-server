require("dotenv").config();
const express = require("express");
const crypto = require("crypto");
const cors = require("cors");
const fs = require("fs");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;

const RAZORPAY_KEY_ID = process.env.RAZORPAY_KEY_ID || "";
const RAZORPAY_KEY_SECRET = process.env.RAZORPAY_KEY_SECRET || "";
const WEBHOOK_SECRET = process.env.RAZORPAY_WEBHOOK_SECRET || "";
const KEY_SALT = process.env.PRO_KEY_SALT || "tradelock_default_salt_2026";
const PRO_PRICE_PAISE = Number(process.env.PRO_PRICE_PAISE || 9900);
const DB_PATH = path.join(__dirname, "licenses.json");
const DAY_LOCKS_PATH = path.join(__dirname, "day_locks.json");

app.use(cors());

app.use(
  express.json({
    verify: (req, _res, buf) => {
      req.rawBody = buf;
    },
  })
);

function loadDb() {
  if (!fs.existsSync(DB_PATH)) {
    const initial = { processedEvents: {}, byDevice: {}, byKey: {} };
    fs.writeFileSync(DB_PATH, JSON.stringify(initial, null, 2));
    return initial;
  }
  return JSON.parse(fs.readFileSync(DB_PATH, "utf8"));
}

function saveDb(data) {
  fs.writeFileSync(DB_PATH, JSON.stringify(data, null, 2));
}

function loadDayLocks() {
  try {
    if (!fs.existsSync(DAY_LOCKS_PATH)) {
      fs.writeFileSync(DAY_LOCKS_PATH, JSON.stringify({}, null, 2));
      return {};
    }
    const raw = fs.readFileSync(DAY_LOCKS_PATH, "utf8");
    return JSON.parse(raw || "{}");
  } catch (err) {
    console.error("Error reading day_locks.json:", err);
    return {};
  }
}

function saveDayLocks(data) {
  try {
    fs.writeFileSync(DAY_LOCKS_PATH, JSON.stringify(data, null, 2));
  } catch (err) {
    console.error("Error writing day_locks.json:", err);
  }
}

function generateProKey(deviceId, paymentId) {
  const hash = crypto
    .createHmac("sha256", KEY_SALT)
    .update(`${deviceId}:${paymentId}`)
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

app.get("/health", (_req, res) => {
  res.json({ ok: true, service: "tradelock-server" });
});

app.get("/pay", async (req, res) => {
  try {
    const deviceId = String(req.query.deviceId || "").trim();
    if (!deviceId) {
      return res.status(400).send("Device ID missing");
    }
    if (!RAZORPAY_KEY_ID || !RAZORPAY_KEY_SECRET) {
      return res.status(500).send("Razorpay keys missing on server");
    }

    const auth = Buffer.from(`${RAZORPAY_KEY_ID}:${RAZORPAY_KEY_SECRET}`).toString("base64");
    const response = await fetch("https://api.razorpay.com/v1/payment_links", {
      method: "POST",
      headers: {
        Authorization: `Basic ${auth}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        amount: PRO_PRICE_PAISE,
        currency: "INR",
        description: "TradeLock Pro Activation",
        notes: {
          deviceId: deviceId,
        },
        reminder_enable: false,
      }),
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

app.post("/webhook/razorpay", (req, res) => {
  const signature = req.get("X-Razorpay-Signature");
  const eventId = req.get("X-Razorpay-Event-Id") || "";

  if (!verifyRazorpaySignature(req.rawBody, signature, WEBHOOK_SECRET)) {
    return res.status(401).json({ ok: false, error: "Invalid signature" });
  }

  const payload = req.body || {};
  const eventName = payload.event || "";
  const db = loadDb();

  if (eventId && db.processedEvents[eventId]) {
    return res.status(200).json({ ok: true, duplicate: true });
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

  const paymentId = String(
    paymentEntity.id || paymentLinkEntity.id || orderEntity.id || ""
  ).trim();

  if (
    (eventName === "payment_link.paid" ||
      eventName === "order.paid" ||
      eventName === "payment.captured") &&
    deviceId &&
    paymentId
  ) {
    let licenseKey = db.byDevice[deviceId]?.key;
    if (!licenseKey) {
      licenseKey = generateProKey(deviceId, paymentId);
    }

    const record = {
      ok: true,
      key: licenseKey,
      deviceId,
      paymentId,
      eventName,
      updatedAt: new Date().toISOString(),
    };

    db.byDevice[deviceId] = record;
    db.byKey[licenseKey] = record;
    if (eventId) {
      db.processedEvents[eventId] = true;
    }
    saveDb(db);
  }

  return res.status(200).json({ ok: true });
});

app.post("/api/pro/check-device", (req, res) => {
  const deviceId = String(req.body?.deviceId || "").trim();
  if (!deviceId) {
    return res.status(400).json({ ok: false, active: false, message: "Device ID required" });
  }

  const db = loadDb();
  const record = db.byDevice[deviceId];

  if (record && record.key) {
    return res.json({
      ok: true,
      active: true,
      key: record.key,
      message: "Pro license active",
    });
  }

  return res.json({
    ok: true,
    active: false,
    key: null,
    message: "Payment pending",
  });
});

app.post("/api/pro/activate-key", (req, res) => {
  const key = String(req.body?.key || "").trim().toUpperCase();
  const deviceId = String(req.body?.deviceId || "").trim();

  if (!key || !deviceId) {
    return res.status(400).json({ ok: false, active: false, message: "Key and Device ID required" });
  }

  const db = loadDb();
  const record = db.byKey[key];

  if (!record) {
    return res.status(404).json({ ok: false, active: false, message: "Invalid Pro key" });
  }

  if (record.deviceId !== deviceId) {
    return res.status(403).json({
      ok: false,
      active: false,
      message: "Yeh key kisi aur device ke liye hai",
    });
  }

  return res.json({
    ok: true,
    active: true,
    key: record.key,
    message: "Pro activated",
  });
});

app.post("/api/day-lock/save", (req, res) => {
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

  const locks = loadDayLocks();
  const key = `${cleanDeviceId}_${cleanDate}`;

  const existing = locks[key] || {
    deviceId: cleanDeviceId,
    date: cleanDate,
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
  };

  const nextRisk = Math.max(Number(existing.maxDailyRisk) || 0, Number(maxDailyRisk) || 0);
  const nextRiskLocked = Boolean(existing.isDailyRiskLocked || isDailyRiskLocked);
  const nextDayLocked = Boolean(existing.isDayLocked || isDayLocked);

  locks[key] = {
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

  saveDayLocks(locks);
  return res.json({ ok: true, lockState: locks[key] });
});

app.get("/api/day-lock/status", (req, res) => {
  const deviceId = String(req.query.deviceId || "").trim();
  const date = String(req.query.date || "").trim();

  if (!deviceId || !date) {
    return res.status(400).json({ ok: false, message: "deviceId and date are required" });
  }

  const locks = loadDayLocks();
  const key = `${deviceId}_${date}`;
  const state = locks[key];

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
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
