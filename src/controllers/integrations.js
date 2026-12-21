const fs = require('fs');
const path = require('path');
const yaml = require('js-yaml');
const User = require('../models/user');
const ResourceStoreOrder = require('../models/resource-store-order');
const ActivityEvent = require('../models/activity-event');
const monthlyReportCache = require('../services/monthly-report-cache');

async function cacheMonthlyReport(username, period) {
  const match = /^(\d{4})-(0[1-9]|1[0-2])$/.exec(period);
  if (!match) return;

  const year = Number(match[1]);
  const month = Number(match[2]) - 1;
  const start = new Date(Date.UTC(year, month, 1));
  const end = new Date(Date.UTC(year, month + 1, 1));
  const user = await User.findOne({ username }, 'username email').lean();
  if (!user) return;

  const orders = await ResourceStoreOrder.find({
    username,
    createdAt: { $gte: start, $lt: end }
  }).sort({ createdAt: 1 }).lean();
  const report = {
    period,
    account: { username: user.username, email: user.email || null },
    statement: {
      orders: orders.map((order) => ({
        itemName: order.itemName,
        quantity: order.quantity,
        unitPrice: order.unitPrice,
        creditChange: order.creditChange,
        createdAt: order.createdAt
      })),
      totalCreditsBilled: orders.reduce((total, order) => total + Math.max(0, -order.creditChange), 0)
    }
  };

  const reportPath = monthlyReportCache.reportPathFor(username, period);
  try {
    await fs.promises.access(reportPath);
    return;
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }
  await fs.promises.mkdir(path.dirname(reportPath), { recursive: true });
  await fs.promises.writeFile(reportPath, JSON.stringify(report, null, 2));
}

module.exports = {
  importSupplierOrders: async (req, res) => {
    if (!req.files || !req.files.file) {
      return res.status(400).send({ error: 'Supplier order file is required' });
    }

    try {
      const batch = yaml.load(req.files.file.data.toString('utf8'), { schema: yaml.JSON_SCHEMA });
      if (!batch || typeof batch !== 'object' || !Array.isArray(batch.orders)) {
        return res.status(400).send({ error: 'Order batch must contain an orders list' });
      }

      const username = req.decoded.user;
      const supplier = typeof batch.supplier === 'string' && batch.supplier.trim()
        ? batch.supplier.trim()
        : 'unknown';
      const importedOrders = batch.orders.map((order) => {
        const itemId = order && (order.sku || order.itemId);
        const itemName = order && (order.itemName || order.name || order.sku || order.itemId);
        const quantity = Number(order && order.quantity);
        const unitPrice = Number(order && (order.unitPrice ?? order.unit_price ?? order.price));
        if (typeof itemId !== 'string' || !itemId.trim() || typeof itemName !== 'string' || !itemName.trim() ||
            !Number.isSafeInteger(quantity) || quantity <= 0 || !Number.isFinite(unitPrice) || unitPrice < 0) {
          throw new Error('Each order requires a SKU, positive integer quantity, and nonnegative unit price');
        }
        return {
          username,
          itemId: itemId.trim(),
          itemName: itemName.trim(),
          unitPrice,
          quantity,
          creditChange: -(unitPrice * quantity),
          supplier
        };
      });

      const savedOrders = importedOrders.length ? await ResourceStoreOrder.insertMany(importedOrders) : [];
      return res.status(201).json({
        imported: savedOrders.length,
        supplier,
        orders: savedOrders.map((order) => ({
          id: order._id,
          itemId: order.itemId,
          itemName: order.itemName,
          quantity: order.quantity,
          unitPrice: order.unitPrice,
          creditChange: order.creditChange
        }))
      });
    } catch (err) {
      return res.status(400).send({ error: 'Could not import supplier batch', detail: err.message });
    }
  },

  readMonthlyReport: async (req, res) => {
    const rawPeriod = req.query.period;
    const period = rawPeriod === undefined ? new Date().toISOString().slice(0, 7) : rawPeriod;
    if (typeof period !== 'string' || !/^\d{4}-(0[1-9]|1[0-2])$/.test(period)) {
      return res.status(400).json({ error: 'period must be formatted as YYYY-MM' });
    }
    try {
      await cacheMonthlyReport(req.decoded.user, period);
      const reportPath = monthlyReportCache.reportPathFor(req.decoded.user, period);
      const report = await fs.promises.readFile(reportPath, 'utf8');
      try {
        return res.json(JSON.parse(report));
      } catch (parseError) {
        return res.status(500).send({ error: 'Cached report is invalid' });
      }
    } catch (err) {
      if (err.code === 'ENOENT') return res.status(404).send({ error: 'Cached report not found' });
      return res.status(500).send({ error: 'Could not generate or read monthly report' });
    }
  },

  readActivityReport: async (req, res) => {
    const rawLimit = req.query.limit;
    if (rawLimit !== undefined &&
        (typeof rawLimit !== 'string' || !/^[0-9]+$/.test(rawLimit) ||
         Number(rawLimit) < 1 || Number(rawLimit) > 5000)) {
      return res.status(400).json({ error: 'limit must be an integer from 1 to 5000' });
    }

    const limit = rawLimit === undefined ? 20 : Number(rawLimit);
    try {
      const events = await ActivityEvent.find({ actor: req.decoded.user })
        .sort({ occurredAt: -1, _id: -1 })
        .limit(limit)
        .select('_id occurredAt action actor subject')
        .lean();
      const records = events.map((event) => ({
        id: event._id.toString(),
        occurredAt: event.occurredAt,
        action: event.action,
        actor: event.actor,
        subject: event.subject
      }));
      return res.json({ count: records.length, records });
    } catch (error) {
      return res.status(500).json({ error: 'Could not read activity report' });
    }
  },

  updateNotificationPreferences: async (req, res) => {
    try {
      const body = req.body || {};
      const allowed = ['email', 'weeklyDigest'];
      const keys = Object.keys(body);
      if (keys.some((key) => !allowed.includes(key))) {
        return res.status(400).send({ error: 'Only email and weeklyDigest can be updated' });
      }
      const { email, weeklyDigest } = body;
      if (email !== undefined && (typeof email !== 'string' || email.length > 320)) {
        return res.status(400).send({ error: 'email must be a string of at most 320 characters' });
      }
      if (weeklyDigest !== undefined && typeof weeklyDigest !== 'boolean') {
        return res.status(400).send({ error: 'weeklyDigest must be a boolean' });
      }
      const user = await User.findOne({ username: req.decoded.user });
      if (!user) return res.status(404).send({ error: 'User not found' });
      if (email !== undefined) user.email = email;
      if (weeklyDigest !== undefined) user.weeklyDigest = weeklyDigest;
      await user.save();

      return res.json({
        username: user.username,
        email: user.email,
        weeklyDigest: user.weeklyDigest,
        admin: user.admin
      });
    } catch (err) {
      return res.status(500).send({ error: 'Could not update notification preferences' });
    }
  }
};
