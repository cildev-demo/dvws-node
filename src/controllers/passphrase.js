const jwt = require('jsonwebtoken');
const PDFDocument = require('pdfkit');
const bcrypt = require('bcrypt');
const User = require('../models/user');

const sequelize = require('../models/passphrase');

function set_cors(req, res) {
  res.removeHeader('Access-Control-Allow-Origin');
  res.removeHeader('Access-Control-Allow-Credentials');
  return res;
}

const JWT_VERIFY_OPTIONS = {
  issuer: 'https://github.com/snoopysecurity',
  algorithms: ['HS256']
};

function readBearerToken(req) {
  const header = req.headers && req.headers.authorization;
  if (typeof header !== 'string') return null;
  const parts = header.split(' ');
  if (parts.length !== 2 || parts[0] !== 'Bearer' || !parts[1]) return null;
  return parts[1];
}

function verifyRequestToken(req) {
  const token = readBearerToken(req);
  if (!token) return null;
  return jwt.verify(token, process.env.JWT_SECRET, JWT_VERIFY_OPTIONS);
}

module.exports = {
  save: async (req, res) => {
    res = set_cors(req, res);
    res.set('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    const passphrase = req.body && req.body.passphrase;
    const reminder = req.body && req.body.reminder;
    if (typeof passphrase !== 'string' || typeof reminder !== 'string') {
      return res.status(400).send('Passphrase or Reminder Invalid');
    }
    if (passphrase === '' || reminder === '') {
      return res.send('Passphrase or Reminder Empty');
    }

    let result;
    try {
      result = verifyRequestToken(req);
    } catch (err) {
      return res.status(401).send('Authentication error');
    }
    if (!result || typeof result.user !== 'string' || !result.user) {
      return res.status(401).send('Authentication error');
    }

    try {
      await sequelize.query(
        'CREATE TABLE IF NOT EXISTS `passphrases` (`username` varchar(200) NOT NULL, `passphrase` varchar(200) NOT NULL, `reminder` varchar(200) NOT NULL, `created_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP)'
      );
      await sequelize.query(
        'INSERT INTO passphrases (username, passphrase, reminder) VALUES (:username, :passphrase, :reminder)',
        { replacements: { username: result.user, passphrase, reminder } }
      );
      return res.send('Passphrase Saved Successfully');
    } catch (err) {
      return res.status(500).send('Could not save passphrase');
    }
  },

  get: async (req, res) => {
    res = set_cors(req, res);
    res.set('Cache-Control', 'no-store, no-cache, must-revalidate, private');

    let result;
    try {
      result = verifyRequestToken(req);
    } catch (err) {
      return res.status(401).send('Authentication error');
    }
    if (!result || typeof result.user !== 'string' || !result.user) {
      return res.status(401).send('Authentication error');
    }

    const requestedUsername = req.params && req.params.username;
    if (typeof requestedUsername !== 'string' || requestedUsername !== result.user) {
      return res.status(403).send('Forbidden');
    }

    try {
      const rows = await sequelize.query(
        'SELECT passphrase, reminder FROM passphrases WHERE username = :username',
        { replacements: { username: result.user } }
      );
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.write(JSON.stringify(rows[0]));
      res.end();
    } catch (err) {
      res.status(500).send('Could not retrieve passphrases');
    }
  },

  export: async (req, res) => {
    res = set_cors(req, res);
    res.set('Cache-Control', 'no-store, no-cache, must-revalidate, private');

    let result;
    try {
      result = verifyRequestToken(req);
    } catch (err) {
      return res.status(401).send('Authentication error');
    }
    if (!result || typeof result.user !== 'string' || !result.user) {
      return res.status(401).send('Authentication error');
    }

    const { password, username } = req.body || {};
    if (typeof password !== 'string' || typeof username !== 'string' || !password || !username) {
      return res.status(400).send('Username and Password required');
    }

    try {
      const user = await User.findOne({ username: username });
      if (!user || !(await bcrypt.compare(password, user.password))) {
        return res.status(401).send('Incorrect credentials');
      }
    } catch (err) {
      return res.status(500).send('Export failed');
    }

    let data;
    try {
      const payload = Buffer.from(req.body.data, 'base64');
      data = JSON.parse(payload.toString('utf8'));
    } catch (e) {
      return res.status(400).send('Invalid data');
    }

    if (!Array.isArray(data)) {
      return res.status(400).send('Invalid data');
    }

    const entries = [];
    for (const item of data) {
      if (!item || typeof item !== 'object' || Array.isArray(item) ||
          typeof item.passphrase !== 'string' || typeof item.reminder !== 'string') {
        return res.status(400).send('Invalid data');
      }
      entries.push({ passphrase: item.passphrase, reminder: item.reminder });
    }

    const myDoc = new PDFDocument({ bufferPages: true });
    const buffers = [];
    myDoc.on('data', buffers.push.bind(buffers));
    myDoc.on('end', () => {
      const pdfData = Buffer.concat(buffers);
      res.writeHead(200, {
        'Content-Length': Buffer.byteLength(pdfData),
        'Content-Type': 'application/pdf',
        'Content-disposition': 'attachment;filename=test.pdf',
      });
      res.end(pdfData);
    });
    myDoc.font('Times-Roman');
    myDoc.fontSize(12);
    myDoc.text('Passphrases for created for user: ' + result.user);
    myDoc.text('--------------------------------------------------');
    try {
      entries.forEach(function (passphrases) {
        myDoc.text('Passphrase: ' + passphrases.passphrase);
        myDoc.text('Passphrase Reminder: ' + passphrases.reminder);
      });
    } catch (e) {
      myDoc.text('Parse Error');
    }
    myDoc.end();
  }
};
