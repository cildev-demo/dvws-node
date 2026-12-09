const Note = require('../models/note');
const jwt = require('jsonwebtoken');
const { execFile } = require('child_process');
var xpath = require('xpath');
const { parseVulnerableXml } = require('../utils/vulnerable-xml');
const { recordActivity } = require('../services/activity-events');
const operationalConfig = require('../services/operational-config');

var MongoClient = require('mongodb').MongoClient;

const connUri = process.env.MONGO_LOCAL_CONN_URL;
const connUri2 = connUri.substr(0, connUri.lastIndexOf('/'));

const JWT_VERIFY_OPTIONS = { algorithms: ['HS256'] };
const ALLOWED_RELEASES = ['0.0.1'];

function set_cors(req, res) {
  if (req.get('origin')) {
    res.header('Access-Control-Allow-Origin', req.get('origin'))
    res.header('Access-Control-Allow-Credentials', true)
  } else {
    res.header('Access-Control-Allow-Origin', null)
    res.header('Access-Control-Allow-Credentials', true)
  }
  return res;
};

function authenticate(req) {
  const header = req.headers && req.headers.authorization;
  if (typeof header !== 'string') return null;
  const parts = header.split(' ');
  if (parts.length !== 2 || parts[0] !== 'Bearer' || !parts[1]) return null;
  try {
    const result = jwt.verify(parts[1], process.env.JWT_SECRET, JWT_VERIFY_OPTIONS);
    return result && typeof result.user === 'string' ? result : null;
  } catch (err) {
    return null;
  }
}

function unauthorized(res) {
  return res.status(401).send({ error: 'Unauthorized' });
}

module.exports = {
  list_all_notes: async (req, res) => {
    res = set_cors(req, res)
    res.set('Cache-Control', 'no-store, no-cache, must-revalidate, private')

    const identity = authenticate(req);
    if (!identity) return unauthorized(res);

    try {
      const notes = await Note.find({ user: identity.user }, { __v: 0 });
      res.send(notes);
    } catch (err) {
      res.status(500).send({ error: 'Could not list notes' });
    }
  },
  get_info: (req, res) => {
    if (req.path == '/v2/info') {
      res.status(403).send({ error: 'Forbidden' })
    } else {
      var result = {
        'title': process.title, 'version': process.version,
        'versions': process.versions, 'arch': process.arch, 'platform': process.platform,
        'release': process.release, 'moduleLoadList': process.moduleLoadList,
        'config': process.config
      }
      res.json(result);
    }

  },
  get_sysinfo: (req, res) => {
    if (req.params.command !== 'uname') {
      return res.status(400).send({ error: 'Unsupported command' });
    }
    execFile('uname', ['-a'], (err, stdout, stderr) => {
      if (err) {
        res.status(500).send({ error: 'Could not retrieve system information' })
      } else {
        res.json(`Hostname: ${stdout}`);
      }
    });
  },
  get_release: (req, res) => {
    try {
      let requested = null;
      try {
        requested = decodeURI(req.params.release.toString());
      } catch (err) {
        requested = null;
      }
      if (typeof requested !== 'string' || !ALLOWED_RELEASES.includes(requested)) {
        return res.status(404).send('Release not found');
      }
      var xpath_result = xpath.evaluate(
        '//config/release',
        operationalConfig.document,
        null,
        xpath.XPathResult.ANY_TYPE,
        null
      )

      var result = [];
      let node = xpath_result.iterateNext();
      while (node) {
        if (node.textContent === requested) {
          result.push(node.toString());
        }
        node = xpath_result.iterateNext();
      }

      res.send(result.toString());
    } catch (e) {
      res.status(500).send('Error processing request');
    }
  },
  create_a_note: async (req, res) => {
    res = set_cors(req, res)
    res.set('Cache-Control', 'no-store, no-cache, must-revalidate, private')

    const identity = authenticate(req);
    if (!identity) return unauthorized(res);

    var body = req.body || {};
    var new_note = new Note({ name: body.name, body: body.body, type: body.type, user: identity.user });

    try {
      const note = await new_note.save();
      await recordActivity(identity.user, 'note.created', String(note._id));
      res.json(note);
    } catch (err) {
      res.status(500).send({ error: 'Could not create note' });
    }

  },
  read_a_note: async (req, res) => {
    res.set('Cache-Control', 'no-store, no-cache, must-revalidate, private')

    const identity = authenticate(req);
    if (!identity) return unauthorized(res);

    const noteId = req.params.noteId;
    if (typeof noteId !== 'string' || !/^[0-9]+$/.test(noteId)) {
      return res.status(400).send({ error: 'Invalid note id' });
    }

    try {
      const note = await Note.findOne({ _id: Number(noteId), user: identity.user });
      if (!note) return res.status(404).send({ error: 'Note not found' });
      res.json(note);
    } catch (err) {
      res.status(500).send({ error: 'Could not read note' });
    }
  },

  update_a_note: async (req, res) => {
    res.set('Cache-Control', 'no-store, no-cache, must-revalidate, private')

    const identity = authenticate(req);
    if (!identity) return unauthorized(res);

    const noteName = req.params.noteId;
    if (typeof noteName !== 'string' || !noteName) {
      return res.status(400).send({ error: 'Invalid note name' });
    }

    const body = req.body || {};
    const updates = {};
    if (typeof body.name === 'string') updates.name = body.name;
    if (typeof body.body === 'string') updates.body = body.body;
    if (typeof body.type === 'string') updates.type = body.type;
    if (Object.keys(updates).length === 0) {
      return res.status(400).send({ error: 'No valid fields to update' });
    }

    try {
      const note = await Note.findOneAndUpdate(
        { name: noteName, user: identity.user },
        { $set: updates },
        { new: true }
      );
      if (!note) return res.status(404).send({ error: 'Note not found' });
      res.json(note);
    } catch (err) {
      res.status(500).send({ error: 'Could not update note' });
    }
  },

  delete_a_note: async (req, res) => {
    res.set('Cache-Control', 'no-store, no-cache, must-revalidate, private')

    const identity = authenticate(req);
    if (!identity) return unauthorized(res);

    const noteName = req.params.noteId;
    if (typeof noteName !== 'string' || !noteName) {
      return res.status(400).send({ error: 'Invalid note name' });
    }

    try {
      const result = await Note.deleteOne({ name: noteName, user: identity.user });
      if (!result.deletedCount) return res.status(404).send({ error: 'Note not found' });
      res.json({ message: 'Note successfully deleted' });
    } catch (err) {
      res.status(500).send({ error: 'Could not delete note' });
    }
  },


  search_note: async (req, res) => {
    res = set_cors(req, res)
    res.set('Cache-Control', 'no-store, no-cache, must-revalidate, private')

    const identity = authenticate(req);
    if (!identity) return unauthorized(res);

    const search_name = req.body && req.body.search;
    if (typeof search_name !== 'string') {
      return res.status(400).send({ error: 'search must be a string' });
    }

    const client = new MongoClient(connUri2);
    try {
        await client.connect();
        var db = client.db('node-dvws')
        var collection = db.collection('notes')
        var type = 'public'
        var query = { type: type, name: search_name };

        const items = await collection.find(query).toArray();
        res.send(items);
    } catch (err) {
        res.status(500).send({ error: 'Could not search notes' });
    } finally {
        await client.close();
    }
  },

  display_all: async (req, res) => {
    res = set_cors(req, res)
    res.set('Cache-Control', 'no-store, no-cache, must-revalidate, private')

    const identity = authenticate(req);
    if (!identity) return unauthorized(res);

    const projection = { _id: 0, name: 1, body: 1, type: 1, user: 1};

    const client = new MongoClient(connUri2);
    try {
        await client.connect();
        var db = client.db('node-dvws')
        var collection = db.collection('notes')
        var type = 'public'
        var query = { type: type };

        const items = await collection.find(query).project(projection).toArray();
        res.send(items);
    } catch (err) {
         res.status(500).send({ error: 'Could not list public notes' });
    } finally {
        await client.close();
    }
  },

  import_notes_xml: async (req, res) => {
      res = set_cors(req, res);

      const identity = authenticate(req);
      if (!identity) return unauthorized(res);

      const xmlData = req.body && req.body.xml;
      if (!xmlData) {
          return res.status(400).send({ error: 'XML data required' });
      }

      try {
          const doc = parseVulnerableXml(xmlData);

          const notes = doc.getElementsByTagName('note');
          let count = 0;

          const childText = (node, name) => {
              for (let child = node.firstChild; child; child = child.nextSibling) {
                  if (child.nodeType === 1 && child.nodeName === name) return child.textContent;
              }
              return null;
          };

          for (let index = 0; index < notes.length; index++) {
              const node = notes.item(index);
              const name = childText(node, 'name') ?? ('Imported ' + Date.now());
              const body = childText(node, 'body') ?? '';
              const type = childText(node, 'type') ?? 'public';

              const newNote = new Note({
                  name: name,
                  body: body,
                  type: type,
                  user: identity.user
              });
              await newNote.save();
              count++;
          }

          res.send({
              success: true,
              message: `Successfully imported ${count} notes.`,
              parsedRoot: doc.documentElement.nodeName
          });
      } catch (e) {
          res.status(500).send({ error: 'Could not import notes' });
      }
  }
}
