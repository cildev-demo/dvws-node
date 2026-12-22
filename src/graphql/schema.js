

var fs = require('fs');
const path = require('path');
var express = require('express');
var app = express();
const graphqlTools = require('@graphql-tools/schema');
const { gql } = require('apollo-server');


const fsPromise = require("fs").promises;
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const Note = require('../models/note');
const User = require('../models/user');
const sql = require('../models/passphrase');
const { recordActivity } = require('../services/activity-events');

function isAllowedUploadName(fileName) {
  const extension = path.extname(fileName).toLowerCase();
  return extension === '.xml' || extension === '.txt' || extension === '.json' ||
    extension === '.csv' || extension === '.md' || extension === '.yaml' ||
    extension === '.yml' || extension === '.log';
}


// A schema is a collection of type definitions (hence "typeDefs")
// that together define the "shape" of queries that are executed against
// your data.
const GqtypeDefs = gql`

  type User {
    id: ID
    username: String
    password: String
    admin: Boolean
    token: String
  }
  
  type Notebook {
    id: ID
    name: String
    body: String
    created_date: String
    user: String
    type: [String]
    no: String
  }

  type File {
    filePath: String
    fileContent: String
  }

  type Passphrase {
    passphrase: String
    reminder: String
  }

  type Query {
    userFindbyId(id: ID): User
    userSearchByUsername(username: String): [User]
    noteFindbyId(id: ID): Notebook
    readNote(name: String): [Notebook]
    getPassphrase(reminder: String): Passphrase
  }


  type Mutation {
    updateUserUploadFile(filePath: String, fileContent: String): File
    userLogin(username: String, password: String): User
    createNote(name: String, body: String, type: [String]): [Notebook]

  }
`;





  // Resolvers define the technique for fetching the types defined in the
// schema. This resolver retrieves books from the "books" array above.
const Gqresolvers = {
    Query: {
      userFindbyId: async (parent, args, context, info) => {
        if (typeof context.user === 'undefined') {
          throw new Error("Missing JWT Auth Token");
        }
        const isAdmin = Array.isArray(context.permissions) && context.permissions.includes('user:admin');
        if (isAdmin) {
          return User.findById(args.id, '-password');
        }
        return User.findOne({ username: context.user }, '-password');
    },
    userSearchByUsername: async (parent, args, context, info) => {
      if (typeof context.user === 'undefined') {
        throw new Error("Missing JWT Auth Token");
      }
      const isAdmin = Array.isArray(context.permissions) && context.permissions.includes('user:admin');
      if (isAdmin) {
        return User.find({ username: args.username }, '_id username admin').exec();
      }
      return User.find({ username: context.user }, '_id username admin').exec();
  },
  noteFindbyId: async (parent, args, context, info) => {
    if (typeof context.user !== 'string' || !context.user) {
      throw new Error("Missing JWT Auth Token");
    }
    const rawId = typeof args.id === 'number' ? String(args.id) : args.id;
    if (typeof rawId !== 'string' || !/^[0-9]+$/.test(rawId)) {
      throw new Error('Invalid note id');
    }
    const noteId = Number(rawId);
    if (!Number.isSafeInteger(noteId)) {
      throw new Error('Invalid note id');
    }
    const isAdmin = Array.isArray(context.permissions) && context.permissions.includes('user:admin');
    if (isAdmin) {
      return Note.findById(noteId);
    }
    return Note.findOne({ _id: noteId, user: context.user });
    },
  
  readNote: async (parent, args, context, info) => {
    if (typeof context.user !== 'string' || !context.user) {
      throw new Error("Missing JWT Auth Token");
    }
    if (typeof args.name !== 'string' || !args.name) {
      throw new Error('Invalid note name');
    }
    const isAdmin = Array.isArray(context.permissions) && context.permissions.includes('user:admin');
    if (isAdmin) {
      return Note.find({ name: args.name }, 'name body user _id type').exec();
    }
    return Note.find({ name: args.name, user: context.user }, 'name body user _id type').exec();
  },
  getPassphrase: async (parent, args, context, info) => {
    if (typeof context.user !== 'string' || !context.user) {
      throw new Error("Missing JWT Auth Token");
    }
    if (typeof args.reminder !== 'string') {
      throw new Error('Invalid reminder');
    }
    try {
      const [results] = await sql.query(
        'SELECT passphrase, reminder FROM passphrases WHERE username = :username AND reminder = :reminder',
        { replacements: { username: context.user, reminder: args.reminder } }
      );
      return results[0];
    } catch (err) {
      throw new Error('Could not retrieve passphrase');
    }
      },
    },
    Mutation: {
      updateUserUploadFile: async (parent, args, context, info) => {

        const UpdatedFile = {}
      
       if (typeof context.user !== 'string' || !context.user) {
          throw new Error( "Missing JWT Admin Auth Token");
       } 
        
       if (typeof args.filePath !== 'string' || args.filePath.length === 0 ||
           typeof args.fileContent !== 'string') {
         throw new Error('Invalid file upload');
       }

       const uploadRoot = path.resolve(__dirname, '..', '..', 'public', 'uploads');
       const accountFolder = path.basename(String(context.user));
       const fileName = path.basename(args.filePath);
       if (!accountFolder || accountFolder === '.' || accountFolder === '..' ||
           !fileName || fileName === '.' || fileName === '..') {
         throw new Error('Invalid upload path');
       }
       if (!isAllowedUploadName(fileName)) {
         throw new Error('Invalid file type');
       }
       const filePath = path.join(uploadRoot, accountFolder, fileName);
       if (!filePath.startsWith(uploadRoot + path.sep)) {
         throw new Error('Invalid upload path');
       }

       await fsPromise.mkdir(path.join(uploadRoot, accountFolder), { recursive: true });
       await fsPromise.writeFile(filePath, args.fileContent);

        UpdatedFile['filePath'] = filePath
        UpdatedFile['fileContent'] = args.fileContent
        return UpdatedFile;
        },

      userLogin: async (parent, args, context, info) => {
          const account = await User.findOne({ username: args.username });
          if (!account || typeof args.password !== 'string' ||
              !(await bcrypt.compare(args.password, account.password))) {
            throw new Error('Authentication error');
          }
          const permissions = ['user:read', 'user:write'];
          if (account.admin) permissions.push('user:admin');
          const token = jwt.sign({ user: account.username, permissions }, process.env.JWT_SECRET, {
            expiresIn: '2d', issuer: 'https://github.com/snoopysecurity', algorithm: 'HS256'
          });
          await recordActivity(account.username, 'login', 'graphql');
          return { username: account.username, token, admin: account.admin };
        },

      createNote: async (parent, args, context, info) => {

        if ( typeof context.user == 'undefined' ){
          throw new Error( "Missing JWT Admin Auth Token");
       } 

       var new_note = new Note({ name: args.name , body: args.body, type: args.type, user: context.user});
       
       try {
           await new_note.save();
       } catch (err) {
           throw new Error(err);
       }
       
       result = await Note.find({ name: args.name }, 'name body user _id type').exec();
       return result;

      }
      },
      
  };





exports.GqSchema = graphqlTools.makeExecutableSchema({
  typeDefs: [ GqtypeDefs ],
  resolvers: Gqresolvers,
});
