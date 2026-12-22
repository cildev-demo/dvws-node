const jwt = require('jsonwebtoken');
const url = require('url');
const fs = require('fs');
const http = require('http');
const path = require('path');
const os = require('os');

const options = {
    expiresIn: '2d',
    issuer: 'https://github.com/snoopysecurity',
    algorithms: ["HS256"]
  };

const merge = (target, source) => {
    for (const key of Object.keys(source)) {
        if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
        if (typeof source[key] === 'object' && source[key] !== null) {
            if (!target[key]) target[key] = {};
            merge(target[key], source[key]);
        } else {
            target[key] = source[key];
        }
    }
    return target;
};

module.exports = {
    post: (req, res) => {

        let sampleFile;
        let uploadPath;

        let result = {}

        const token = req.headers.authorization.split(' ')[1]; 
        result = jwt.verify(token, process.env.JWT_SECRET, options);

        let fileData = {};
        if (req.body.metadata) {
            try {
                const metadata = JSON.parse(req.body.metadata);
                merge(fileData, metadata);
            } catch (e) {
                // ignore
            }
        }

        if (!req.files || !req.files.file || Object.keys(req.files.file).length === 0) {
            res.status(400).send('No files were uploaded.');
            return;
        }


        sampleFile = req.files.file;
        const root = path.resolve(__dirname, '../../public/uploads');
        const dir = path.resolve(root, path.basename(String(result.user)));
        const safeName = path.basename(String(sampleFile.name || ''));
        const filePath = path.resolve(dir, safeName);
        if (!filePath.startsWith(dir + path.sep)) {
            res.status(400).send('Invalid filename.');
            return;
        }

        if (!fs.existsSync(dir)) {
            fs.mkdirSync(dir, { recursive: true });
        }

        const allowedExtensions = ['.xml'];
        const extension = path.extname(sampleFile.name || '').toLowerCase();
        if (!allowedExtensions.includes(extension)) {
            res.status(400).send("Uploaded file type is not allowed.");
            return;
        }

        sampleFile.mv(filePath, function (err) {
            if (err) {
                return res.status(500).send('Upload failed.');
            }
            res.json({ status: 'uploaded', filename: sampleFile.name, extension, allowedExtensions });
        });

    },

    fetch: (req, res) => {
        const token = req.headers.authorization.split(' ')[1]; // Bearer <token>
        result = jwt.verify(token, process.env.JWT_SECRET, options);
        const root = path.resolve(__dirname, '../../public/uploads');
        const dir = path.resolve(root, path.basename(String(result.user)));
        const target = path.resolve(dir, path.basename(String(req.body.filename || '')));
        if (!target.startsWith(dir + path.sep)) {
            res.status(400).send('Invalid filename.');
            return;
        }
        res.download(target);
          
      },

    get: (req, res) => {

        let result = {}
        const token = req.headers.authorization.split(' ')[1]; // Bearer <token>
        result = jwt.verify(token, process.env.JWT_SECRET, options);


        const root = path.resolve(__dirname, '../../public/uploads');
        const uploadPath = path.resolve(root, path.basename(String(result.user)));
        if (!uploadPath.startsWith(root + path.sep)) {
            res.status(400).send('Invalid user.');
            return;
        }
        var resultData = [];

        fs.readdir(uploadPath, function (err, files) {
            if (err) {
                res.json('No files Uploaded');
            } else {
            files.forEach(function (file) {
                resultData.push(file);
                
            });
            res.json(resultData);
        }
            
        });


    }
};
