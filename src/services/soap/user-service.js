var express = require('express');
var Builder = require('xml2js').Builder;
var fs = require("fs");
const { parseVulnerableXml } = require('../../utils/vulnerable-xml');
var bodyParser = require('body-parser');
var router = express.Router();

const mongoose = require('mongoose');
const connUri = process.env.MONGO_LOCAL_CONN_URL;
const User = require('../../models/user');
const validateToken = require('../../middleware/auth').validateToken;

const path = require("path");
const servicewsdl = fs.readFileSync(path.resolve(__dirname, "user-service.wsdl"));

function escapeXml(value) {
    return String(value)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&apos;');
}


router.use(bodyParser.text({ type: '*/*' }));
router.use(function timeLogStart(req, res, next) {
    res.locals.startTimeHR = process.hrtime();
    next();
});


router.get('/', function (req, res, next) {
    res.set('Cache-Control', 'no-store, no-cache, must-revalidate, private')

    if (Object.prototype.hasOwnProperty.call(req.query, 'wsdl')) {
        res.type('application/xml').status(200).send(servicewsdl);
    } else {
        res.send("Invalid GET request");
    }

});

router.post('/', validateToken, async function (req, res, next) {
    try {
        var xmlDoc = parseVulnerableXml(req.body);
        var xmlchild = xmlDoc.getElementsByTagName('username')[0];
        if (!xmlchild) {
             res.statusCode = 400;
             return res.send("Username missing");
        }
        var username = xmlchild.textContent
        var safeUsername = escapeXml(username);
        
        // Ensure connection is open (it should be from app start)
        if (mongoose.connection.readyState === 0) {
             await mongoose.connect(connUri);
        }

        const obj = await User.findOne({ username });
        let role = "user";
        let status = "active";
        
        if (obj != null) {
             role = obj.admin ? "admin" : "user";
        }
    
        
        var xmlresponse = 
`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<soapenv:Envelope xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:urn="urn:examples:helloservice">
  <soapenv:Header/>
  <soapenv:Body>
    <urn:UsernameResponse soapenv:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
      <username xsi:type="xsd:string">${safeUsername}</username>
      <role xsi:type="xsd:string">${role}</role>
      <status xsi:type="xsd:string">${status}</status>
    </urn:UsernameResponse>
  </soapenv:Body>
</soapenv:Envelope>`;

        res.setHeader('Content-Type', 'application/xml');
        res.statusCode = 200;
        res.send(xmlresponse);

    } catch (err) {
        console.error(err);
        res.statusCode = 500;
        res.setHeader('Content-Type', 'text/plain');
        res.send("Internal server error");
    }
});
router.use(function timeLogEnd(req, res, next) {
    var durationHR = process.hrtime(res.locals.startTimeHR);
    next();
});

module.exports = router;
