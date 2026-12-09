var express = require('express');
var dns = require('dns');
var net = require('net');
var http = require('http');
var https = require('https');
var Deserializer = require('xmlrpc/lib/deserializer');
var Serializer = require('xmlrpc/lib/serializer');
var { Readable } = require('stream');

var router = express.Router();

// Parse raw XML body for XML-RPC requests
router.use(express.text({ type: ['text/xml', 'application/xml'] }));

var blockedAddresses = new net.BlockList();
[
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.88.99.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4]
].forEach(function (entry) {
  blockedAddresses.addSubnet(entry[0], entry[1], 'ipv4');
});
[
  ['::', 96],
  ['::1', 128],
  ['64:ff9b::', 96],
  ['100::', 64],
  ['2001::', 32],
  ['2001:10::', 28],
  ['2001:db8::', 32],
  ['2002::', 16],
  ['fc00::', 7],
  ['fe80::', 10],
  ['fec0::', 10],
  ['ff00::', 8]
].forEach(function (entry) {
  blockedAddresses.addSubnet(entry[0], entry[1], 'ipv6');
});

function ipv4Mapped(address) {
  var lower = address.toLowerCase();
  if (lower.slice(0, 7) !== '::ffff:') return null;
  var rest = lower.slice(7);
  if (net.isIP(rest) === 4) return rest;
  var parts = rest.split(':');
  if (parts.length !== 2) return null;
  var high = parseInt(parts[0], 16);
  var low = parseInt(parts[1], 16);
  if (!isFinite(high) || !isFinite(low)) return null;
  return [high >> 8 & 255, high & 255, low >> 8 & 255, low & 255].join('.');
}

function isPublicAddress(address, family) {
  if (typeof address !== 'string') return false;
  if (family === 6) {
    var mapped = ipv4Mapped(address);
    if (mapped) {
      address = mapped;
      family = 4;
    }
  }
  var type = net.isIP(address);
  if (type === 0) return false;
  if (family === 4 && type !== 4) return false;
  if (family === 6 && type !== 6) return false;
  return !blockedAddresses.check(address, type === 4 ? 'ipv4' : 'ipv6');
}

function getSingleUrlParameter(params) {
  if (typeof params === 'string') return params;
  if (Array.isArray(params) && params.length === 1 && typeof params[0] === 'string') return params[0];
  return null;
}

function parseHttpUrl(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 2048) return null;
  if (/[\u0000-\u001f\u007f]/.test(value)) return null;
  var parsed;
  try {
    parsed = new URL(value);
  } catch (err) {
    return null;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
  if (!parsed.hostname) return null;
  if (parsed.username || parsed.password) return null;
  return parsed;
}

function resolvePublicAddress(parsed, callback) {
  var hostname = parsed.hostname.replace(/^\[|\]$/g, '');
  var literalFamily = net.isIP(hostname);
  if (literalFamily) {
    callback(isPublicAddress(hostname, literalFamily), hostname, hostname, literalFamily);
    return;
  }
  dns.lookup(hostname, { all: true, verbatim: true }, function (err, addresses) {
    if (err || !addresses || addresses.length === 0) {
      callback(false);
      return;
    }
    for (var i = 0; i < addresses.length; i++) {
      if (!isPublicAddress(addresses[i].address, addresses[i].family)) {
        callback(false);
        return;
      }
    }
    callback(true, hostname, addresses[0].address, addresses[0].family);
  });
}

function startUptimeRequest(parsed, hostname, address, family) {
  var secure = parsed.protocol === 'https:';
  var transport = secure ? https : http;
  var options = {
    protocol: parsed.protocol,
    hostname: hostname,
    port: parsed.port || (secure ? 443 : 80),
    path: (parsed.pathname || '/') + parsed.search,
    method: 'GET',
    headers: {
      Host: parsed.host,
      'User-Agent': 'dvws-checkuptime'
    },
    agent: false,
    autoSelectFamily: false,
    timeout: 3000,
    lookup: function (lookupHostname, lookupOptions, lookupCallback) {
      if (typeof lookupOptions === 'function') {
        lookupCallback = lookupOptions;
        lookupOptions = {};
      }
      if (lookupOptions && lookupOptions.all) {
        lookupCallback(null, [{ address: address, family: family }]);
      } else {
        lookupCallback(null, address, family);
      }
    }
  };
  var request = transport.request(options, function (response) {
    response.resume();
    if (response.statusCode === 200) {
      console.log('CheckUptime request succeeded');
    }
  });
  request.on('timeout', function () {
    request.destroy();
  });
  request.on('error', function () {
    console.log('CheckUptime request failed');
  });
  request.end();
}

// XML-RPC method handlers
var methods = {
  'dvws.RpcVersion': function (params, callback) {
    callback(null, '1.3.2');
  },

  'system.listMethods': function (params, callback) {
    var methodarray = ['system.listMethods', 'dvws.rpcversion', 'dvws.checkuptime, pingback.ping'];
    callback(null, methodarray);
  },

  'pingback.ping': function (params, callback) {
    callback(null, 'Method Disabled');
  },

  'dvws.CheckUptime': function (params, callback) {
    var value = getSingleUrlParameter(params);
    var parsed = parseHttpUrl(value);
    if (!parsed) {
      callback(null, 'Unable to check uptime');
      return;
    }
    resolvePublicAddress(parsed, function (ok, hostname, address, family) {
      if (!ok) {
        callback(null, 'Unable to check uptime');
        return;
      }
      callback(null, 'Checking uptime for: ' + parsed.href);
      startUptimeRequest(parsed, hostname, address, family);
    });
  }
};

router.post('/', function (req, res) {
  var deserializer = new Deserializer();

  // Convert the body string into a readable stream for the deserializer
  var stream = new Readable();
  stream.push(req.body);
  stream.push(null);

  deserializer.deserializeMethodCall(stream, function (err, method, params) {
    if (err) {
      res.setHeader('Content-Type', 'text/xml');
      res.status(400).send(Serializer.serializeFault({ faultCode: -32700, faultString: 'Parse error' }));
      return;
    }

    var handler = null;
    if (method === 'dvws.RpcVersion') {
      handler = methods['dvws.RpcVersion'];
    } else if (method === 'system.listMethods') {
      handler = methods['system.listMethods'];
    } else if (method === 'pingback.ping') {
      handler = methods['pingback.ping'];
    } else if (method === 'dvws.CheckUptime') {
      handler = methods['dvws.CheckUptime'];
    }

    if (!handler) {
      console.log('XML-RPC method not found');
      res.setHeader('Content-Type', 'text/xml');
      res.status(200).send(Serializer.serializeFault({ faultCode: -32601, faultString: 'Method not found' }));
      return;
    }

    handler(params, function (error, result) {
      res.setHeader('Content-Type', 'text/xml');
      if (error) {
        res.status(200).send(Serializer.serializeFault({ faultCode: -32603, faultString: 'Internal error' }));
      } else {
        res.status(200).send(Serializer.serializeMethodResponse(result));
      }
    });
  });
});

module.exports = router;
