const { WebSocketServer, WebSocket } = require('ws');
const jwt = require('jsonwebtoken');
const { listForUser, markRead } = require('./notifications');

const MAX_SESSION_SECONDS = 2 * 24 * 60 * 60;
const CLOCK_TOLERANCE_SECONDS = 60;
const jwtVerifyOptions = {
  algorithms: ['HS256'],
  issuer: 'https://github.com/snoopysecurity'
};
const clients = new Map();

function cookieValue(header, name) {
  const item = (header || '').split(';').map((value) => value.trim()).find((value) => value.startsWith(`${name}=`));
  return item ? decodeURIComponent(item.slice(name.length + 1)) : null;
}

function send(websocket, message) {
  if (websocket.readyState === WebSocket.OPEN) websocket.send(JSON.stringify(message));
}

function broadcast(username, message) {
  for (const websocket of clients.get(username) || []) send(websocket, message);
}

function isAllowedOrigin(request) {
  const origin = request.headers.origin;
  const host = request.headers.host;
  if (typeof origin !== 'string' || typeof host !== 'string') return false;
  try {
    const parsed = new URL(origin);
    return parsed.host.toLowerCase() === host.toLowerCase();
  } catch (_error) {
    return false;
  }
}

function rejectUpgrade(socket, status) {
  socket.write(`HTTP/1.1 ${status}\r\nConnection: close\r\n\r\n`);
  socket.destroy();
}

function attachNotificationWebSocket(server) {
  const wss = new WebSocketServer({ noServer: true });
  server.on('upgrade', (request, socket, head) => {
    const url = new URL(request.url, 'http://localhost');
    if (url.pathname !== '/ws/notifications') return;

    if (!isAllowedOrigin(request)) {
      rejectUpgrade(socket, '403 Forbidden');
      return;
    }

    let identity;
    try {
      const token = cookieValue(request.headers.cookie, 'auth_token');
      identity = jwt.verify(token, process.env.JWT_SECRET, jwtVerifyOptions);
      if (!identity || typeof identity !== 'object' || typeof identity.user !== 'string' || identity.user.length === 0) {
        throw new Error('Invalid token');
      }
      const nowSeconds = Math.floor(Date.now() / 1000);
      if (typeof identity.exp !== 'number' || !Number.isFinite(identity.exp) ||
          identity.exp <= nowSeconds ||
          identity.exp > nowSeconds + MAX_SESSION_SECONDS + CLOCK_TOLERANCE_SECONDS) {
        throw new Error('Invalid token expiry');
      }
    } catch (_error) {
      rejectUpgrade(socket, '401 Unauthorized');
      return;
    }

    wss.handleUpgrade(request, socket, head, (websocket) => {
      wss.emit('connection', websocket, request, identity.user, identity.exp);
    });
  });

  wss.on('connection', async (websocket, _request, username, expiresAt) => {
    const remainingMs = Math.floor(expiresAt * 1000 - Date.now());
    if (remainingMs <= 0) {
      websocket.close(1008, 'Session expired');
      return;
    }
    const expiryTimer = setTimeout(() => {
      websocket.close(1008, 'Session expired');
    }, remainingMs);
    if (typeof expiryTimer.unref === 'function') expiryTimer.unref();
    const userClients = clients.get(username) || new Set();
    userClients.add(websocket);
    clients.set(username, userClients);
    websocket.on('close', () => {
      clearTimeout(expiryTimer);
      const sockets = clients.get(username);
      if (!sockets) return;
      sockets.delete(websocket);
      if (sockets.size === 0) clients.delete(username);
    });
    try {
      send(websocket, { type: 'snapshot', notifications: await listForUser(username) });
    } catch (_error) {
      websocket.close(1011, 'Could not load notifications');
      return;
    }

    websocket.on('message', async (raw) => {
      try {
        let message;
        try { message = JSON.parse(raw.toString()); } catch (_error) { return; }
        if (!message || typeof message !== 'object' || Array.isArray(message)) return;
        if (message.type !== 'mark-read' || typeof message.id !== 'string' || message.id.length === 0) return;

        const notification = await markRead(username, message.id);
        if (!notification) {
          send(websocket, { type: 'read', id: message.id, success: false });
          return;
        }
        broadcast(username, { type: 'notification-updated', notification });
        send(websocket, { type: 'read', id: notification._id.toString(), success: true });
      } catch (_error) {
        return;
      }
    });
  });
}

module.exports = { attachNotificationWebSocket, broadcast };
