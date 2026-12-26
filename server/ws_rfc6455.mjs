// Zero-dependency RFC-6455 WebSocket upgrade & framing engine for Twilio ConversationRelay.
import crypto from 'node:crypto';

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const MAX_FRAME_BYTES = 16 * 1024;

export function encodeWsFrame(payload, opcode = 0x1) {
  const data = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload), 'utf8');
  const len = data.length;
  let header;
  if (len < 126) {
    header = Buffer.alloc(2);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = len;
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, data]);
}

export function rejectUpgrade(socket, statusCode = 403, reason = 'Forbidden') {
  try {
    socket.end(`HTTP/1.1 ${statusCode} ${reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`, () => {
      try { socket.destroy(); } catch {}
    });
  } catch {
    try { socket.destroy(); } catch {}
  }
}

export function acceptWebSocket(req, socket, { onMessage, onClose } = {}) {
  const upgrade = String(req.headers.upgrade || '').toLowerCase();
  const version = String(req.headers['sec-websocket-version'] || '').trim();
  const key = req.headers['sec-websocket-key'];
  if (upgrade !== 'websocket' || version !== '13' || typeof key !== 'string' || !key.trim()) {
    rejectUpgrade(socket, 400, 'Bad Request');
    return null;
  }
  const accept = crypto.createHash('sha1').update(key.trim() + WS_GUID).digest('base64');
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
      'Upgrade: websocket\r\n' +
      'Connection: Upgrade\r\n' +
      `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
  );

  let buf = Buffer.alloc(0);
  let closed = false;

  const conn = {
    sendJson(obj) {
      if (closed || socket.destroyed) return;
      socket.write(encodeWsFrame(JSON.stringify(obj), 0x1));
    },
    close(code = 1000) {
      if (closed) return;
      closed = true;
      try {
        const b = Buffer.alloc(2);
        b.writeUInt16BE(code, 0);
        socket.end(encodeWsFrame(b, 0x8));
      } catch {}
    },
  };

  socket.on('data', (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    if (buf.length > MAX_FRAME_BYTES * 2) {
      conn.close(1009);
      return;
    }
    while (buf.length >= 2) {
      const b0 = buf[0];
      const b1 = buf[1];
      if ((b0 & 0x70) !== 0) {
        conn.close(1002);
        return;
      }
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let payloadLen = b1 & 0x7f;
      let offset = 2;

      if (!masked) {
        conn.close(1002);
        return;
      }
      if (payloadLen === 126) {
        if (buf.length < 4) return;
        payloadLen = buf.readUInt16BE(2);
        offset = 4;
      } else if (payloadLen === 127) {
        conn.close(1009);
        return;
      }

      if (payloadLen > MAX_FRAME_BYTES) {
        conn.close(1009);
        return;
      }

      const maskLen = masked ? 4 : 0;
      if (buf.length < offset + maskLen + payloadLen) return;

      let payload = buf.subarray(offset + maskLen, offset + maskLen + payloadLen);
      if (masked) {
        const maskKey = buf.subarray(offset, offset + 4);
        const unmasked = Buffer.alloc(payloadLen);
        for (let i = 0; i < payloadLen; i++) {
          unmasked[i] = payload[i] ^ maskKey[i & 3];
        }
        payload = unmasked;
      }
      buf = buf.subarray(offset + maskLen + payloadLen);

      if (opcode === 0x8) {
        conn.close(1000);
        return;
      }
      if (opcode === 0x9) {
        if (!closed && !socket.destroyed) socket.write(encodeWsFrame(payload, 0xa));
        continue;
      }
      if (opcode === 0x1 && onMessage) {
        onMessage(payload.toString('utf8'));
      }
    }
  });

  const handleEnd = () => {
    if (!closed) {
      closed = true;
      if (onClose) onClose();
    }
  };
  socket.on('close', handleEnd);
  socket.on('error', handleEnd);

  return conn;
}
