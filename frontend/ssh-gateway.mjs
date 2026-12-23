import http from "node:http";
import { spawn } from "node:child_process";
import { WebSocketServer } from "ws";
import { Client as SshClient } from "ssh2";

const PUBLIC_PORT = Number.parseInt(process.env.PORT || "3000", 10);
const NEXT_PORT = Number.parseInt(process.env.NEXT_INTERNAL_PORT || "3001", 10);
const rawBackendUrl = (
  process.env.BACKEND_INTERNAL_URL ||
  process.env.NEXT_INTERNAL_API_BASE_URL ||
  "http://backend:8000/api/v1"
).replace(/\/$/, "");
const BACKEND_URL = rawBackendUrl.endsWith("/api/v1")
  ? rawBackendUrl
  : `${rawBackendUrl}/api/v1`;

// Start Next.js standalone server on internal port 3001
const nextProc = spawn(process.execPath, ["server.js"], {
  env: { ...process.env, PORT: String(NEXT_PORT), HOSTNAME: "127.0.0.1" },
  stdio: "inherit",
});

nextProc.on("exit", (code) => {
  console.error(`[ssh-gateway] Next.js internal server exited with code ${code}`);
  process.exit(code ?? 1);
});

for (const sig of ["SIGTERM", "SIGINT"]) {
  process.on(sig, () => {
    nextProc.kill(sig);
    process.exit(0);
  });
}

// HTTP reverse proxy to Next.js internal server
const server = http.createServer((req, res) => {
  const proxyReq = http.request(
    {
      hostname: "127.0.0.1",
      port: NEXT_PORT,
      path: req.url,
      method: req.method,
      headers: req.headers,
    },
    (proxyRes) => {
      res.writeHead(proxyRes.statusCode || 502, proxyRes.headers);
      proxyRes.pipe(res, { end: true });
    }
  );

  proxyReq.on("error", (err) => {
    if (!res.headersSent) {
      res.writeHead(502, { "Content-Type": "text/plain" });
    }
    res.end(`Gateway upstream unavailable: ${err.message}`);
  });

  req.pipe(proxyReq, { end: true });
});

const wss = new WebSocketServer({ noServer: true });

async function verifySanctumUser(token) {
  const res = await fetch(`${BACKEND_URL}/auth/me`, {
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: "application/json",
    },
  });
  if (!res.ok) {
    return null;
  }
  const data = await res.json().catch(() => null);
  return data?.user || null;
}

async function recordSshAudit(token, serverId, sshUser, host, port) {
  if (!serverId) return;
  await fetch(`${BACKEND_URL}/servers/${encodeURIComponent(serverId)}/ssh-audit`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
      Accept: "application/json",
    },
    body: JSON.stringify({ ssh_user: sshUser, host, port }),
  }).catch(() => {});
}

wss.on("connection", (ws) => {
  let sshConn = null;
  let sshStream = null;
  let connected = false;

  const sendJson = (payload) => {
    if (ws.readyState === ws.OPEN) {
      ws.send(JSON.stringify(payload));
    }
  };

  ws.on("message", async (raw) => {
    let msg;
    try {
      msg = JSON.parse(raw.toString("utf8"));
    } catch {
      return;
    }

    if (msg.type === "connect" && !connected) {
      const token = String(msg.token || "");
      const host = String(msg.host || "").trim();
      const port = Number.parseInt(String(msg.port || "22"), 10) || 22;
      const username = String(msg.username || "").trim();
      const password = msg.password ? String(msg.password) : undefined;
      const privateKey = msg.privateKey ? String(msg.privateKey) : undefined;
      const serverId = msg.serverId ? String(msg.serverId) : "";
      const cols = Math.max(20, Math.min(300, Number.parseInt(String(msg.cols || "100"), 10) || 100));
      const rows = Math.max(10, Math.min(120, Number.parseInt(String(msg.rows || "30"), 10) || 30));

      if (!token || !host || !username || (!password && !privateKey)) {
        sendJson({ type: "error", message: "Missing SSH credentials or host." });
        ws.close(4000, "Bad request");
        return;
      }

      const user = await verifySanctumUser(token).catch(() => null);
      if (!user || !["admin", "operator"].includes(user.role)) {
        sendJson({ type: "error", message: "Unauthorized: Admin or Operator role required." });
        ws.close(4001, "Unauthorized");
        return;
      }

      connected = true;
      void recordSshAudit(token, serverId, username, host, port);

      sshConn = new SshClient();
      sshConn.on("ready", () => {
        sendJson({ type: "status", status: "connected" });
        sshConn.shell({ term: "xterm-256color", cols, rows }, (err, stream) => {
          if (err) {
            sendJson({ type: "error", message: `SSH shell error: ${err.message}` });
            ws.close();
            return;
          }
          sshStream = stream;
          stream.on("data", (chunk) => {
            sendJson({ type: "data", data: chunk.toString("base64") });
          });
          stream.stderr?.on("data", (chunk) => {
            sendJson({ type: "data", data: chunk.toString("base64") });
          });
          stream.on("close", () => {
            sendJson({ type: "status", status: "closed" });
            ws.close();
          });
        });
      });

      sshConn.on("error", (err) => {
        sendJson({ type: "error", message: `SSH connection failed: ${err.message}` });
        ws.close();
      });

      sshConn.on("close", () => {
        if (ws.readyState === ws.OPEN) {
          ws.close();
        }
      });

      try {
        sshConn.connect({
          host,
          port,
          username,
          password,
          privateKey,
          readyTimeout: 10000,
          keepaliveInterval: 15000,
        });
      } catch (err) {
        sendJson({
          type: "error",
          message: `SSH init failed: ${err instanceof Error ? err.message : String(err)}`,
        });
        ws.close();
      }
      return;
    }

    if (msg.type === "data" && sshStream) {
      sshStream.write(String(msg.data || ""));
      return;
    }

    if (msg.type === "resize" && sshStream) {
      const cols = Math.max(20, Math.min(300, Number.parseInt(String(msg.cols || "100"), 10) || 100));
      const rows = Math.max(10, Math.min(120, Number.parseInt(String(msg.rows || "30"), 10) || 30));
      sshStream.setWindow(rows, cols, 0, 0);
    }
  });

  ws.on("close", () => {
    try {
      sshStream?.end();
      sshConn?.end();
    } catch {
      // ignore cleanup errors
    }
  });
});

server.on("upgrade", (req, socket, head) => {
  const pathname = (req.url || "").split("?")[0];
  if (pathname === "/ws/ssh") {
    wss.handleUpgrade(req, socket, head, (ws) => {
      wss.emit("connection", ws, req);
    });
  } else {
    socket.destroy();
  }
});

server.listen(PUBLIC_PORT, "0.0.0.0", () => {
  console.log(`[ssh-gateway] Listening on 0.0.0.0:${PUBLIC_PORT} (Next.js internal :${NEXT_PORT})`);
});
