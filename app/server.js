import { createServer } from "node:http";
import { spawn } from "node:child_process";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { hostname, uptime as osUptime } from "node:os";
import { promises as fs } from "node:fs";
import path from "node:path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { z } from "zod/v4";

const HOST = process.env.HOST ?? "127.0.0.1";
const PORT = Number(process.env.PORT ?? "8787");
const MCP_PATH = "/mcp";
const BASE_DIR = path.resolve(process.env.MCP_BASE_DIR ?? "/home/crymath/mcp-workspace");
const MAX_OUTPUT_BYTES = Number(process.env.MCP_MAX_OUTPUT_BYTES ?? "65536");
const DEFAULT_TIMEOUT_MS = Number(process.env.MCP_DEFAULT_TIMEOUT_MS ?? "10000");
const MAX_TIMEOUT_MS = Number(process.env.MCP_MAX_TIMEOUT_MS ?? "30000");
const PUBLIC_URL = process.env.MCP_PUBLIC_URL ?? "";
const PUBLIC_ORIGIN = new URL(PUBLIC_URL || "https://localhost").origin;
const AUTH_DB_PATH = process.env.MCP_AUTH_DB ?? "/var/lib/mcp-shell/auth.json";
const JOB_DIR = process.env.MCP_JOB_DIR ?? "/var/lib/mcp-shell/jobs";
const ADMIN_PASSWORD = process.env.MCP_ADMIN_PASSWORD ?? "";
const ACCESS_TOKEN_TTL_SECONDS = Number(process.env.MCP_ACCESS_TOKEN_TTL_SECONDS ?? "2592000");
const CODE_TTL_MS = 5 * 60 * 1000;

let authDb = {
  clients: {},
  codes: {},
  accessTokens: {},
  refreshTokens: {},
};

function textResult(text, structuredContent = undefined, isError = false) {
  return {
    content: [{ type: "text", text }],
    ...(structuredContent ? { structuredContent } : {}),
    ...(isError ? { isError: true } : {}),
  };
}

function token(prefix = "tok") {
  return `${prefix}_${randomBytes(32).toString("base64url")}`;
}

function safeEqualString(a, b) {
  const aBuffer = Buffer.from(String(a));
  const bBuffer = Buffer.from(String(b));
  return aBuffer.length === bBuffer.length && timingSafeEqual(aBuffer, bBuffer);
}

async function readRequestBody(req, maxBytes = 1024 * 1024) {
  let body = Buffer.alloc(0);
  for await (const chunk of req) {
    body = Buffer.concat([body, chunk]);
    if (body.length > maxBytes) {
      throw new Error("Request body too large.");
    }
  }
  return body.toString("utf8");
}

async function readJsonBody(req) {
  const body = await readRequestBody(req);
  return body ? JSON.parse(body) : {};
}

async function readFormBody(req) {
  const body = await readRequestBody(req);
  return Object.fromEntries(new URLSearchParams(body));
}

function sendJson(res, status, payload, headers = {}) {
  res.writeHead(status, {
    "content-type": "application/json",
    "cache-control": "no-store",
    ...headers,
  });
  res.end(JSON.stringify(payload));
}

function sendHtml(res, status, html) {
  res.writeHead(status, {
    "content-type": "text/html; charset=utf-8",
    "cache-control": "no-store",
  });
  res.end(html);
}

function redirect(res, location) {
  res.writeHead(302, {
    location,
    "cache-control": "no-store",
  });
  res.end();
}

async function loadAuthDb() {
  await fs.mkdir(path.dirname(AUTH_DB_PATH), { recursive: true });
  try {
    const raw = await fs.readFile(AUTH_DB_PATH, "utf8");
    authDb = {
      clients: {},
      codes: {},
      accessTokens: {},
      refreshTokens: {},
      ...JSON.parse(raw),
    };
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
    await saveAuthDb();
  }
}

async function saveAuthDb() {
  await fs.mkdir(path.dirname(AUTH_DB_PATH), { recursive: true });
  const tmpPath = `${AUTH_DB_PATH}.${process.pid}.tmp`;
  await fs.writeFile(tmpPath, JSON.stringify(authDb, null, 2), { mode: 0o600 });
  await fs.rename(tmpPath, AUTH_DB_PATH);
}

function cleanupAuthDb() {
  const now = Date.now();
  for (const [code, record] of Object.entries(authDb.codes)) {
    if (record.expires_at <= now) delete authDb.codes[code];
  }
  for (const [accessToken, record] of Object.entries(authDb.accessTokens)) {
    if (record.expires_at <= now) delete authDb.accessTokens[accessToken];
  }
}

function authServerMetadata() {
  return {
    issuer: PUBLIC_ORIGIN,
    authorization_endpoint: `${PUBLIC_ORIGIN}/oauth/authorize`,
    token_endpoint: `${PUBLIC_ORIGIN}/oauth/token`,
    registration_endpoint: `${PUBLIC_ORIGIN}/oauth/register`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: [
      "none",
      "client_secret_post",
      "client_secret_basic",
    ],
    scopes_supported: ["mcp"],
    resource_parameter_supported: true,
  };
}

function protectedResourceMetadata() {
  return {
    resource: PUBLIC_URL,
    authorization_servers: [PUBLIC_ORIGIN],
    bearer_methods_supported: ["header"],
    scopes_supported: ["mcp"],
  };
}

function parseBasicClientAuth(req) {
  const auth = req.headers.authorization ?? "";
  if (!auth.toLowerCase().startsWith("basic ")) return {};
  const decoded = Buffer.from(auth.slice(6), "base64").toString("utf8");
  const separator = decoded.indexOf(":");
  if (separator === -1) return {};
  return {
    client_id: decodeURIComponent(decoded.slice(0, separator)),
    client_secret: decodeURIComponent(decoded.slice(separator + 1)),
  };
}

function verifyPkce(verifier, challenge) {
  const computed = createHash("sha256").update(verifier).digest("base64url");
  return safeEqualString(computed, challenge);
}

function validateBearerToken(req) {
  cleanupAuthDb();
  const auth = req.headers.authorization ?? "";
  if (!auth.toLowerCase().startsWith("bearer ")) return false;
  const accessToken = auth.slice(7).trim();
  const record = authDb.accessTokens[accessToken];
  return Boolean(record && record.expires_at > Date.now());
}

function sendUnauthorized(res) {
  setCorsHeaders(res);
  res.writeHead(401, {
    "content-type": "application/json",
    "WWW-Authenticate": `Bearer realm="superbloom-mcp", resource_metadata="${PUBLIC_ORIGIN}/.well-known/oauth-protected-resource"`,
  });
  res.end(
    JSON.stringify({
      jsonrpc: "2.0",
      error: { code: -32001, message: "OAuth bearer token required." },
      id: null,
    })
  );
}

function isInsideBase(candidate) {
  const relative = path.relative(BASE_DIR, candidate);
  return relative === "" || (!relative.startsWith("..") && !path.isAbsolute(relative));
}

function resolveUnderBase(inputPath = ".") {
  if (inputPath.includes("\0")) {
    throw new Error("Path contains a NUL byte.");
  }
  const resolved = path.resolve(BASE_DIR, inputPath);
  if (!isInsideBase(resolved)) {
    throw new Error(`Path escapes MCP workspace: ${inputPath}`);
  }
  return resolved;
}

async function ensureBaseDir() {
  await fs.mkdir(BASE_DIR, { recursive: true });
}

async function readTextFile(relativePath, maxBytes) {
  const filePath = resolveUnderBase(relativePath);
  const stat = await fs.stat(filePath);
  if (!stat.isFile()) {
    throw new Error("Path is not a regular file.");
  }
  if (stat.size > maxBytes) {
    throw new Error(`File is ${stat.size} bytes, larger than max_bytes=${maxBytes}.`);
  }
  return fs.readFile(filePath, "utf8");
}

async function writeTextFile(relativePath, content) {
  const filePath = resolveUnderBase(relativePath);
  await fs.mkdir(path.dirname(filePath), { recursive: true });
  await fs.writeFile(filePath, content, { encoding: "utf8", flag: "w" });
  return filePath;
}

function runRootCommand({ command, cwd, timeoutMs }) {
  return new Promise((resolve) => {
    const start = Date.now();
    const child = spawn("/bin/bash", ["-lc", command], {
      cwd,
      shell: false,
      detached: true,
      env: {
        HOME: "/root",
        LANG: "C.UTF-8",
        PATH: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        USER: "root",
        LOGNAME: "root",
      },
      stdio: ["ignore", "pipe", "pipe"],
    });

    let stdout = Buffer.alloc(0);
    let stderr = Buffer.alloc(0);
    let truncated = false;
    let timedOut = false;
    let exited = false;

    const append = (current, chunk) => {
      if (current.length >= MAX_OUTPUT_BYTES) {
        truncated = true;
        return current;
      }
      const next = Buffer.concat([current, chunk]);
      if (next.length > MAX_OUTPUT_BYTES) {
        truncated = true;
        return next.subarray(0, MAX_OUTPUT_BYTES);
      }
      return next;
    };

    child.stdout.on("data", (chunk) => {
      stdout = append(stdout, chunk);
    });
    child.stderr.on("data", (chunk) => {
      stderr = append(stderr, chunk);
    });

    const timer = setTimeout(() => {
      timedOut = true;
      try {
        process.kill(-child.pid, "SIGTERM");
      } catch (error) {
        if (error.code !== "ESRCH") console.error("SIGTERM failed:", error);
      }
      setTimeout(() => {
        if (!exited) {
          try {
            process.kill(-child.pid, "SIGKILL");
          } catch (error) {
            if (error.code !== "ESRCH") console.error("SIGKILL failed:", error);
          }
        }
      }, 1000).unref();
    }, timeoutMs);

    child.on("error", (error) => {
      clearTimeout(timer);
      exited = true;
      resolve({
        exitCode: null,
        signal: null,
        stdout: stdout.toString("utf8"),
        stderr: `${stderr.toString("utf8")}${error.message}`,
        timedOut,
        truncated,
        durationMs: Date.now() - start,
      });
    });

    child.on("close", (code, signal) => {
      clearTimeout(timer);
      exited = true;
      resolve({
        exitCode: code,
        signal,
        stdout: stdout.toString("utf8"),
        stderr: stderr.toString("utf8"),
        timedOut,
        truncated,
        durationMs: Date.now() - start,
      });
    });
  });
}

function jobPath(jobId, name) {
  if (!/^[a-zA-Z0-9_-]+$/.test(jobId)) {
    throw new Error("Invalid job_id.");
  }
  return path.join(JOB_DIR, jobId, name);
}

async function readJsonFile(filePath) {
  return JSON.parse(await fs.readFile(filePath, "utf8"));
}

function isProcessGroupRunning(pid) {
  try {
    process.kill(-pid, 0);
    return true;
  } catch (error) {
    if (error.code === "ESRCH") return false;
    throw error;
  }
}

async function startRootJob({ command, cwd }) {
  if (!path.isAbsolute(cwd)) {
    throw new Error("cwd must be an absolute path.");
  }

  const jobId = `job_${Date.now().toString(36)}_${randomBytes(8).toString("hex")}`;
  const dir = path.join(JOB_DIR, jobId);
  const scriptPath = path.join(dir, "command.sh");
  const logPath = path.join(dir, "output.log");
  const statusPath = path.join(dir, "status.json");
  const metadataPath = path.join(dir, "metadata.json");

  await fs.mkdir(dir, { recursive: true, mode: 0o700 });
  const script = `#!/bin/bash
set +e
echo "== MCP job ${jobId} started at $(date -Is) =="
(
${command}
)
rc=$?
ended_at="$(date -Is)"
echo "== MCP job ${jobId} exited with code $rc at $ended_at =="
printf '{"state":"exited","exitCode":%d,"endedAt":"%s"}\\n' "$rc" "$ended_at" > ${JSON.stringify(statusPath)}
exit "$rc"
`;
  await fs.writeFile(scriptPath, script, { mode: 0o700 });

  const out = await fs.open(logPath, "a", 0o600);
  const err = await fs.open(logPath, "a", 0o600);
  let child;
  try {
    child = spawn("/bin/bash", [scriptPath], {
      cwd,
      detached: true,
      shell: false,
      env: {
        HOME: "/root",
        LANG: "C.UTF-8",
        PATH: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        USER: "root",
        LOGNAME: "root",
        MCP_JOB_ID: jobId,
      },
      stdio: ["ignore", out.fd, err.fd],
    });
  } finally {
    await out.close();
    await err.close();
  }

  child.unref();
  const metadata = {
    jobId,
    pid: child.pid,
    pgid: child.pid,
    command,
    cwd,
    logPath,
    statusPath,
    scriptPath,
    startedAt: new Date().toISOString(),
  };
  await fs.writeFile(metadataPath, JSON.stringify(metadata, null, 2), { mode: 0o600 });
  return metadata;
}

async function getRootJobStatus(jobId) {
  const metadata = await readJsonFile(jobPath(jobId, "metadata.json"));
  let finalStatus = null;
  try {
    finalStatus = await readJsonFile(metadata.statusPath);
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }

  let logSize = 0;
  try {
    logSize = (await fs.stat(metadata.logPath)).size;
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }

  if (finalStatus) {
    return {
      jobId,
      state: finalStatus.state,
      exitCode: finalStatus.exitCode ?? null,
      signal: finalStatus.signal ?? null,
      pid: metadata.pid,
      pgid: metadata.pgid,
      cwd: metadata.cwd,
      startedAt: metadata.startedAt,
      endedAt: finalStatus.endedAt ?? null,
      logSize,
    };
  }

  return {
    jobId,
    state: isProcessGroupRunning(metadata.pgid) ? "running" : "unknown_finished_without_status",
    exitCode: null,
    signal: null,
    pid: metadata.pid,
    pgid: metadata.pgid,
    cwd: metadata.cwd,
    startedAt: metadata.startedAt,
    endedAt: null,
    logSize,
  };
}

async function listRootJobs(limit) {
  await fs.mkdir(JOB_DIR, { recursive: true, mode: 0o700 });
  const entries = await fs.readdir(JOB_DIR, { withFileTypes: true });
  const jobs = [];
  for (const entry of entries) {
    if (!entry.isDirectory()) continue;
    try {
      jobs.push(await getRootJobStatus(entry.name));
    } catch {
      // Ignore partially-created or manually-edited job directories.
    }
  }
  jobs.sort((a, b) => String(b.startedAt).localeCompare(String(a.startedAt)));
  return jobs.slice(0, limit);
}

async function readRootJobOutput({ jobId, offset, maxBytes }) {
  const metadata = await readJsonFile(jobPath(jobId, "metadata.json"));
  const stat = await fs.stat(metadata.logPath);
  const start = Math.min(offset, stat.size);
  const length = Math.min(maxBytes, stat.size - start);
  const buffer = Buffer.alloc(length);
  const handle = await fs.open(metadata.logPath, "r");
  try {
    await handle.read(buffer, 0, length, start);
  } finally {
    await handle.close();
  }
  return {
    jobId,
    offset: start,
    nextOffset: start + length,
    logSize: stat.size,
    content: buffer.toString("utf8"),
    truncated: start + length < stat.size,
  };
}

async function stopRootJob(jobId) {
  const metadata = await readJsonFile(jobPath(jobId, "metadata.json"));
  const statusPath = metadata.statusPath;
  let state = "not_running";
  try {
    process.kill(-metadata.pgid, "SIGTERM");
    state = "stopping";
  } catch (error) {
    if (error.code !== "ESRCH") throw error;
  }

  await new Promise((resolve) => setTimeout(resolve, 1000));
  try {
    process.kill(-metadata.pgid, "SIGKILL");
    state = "killed";
  } catch (error) {
    if (error.code !== "ESRCH") throw error;
  }

  const stopped = {
    state: "stopped",
    exitCode: null,
    signal: state === "not_running" ? null : "SIGKILL",
    endedAt: new Date().toISOString(),
  };
  await fs.writeFile(statusPath, JSON.stringify(stopped, null, 2), { mode: 0o600 });
  return getRootJobStatus(jobId);
}

function createMcpServer() {
  const server = new McpServer(
    { name: "superbloom-shell", version: "0.1.0" },
    {
      instructions:
        "Use this OAuth-protected MCP server to administer the superbloom VM. The root_shell tool executes arbitrary /bin/bash commands as root. Prefer server_status before command execution and inspect write-action confirmations carefully.",
    }
  );

  server.registerTool(
    "server_status",
    {
      title: "Server status",
      description:
        "Use this when you need basic health and configuration details for the MCP host.",
      inputSchema: {},
      outputSchema: {
        host: z.string(),
        workspace: z.string(),
        jobDir: z.string(),
        publicUrl: z.string(),
        auth: z.string(),
        commandUser: z.string(),
        processUptimeSeconds: z.number(),
        osUptimeSeconds: z.number(),
      },
      annotations: {
        readOnlyHint: true,
        openWorldHint: false,
      },
    },
    async () => {
      const data = {
        host: hostname(),
        workspace: BASE_DIR,
        jobDir: JOB_DIR,
        publicUrl: PUBLIC_URL,
        auth: "oauth",
        commandUser: "root",
        processUptimeSeconds: process.uptime(),
        osUptimeSeconds: osUptime(),
      };
      return {
        content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
        structuredContent: data,
      };
    }
  );

  server.registerTool(
    "read_text_file",
    {
      title: "Read text file",
      description:
        "Use this to read a UTF-8 text file from the MCP workspace. Paths must stay under the configured workspace.",
      inputSchema: {
        path: z.string().min(1).describe("Relative path under the MCP workspace."),
        max_bytes: z.number().int().min(1).max(262144).default(65536),
      },
      outputSchema: {
        path: z.string(),
        content: z.string(),
      },
      annotations: {
        readOnlyHint: true,
        openWorldHint: false,
      },
    },
    async ({ path: filePath, max_bytes }) => {
      try {
        const content = await readTextFile(filePath, max_bytes);
        const data = { path: filePath, content };
        return {
          content: [{ type: "text", text: content }],
          structuredContent: data,
        };
      } catch (error) {
        return textResult(error.message, undefined, true);
      }
    }
  );

  server.registerTool(
    "write_text_file",
    {
      title: "Write text file",
      description:
        "Use this to create or replace a UTF-8 text file in the MCP workspace. This is a write action.",
      inputSchema: {
        path: z.string().min(1).describe("Relative path under the MCP workspace."),
        content: z.string().max(262144).describe("Complete UTF-8 file contents."),
      },
      outputSchema: {
        path: z.string(),
        bytes: z.number(),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        openWorldHint: false,
      },
    },
    async ({ path: filePath, content }) => {
      try {
        const writtenPath = await writeTextFile(filePath, content);
        const data = {
          path: path.relative(BASE_DIR, writtenPath),
          bytes: Buffer.byteLength(content, "utf8"),
        };
        return {
          content: [{ type: "text", text: `Wrote ${data.bytes} bytes to ${data.path}` }],
          structuredContent: data,
        };
      } catch (error) {
        return textResult(error.message, undefined, true);
      }
    }
  );

  server.registerTool(
    "root_shell",
    {
      title: "Run root shell command",
      description:
        "Use this to run an arbitrary /bin/bash -lc command as root on the VM. This is intentionally broad and can destroy the machine.",
      inputSchema: {
        command: z.string().min(1).max(131072).describe("Shell command passed to /bin/bash -lc."),
        cwd: z.string().default("/").describe("Absolute working directory for the command."),
        timeout_ms: z
          .number()
          .int()
          .min(100)
          .max(MAX_TIMEOUT_MS)
          .default(DEFAULT_TIMEOUT_MS),
      },
      outputSchema: {
        exitCode: z.number().nullable(),
        signal: z.string().nullable(),
        stdout: z.string(),
        stderr: z.string(),
        timedOut: z.boolean(),
        truncated: z.boolean(),
        durationMs: z.number(),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        openWorldHint: false,
      },
    },
    async ({ command, cwd = "/", timeout_ms = DEFAULT_TIMEOUT_MS }) => {
      try {
        if (!path.isAbsolute(cwd)) {
          throw new Error("cwd must be an absolute path.");
        }
        const result = await runRootCommand({
          command,
          cwd,
          timeoutMs: timeout_ms,
        });
        const text = [
          `exitCode: ${result.exitCode}`,
          `signal: ${result.signal}`,
          `timedOut: ${result.timedOut}`,
          `durationMs: ${result.durationMs}`,
          "",
          "stdout:",
          result.stdout,
          "",
          "stderr:",
          result.stderr,
          result.truncated ? "\n[output truncated]" : "",
        ].join("\n");
        return {
          content: [{ type: "text", text }],
          structuredContent: result,
          isError: result.exitCode !== 0 || result.timedOut,
        };
      } catch (error) {
        return textResult(error.message, undefined, true);
      }
    }
  );

  server.registerTool(
    "root_job_start",
    {
      title: "Start root background job",
      description:
        "Use this for long installs, downloads, model pulls, builds, or other root shell commands that may outlive one MCP tool call. Starts a detached /bin/bash job and returns a job_id immediately.",
      inputSchema: {
        command: z.string().min(1).max(262144).describe("Shell script body executed by /bin/bash as root."),
        cwd: z.string().default("/").describe("Absolute working directory for the job."),
      },
      outputSchema: {
        jobId: z.string(),
        pid: z.number(),
        pgid: z.number(),
        cwd: z.string(),
        startedAt: z.string(),
        logPath: z.string(),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        openWorldHint: false,
      },
    },
    async ({ command, cwd = "/" }) => {
      try {
        const metadata = await startRootJob({ command, cwd });
        const data = {
          jobId: metadata.jobId,
          pid: metadata.pid,
          pgid: metadata.pgid,
          cwd: metadata.cwd,
          startedAt: metadata.startedAt,
          logPath: metadata.logPath,
        };
        return {
          content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
          structuredContent: data,
        };
      } catch (error) {
        return textResult(error.message, undefined, true);
      }
    }
  );

  server.registerTool(
    "root_job_status",
    {
      title: "Get root background job status",
      description:
        "Use this to check whether a background root job is still running and how many log bytes are available.",
      inputSchema: {
        job_id: z.string().min(1).describe("Job ID returned by root_job_start."),
      },
      outputSchema: {
        jobId: z.string(),
        state: z.string(),
        exitCode: z.number().nullable(),
        signal: z.string().nullable(),
        pid: z.number(),
        pgid: z.number(),
        cwd: z.string(),
        startedAt: z.string(),
        endedAt: z.string().nullable(),
        logSize: z.number(),
      },
      annotations: {
        readOnlyHint: true,
        openWorldHint: false,
      },
    },
    async ({ job_id }) => {
      try {
        const status = await getRootJobStatus(job_id);
        return {
          content: [{ type: "text", text: JSON.stringify(status, null, 2) }],
          structuredContent: status,
        };
      } catch (error) {
        return textResult(error.message, undefined, true);
      }
    }
  );

  server.registerTool(
    "root_job_output",
    {
      title: "Read root background job log",
      description:
        "Use this to read stdout/stderr logs from a background root job. Use nextOffset for follow-up reads.",
      inputSchema: {
        job_id: z.string().min(1).describe("Job ID returned by root_job_start."),
        offset: z.number().int().min(0).default(0).describe("Byte offset to begin reading from."),
        max_bytes: z.number().int().min(1).max(262144).default(65536),
      },
      outputSchema: {
        jobId: z.string(),
        offset: z.number(),
        nextOffset: z.number(),
        logSize: z.number(),
        content: z.string(),
        truncated: z.boolean(),
      },
      annotations: {
        readOnlyHint: true,
        openWorldHint: false,
      },
    },
    async ({ job_id, offset = 0, max_bytes = 65536 }) => {
      try {
        const output = await readRootJobOutput({ jobId: job_id, offset, maxBytes: max_bytes });
        return {
          content: [{ type: "text", text: output.content }],
          structuredContent: output,
        };
      } catch (error) {
        return textResult(error.message, undefined, true);
      }
    }
  );

  server.registerTool(
    "root_job_stop",
    {
      title: "Stop root background job",
      description:
        "Use this to stop a background root job. Sends SIGTERM to the process group, waits one second, then sends SIGKILL if needed.",
      inputSchema: {
        job_id: z.string().min(1).describe("Job ID returned by root_job_start."),
      },
      outputSchema: {
        jobId: z.string(),
        state: z.string(),
        exitCode: z.number().nullable(),
        signal: z.string().nullable(),
        pid: z.number(),
        pgid: z.number(),
        cwd: z.string(),
        startedAt: z.string(),
        endedAt: z.string().nullable(),
        logSize: z.number(),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        openWorldHint: false,
      },
    },
    async ({ job_id }) => {
      try {
        const status = await stopRootJob(job_id);
        return {
          content: [{ type: "text", text: JSON.stringify(status, null, 2) }],
          structuredContent: status,
        };
      } catch (error) {
        return textResult(error.message, undefined, true);
      }
    }
  );

  server.registerTool(
    "root_job_list",
    {
      title: "List root background jobs",
      description: "Use this to list recent background root jobs.",
      inputSchema: {
        limit: z.number().int().min(1).max(100).default(20),
      },
      outputSchema: {
        jobs: z.array(
          z.object({
            jobId: z.string(),
            state: z.string(),
            exitCode: z.number().nullable(),
            signal: z.string().nullable(),
            pid: z.number(),
            pgid: z.number(),
            cwd: z.string(),
            startedAt: z.string(),
            endedAt: z.string().nullable(),
            logSize: z.number(),
          })
        ),
      },
      annotations: {
        readOnlyHint: true,
        openWorldHint: false,
      },
    },
    async ({ limit = 20 }) => {
      try {
        const jobs = await listRootJobs(limit);
        return {
          content: [{ type: "text", text: JSON.stringify({ jobs }, null, 2) }],
          structuredContent: { jobs },
        };
      } catch (error) {
        return textResult(error.message, undefined, true);
      }
    }
  );

  return server;
}

async function handleDynamicClientRegistration(req, res) {
  try {
    const body = await readJsonBody(req);
    const redirectUris = Array.isArray(body.redirect_uris) ? body.redirect_uris : [];
    if (redirectUris.length === 0 || !redirectUris.every((uri) => typeof uri === "string")) {
      return sendJson(res, 400, { error: "invalid_redirect_uri" });
    }

    const authMethod = body.token_endpoint_auth_method ?? "none";
    if (!["none", "client_secret_post", "client_secret_basic"].includes(authMethod)) {
      return sendJson(res, 400, { error: "invalid_client_metadata" });
    }

    const clientId = token("client");
    const clientSecret = authMethod === "none" ? undefined : token("secret");
    authDb.clients[clientId] = {
      client_id: clientId,
      client_secret: clientSecret,
      client_name: body.client_name ?? "ChatGPT MCP client",
      redirect_uris: redirectUris,
      token_endpoint_auth_method: authMethod,
      created_at: Math.floor(Date.now() / 1000),
    };
    await saveAuthDb();

    return sendJson(res, 201, {
      client_id: clientId,
      ...(clientSecret ? { client_secret: clientSecret } : {}),
      client_id_issued_at: authDb.clients[clientId].created_at,
      redirect_uris: redirectUris,
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: authMethod,
    });
  } catch (error) {
    return sendJson(res, 400, { error: "invalid_client_metadata", error_description: error.message });
  }
}

function validateAuthorizeParams(params) {
  const clientId = params.get("client_id");
  const redirectUri = params.get("redirect_uri");
  const responseType = params.get("response_type");
  const codeChallenge = params.get("code_challenge");
  const codeChallengeMethod = params.get("code_challenge_method");
  const client = authDb.clients[clientId];

  if (!client) return { error: "Unknown OAuth client." };
  if (responseType !== "code") return { error: "Only response_type=code is supported." };
  if (!redirectUri || !client.redirect_uris.includes(redirectUri)) {
    return { error: "Invalid redirect_uri." };
  }
  if (!codeChallenge || codeChallengeMethod !== "S256") {
    return { error: "PKCE S256 is required." };
  }
  return { client, clientId, redirectUri, codeChallenge };
}

function authorizeHtml(params, message = "") {
  const preserved = new URLSearchParams(params);
  const messageHtml = message
    ? `<p style="color:#b00020">${escapeHtml(message)}</p>`
    : "";
  return `<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Authorize superbloom MCP</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 38rem; margin: 4rem auto; padding: 0 1rem; line-height: 1.45; }
    input, button { font: inherit; padding: .65rem .75rem; }
    input { width: 100%; box-sizing: border-box; margin: .5rem 0 1rem; }
    button { cursor: pointer; }
    code { background: #f2f2f2; padding: .1rem .25rem; }
  </style>
</head>
<body>
  <h1>Authorize superbloom MCP</h1>
  <p>This grants ChatGPT access to the MCP tools on <code>${escapeHtml(hostname())}</code>, including root shell command execution.</p>
  ${messageHtml}
  <form method="post" action="/oauth/authorize?${preserved.toString()}">
    <label for="password">Admin password</label>
    <input id="password" name="password" type="password" autocomplete="current-password" autofocus required>
    <button type="submit">Authorize</button>
  </form>
</body>
</html>`;
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

async function handleAuthorize(req, res, url) {
  const validation = validateAuthorizeParams(url.searchParams);
  if (validation.error) {
    return sendHtml(res, 400, authorizeHtml(url.searchParams, validation.error));
  }

  if (req.method === "GET") {
    return sendHtml(res, 200, authorizeHtml(url.searchParams));
  }

  if (req.method !== "POST") {
    res.writeHead(405).end("Method Not Allowed");
    return;
  }

  const form = await readFormBody(req);
  if (!ADMIN_PASSWORD || !safeEqualString(form.password ?? "", ADMIN_PASSWORD)) {
    return sendHtml(res, 401, authorizeHtml(url.searchParams, "Invalid password."));
  }

  const code = token("code");
  authDb.codes[code] = {
    client_id: validation.clientId,
    redirect_uri: validation.redirectUri,
    code_challenge: validation.codeChallenge,
    expires_at: Date.now() + CODE_TTL_MS,
  };
  await saveAuthDb();

  const redirectUrl = new URL(validation.redirectUri);
  redirectUrl.searchParams.set("code", code);
  const state = url.searchParams.get("state");
  if (state) redirectUrl.searchParams.set("state", state);
  redirect(res, redirectUrl.toString());
}

function verifyClientForToken(req, form) {
  const basic = parseBasicClientAuth(req);
  const clientId = form.client_id ?? basic.client_id;
  const client = authDb.clients[clientId];
  if (!client) return { error: "invalid_client" };

  if (client.token_endpoint_auth_method === "none") {
    return { client, clientId };
  }

  const suppliedSecret = form.client_secret ?? basic.client_secret;
  if (!suppliedSecret || !safeEqualString(suppliedSecret, client.client_secret ?? "")) {
    return { error: "invalid_client" };
  }
  return { client, clientId };
}

async function issueTokens(res, clientId) {
  const nowSeconds = Math.floor(Date.now() / 1000);
  const accessToken = token("access");
  const refreshToken = token("refresh");
  authDb.accessTokens[accessToken] = {
    client_id: clientId,
    expires_at: Date.now() + ACCESS_TOKEN_TTL_SECONDS * 1000,
  };
  authDb.refreshTokens[refreshToken] = {
    client_id: clientId,
    created_at: nowSeconds,
  };
  await saveAuthDb();
  return sendJson(res, 200, {
    access_token: accessToken,
    token_type: "Bearer",
    expires_in: ACCESS_TOKEN_TTL_SECONDS,
    refresh_token: refreshToken,
    scope: "mcp",
  });
}

async function handleToken(req, res) {
  if (req.method !== "POST") {
    res.writeHead(405).end("Method Not Allowed");
    return;
  }

  try {
    cleanupAuthDb();
    const form = await readFormBody(req);
    const clientValidation = verifyClientForToken(req, form);
    if (clientValidation.error) return sendJson(res, 401, { error: clientValidation.error });

    if (form.grant_type === "authorization_code") {
      const codeRecord = authDb.codes[form.code];
      if (!codeRecord || codeRecord.expires_at <= Date.now()) {
        return sendJson(res, 400, { error: "invalid_grant" });
      }
      if (codeRecord.client_id !== clientValidation.clientId) {
        return sendJson(res, 400, { error: "invalid_grant" });
      }
      if (form.redirect_uri !== codeRecord.redirect_uri) {
        return sendJson(res, 400, { error: "invalid_grant" });
      }
      if (!form.code_verifier || !verifyPkce(form.code_verifier, codeRecord.code_challenge)) {
        return sendJson(res, 400, { error: "invalid_grant" });
      }
      delete authDb.codes[form.code];
      return issueTokens(res, clientValidation.clientId);
    }

    if (form.grant_type === "refresh_token") {
      const refreshRecord = authDb.refreshTokens[form.refresh_token];
      if (!refreshRecord || refreshRecord.client_id !== clientValidation.clientId) {
        return sendJson(res, 400, { error: "invalid_grant" });
      }
      return issueTokens(res, clientValidation.clientId);
    }

    return sendJson(res, 400, { error: "unsupported_grant_type" });
  } catch (error) {
    return sendJson(res, 400, { error: "invalid_request", error_description: error.message });
  }
}

function setCorsHeaders(res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "POST, GET, DELETE, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "authorization, content-type, mcp-session-id");
  res.setHeader("Access-Control-Expose-Headers", "Mcp-Session-Id");
}

await ensureBaseDir();
await loadAuthDb();

const httpServer = createServer(async (req, res) => {
  if (!req.url) {
    res.writeHead(400).end("Missing URL");
    return;
  }

  const url = new URL(req.url, `http://${req.headers.host ?? "localhost"}`);

  if (req.method === "GET" && url.pathname === "/") {
    res.writeHead(200, { "content-type": "text/plain" }).end("superbloom MCP server\n");
    return;
  }

  if (
    req.method === "GET" &&
    (url.pathname === "/.well-known/oauth-protected-resource" ||
      url.pathname === "/.well-known/oauth-protected-resource/mcp")
  ) {
    sendJson(res, 200, protectedResourceMetadata());
    return;
  }

  if (
    req.method === "GET" &&
    (url.pathname === "/.well-known/oauth-authorization-server" ||
      url.pathname === "/.well-known/openid-configuration")
  ) {
    sendJson(res, 200, authServerMetadata());
    return;
  }

  if (url.pathname === "/oauth/register" && req.method === "POST") {
    await handleDynamicClientRegistration(req, res);
    return;
  }

  if (url.pathname === "/oauth/authorize") {
    await handleAuthorize(req, res, url);
    return;
  }

  if (url.pathname === "/oauth/token") {
    await handleToken(req, res);
    return;
  }

  if (req.method === "OPTIONS" && url.pathname === MCP_PATH) {
    setCorsHeaders(res);
    res.writeHead(204).end();
    return;
  }

  const allowedMethods = new Set(["POST", "GET", "DELETE"]);
  if (url.pathname === MCP_PATH && req.method && allowedMethods.has(req.method)) {
    setCorsHeaders(res);
    if (!validateBearerToken(req)) {
      sendUnauthorized(res);
      return;
    }

    const mcpServer = createMcpServer();
    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
      enableJsonResponse: true,
    });

    res.on("close", () => {
      transport.close();
      mcpServer.close();
    });

    try {
      await mcpServer.connect(transport);
      await transport.handleRequest(req, res);
    } catch (error) {
      console.error("Error handling MCP request:", error);
      if (!res.headersSent) {
        res.writeHead(500, { "content-type": "application/json" }).end(
          JSON.stringify({
            jsonrpc: "2.0",
            error: { code: -32603, message: "Internal server error" },
            id: null,
          })
        );
      }
    }
    return;
  }

  res.writeHead(404, { "content-type": "text/plain" }).end("Not Found\n");
});

httpServer.listen(PORT, HOST, () => {
  console.log(`superbloom MCP listening on http://${HOST}:${PORT}${MCP_PATH}`);
  console.log(`workspace: ${BASE_DIR}`);
});

process.on("SIGTERM", () => {
  httpServer.close(() => process.exit(0));
});

process.on("SIGINT", () => {
  httpServer.close(() => process.exit(0));
});
