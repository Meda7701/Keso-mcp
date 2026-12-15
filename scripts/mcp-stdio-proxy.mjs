#!/usr/bin/env node
/**
 * Pont MCP stdio <-> HTTP pour Keso.
 *
 * Lit la config depuis un fichier dotenv (chemin en argument, defaut
 * /etc/keso/mcp-client.env, mode 0600) :
 *   KESO_MCP_URL=https://keso.example.com/mcp
 *   KESO_MCP_TOKEN=kes_...
 *
 * Le token n'est jamais passe sur la ligne de commande : aucun secret dans la
 * commande du serveur stdio, donc pas besoin du vault de secrets Timon.
 *
 * Protocole : newline-delimited JSON-RPC sur stdin/stdout (transport stdio MCP).
 * Chaque requete est relayaee en POST streamable HTTP vers KESO_MCP_URL avec
 * Authorization: Bearer KESO_MCP_TOKEN. Les reponses SSE (text/event-stream)
 * sont parsees ; la reponse JSON-RPC correspondante est ecrite sur stdout.
 */
import { readFileSync } from "node:fs";
import { createInterface } from "node:readline";

const envPath = process.argv[2] ?? "/etc/keso/mcp-client.env";
const env = Object.fromEntries(
  readFileSync(envPath, "utf8")
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#"))
    .map((l) => {
      const i = l.indexOf("=");
      return i > 0 ? [l.slice(0, i).trim(), l.slice(i + 1).trim()] : null;
    })
    .filter(Boolean),
);
const URL_ = env.KESO_MCP_URL;
const TOKEN = env.KESO_MCP_TOKEN;
if (!URL_ || !TOKEN) {
  console.error(`config manquante dans ${envPath}: KESO_MCP_URL et KESO_MCP_TOKEN requis`);
  process.exit(2);
}

/** POST JSON-RPC vers le serveur MCP HTTP ; retourne le JSON-RPC de la reponse (parse SSE ou JSON). */
async function rpc(payload) {
  const res = await fetch(URL_, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      authorization: `Bearer ${TOKEN}`,
    },
    body: JSON.stringify(payload),
  });
  if (res.status === 202) return null; // notification acceptee
  const ct = res.headers.get("content-type") ?? "";
  const text = await res.text();
  if (ct.includes("text/event-stream")) {
    for (const line of text.split("\n")) {
      if (line.startsWith("data: ")) {
        try {
          return JSON.parse(line.slice(6));
        } catch {
          /* ignore */
        }
      }
    }
    return null;
  }
  return JSON.parse(text);
}

const rl = createInterface({ input: process.stdin });
rl.on("line", (line) => {
  const msg = line.trim();
  if (!msg) return;
  let req;
  try {
    req = JSON.parse(msg);
  } catch {
    return;
  }
  void (async () => {
    try {
      const resp = await rpc(req);
      // Les notifications (pas d'id) ne reçoivent pas de reponse.
      if (resp && req.id !== undefined && req.id !== null) {
        process.stdout.write(JSON.stringify(resp) + "\n");
      } else if (req.id !== undefined && req.method === "ping") {
        process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: {} }) + "\n");
      }
    } catch (err) {
      if (req.id !== undefined && req.id !== null) {
        process.stdout.write(
          JSON.stringify({ jsonrpc: "2.0", id: req.id, error: { code: -32603, message: String(err?.message ?? err) } }) + "\n",
        );
      }
    }
  })();
});
