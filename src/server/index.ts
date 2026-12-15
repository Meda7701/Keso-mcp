import type { Server } from "node:http";
import { pathToFileURL } from "node:url";
import { createKesoServer, loadDepsFromEnv, readPort } from "./http.js";

export { createKesoServer, loadDepsFromEnv, readPort } from "./http.js";

export function startServer(): Server {
  const deps = loadDepsFromEnv();
  const port = readPort(process.env.PORT);
  const server = createKesoServer(deps);
  const bindHost = process.env.KESO_BIND_HOST ?? "0.0.0.0";
  server.listen(port, bindHost, () => {
    console.info(`Keso listening on port ${port}`);
  });
  return server;
}

const entrypoint = process.argv[1];
if (entrypoint !== undefined && import.meta.url === pathToFileURL(entrypoint).href) {
  startServer();
}
