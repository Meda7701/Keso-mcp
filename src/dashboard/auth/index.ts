import { CloudflareAccessAuthenticator, loadCloudflareAccessConfig } from "./cloudflare-access.js";
import { ProxyTrustAuthenticator, loadProxyTrustConfig } from "./proxy-trust.js";
import type { DashboardAuthenticator } from "./types.js";

class DenyDashboardAuthenticator implements DashboardAuthenticator {
  public authenticate(): Promise<null> {
    return Promise.resolve(null);
  }
}

/** Sélectionne explicitement le provider ; l'absence de mode refuse tout accès. */
export function loadDashboardAuth(env: NodeJS.ProcessEnv = process.env): DashboardAuthenticator {
  const mode = env.KESO_DASHBOARD_AUTH;
  if (mode === undefined || mode === "deny") {
    return new DenyDashboardAuthenticator();
  }
  if (mode === "proxy-trust") {
    return new ProxyTrustAuthenticator(loadProxyTrustConfig(env));
  }
  if (mode === "cloudflare-access") {
    return new CloudflareAccessAuthenticator(loadCloudflareAccessConfig(env));
  }
  throw new Error("KESO_DASHBOARD_AUTH must be deny, proxy-trust or cloudflare-access");
}

export type { AuthenticatedUser, DashboardAuthenticator } from "./types.js";
