import type { IncomingMessage } from "node:http";

/** Identité validée par le provider d'authentification du dashboard. */
export interface AuthenticatedUser {
  name: string;
  email?: string;
  provider: string;
  roles?: readonly string[];
  scopes?: readonly string[];
}

/** Contrat commun à tous les modes d'authentification du dashboard. */
export interface DashboardAuthenticator {
  authenticate(request: IncomingMessage): Promise<AuthenticatedUser | null>;
}
