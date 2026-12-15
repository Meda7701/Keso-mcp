/** Interface statique du dashboard, volontairement sans dépendance front-end. */
import { dashboardHtml } from "./markup.js";

export { DASHBOARD_SECTIONS, dashboardHtml, type DashboardSectionId } from "./markup.js";
export { dashboardStyles } from "./styles.js";
export { dashboardScript } from "./dashboard-script.js";
export { configScript } from "./config-script.js";

/** `/config` reste servi : même coquille, le routeur y ouvre la section Sécurité. */
export const configHtml = dashboardHtml;
