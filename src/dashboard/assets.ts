import { readFile } from "node:fs/promises";

/**
 * Fichiers statiques du dashboard, servis en local : la CSP `default-src 'self'`
 * interdit toute police ou image distante. Liste fermée, aucun chemin dérivé de
 * la requête.
 */
const ASSETS: Readonly<Record<string, { file: string; contentType: string }>> = {
  "/assets/archivo.woff2": { file: "archivo.woff2", contentType: "font/woff2" },
  "/assets/keso-icon.png": { file: "keso-icon.png", contentType: "image/png" },
  "/assets/keso-logo.png": { file: "keso-logo.png", contentType: "image/png" },
};

export function isDashboardAsset(path: string): boolean {
  return Object.hasOwn(ASSETS, path);
}

export async function readDashboardAsset(path: string): Promise<{ body: Buffer; contentType: string }> {
  const asset = isDashboardAsset(path) ? ASSETS[path] : undefined;
  if (asset === undefined) {
    throw new Error("unknown_asset");
  }
  return {
    body: await readFile(new URL(`../../assets/${asset.file}`, import.meta.url)),
    contentType: asset.contentType,
  };
}
