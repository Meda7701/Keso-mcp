#!/usr/bin/env node

const url = process.argv[2];
const timeoutMs = 5_000;

if (!url) {
  console.error("usage: http-healthcheck.mjs <url>");
  process.exit(2);
}

const controller = new AbortController();
const timeout = setTimeout(() => controller.abort(), timeoutMs);

try {
  const response = await fetch(url, {
    signal: controller.signal,
  });
  if (!response.ok) {
    throw new Error(`HTTP ${response.status}`);
  }
  console.log(`Health check passed: ${url} (${response.status})`);
} catch (error) {
  const message = error instanceof Error ? error.message : String(error);
  console.error(`Health check failed: ${url}: ${message}`);
  process.exitCode = 1;
} finally {
  clearTimeout(timeout);
}
