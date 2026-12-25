#!/usr/bin/env bun
/**
 * Loopback health probe for the hardened container.
 * Uses PUBLIC_DOH_ORIGIN as Host, forwarded HTTPS/HTTP2 headers, and an
 * impossible 26-character access point. Healthy only on HTTP 404.
 * Does not call the Access-protected admin origin and prints no secrets.
 *
 * node:http is used because the Fetch API treats Host as a forbidden header.
 */

import http from 'node:http';
import { buildHealthcheckUrl, httpsOrigin } from './container-checks.mjs';

function probe(url, host) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(url);
    const req = http.request(
      {
        host: parsed.hostname,
        port: parsed.port,
        path: `${parsed.pathname}${parsed.search}`,
        method: 'GET',
        headers: {
          Host: host,
          'X-Forwarded-Proto': 'https',
          'X-Http-Version': '2',
          Accept: 'application/dns-message',
        },
      },
      (res) => {
        res.resume();
        resolve(res.statusCode || 0);
      }
    );
    req.setTimeout(4000, () => {
      req.destroy(new Error('timeout'));
    });
    req.on('error', reject);
    req.end();
  });
}

async function main() {
  const origin = httpsOrigin(process.env.PUBLIC_DOH_ORIGIN);
  if (!origin) {
    console.error('[dns-worker health] PUBLIC_DOH_ORIGIN is missing or invalid');
    process.exit(1);
  }
  const host = new URL(origin).host;
  const url = buildHealthcheckUrl(Number(process.env.SERVERFULL_HTTP_PORT || '10080'));
  try {
    const status = await probe(url, host);
    if (status !== 404) {
      console.error(`[dns-worker health] expected 404, got ${status}`);
      process.exit(1);
    }
  } catch {
    console.error('[dns-worker health] loopback probe failed');
    process.exit(1);
  }
}

main();
