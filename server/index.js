/**
 * Local entry point: a long-running HTTP server around the shared router.
 *
 * Only the process lifecycle lives here — binding a port, printing the banner,
 * opening a browser. Everything about handling a request is in app.js so the
 * serverless entry point behaves identically.
 */

import http from 'node:http';
import { spawn } from 'node:child_process';

import config from './config.js';
import { handleRequest } from './app.js';

const server = http.createServer(handleRequest);

server.listen(config.port, config.host, () => {
  const shown = config.host === '0.0.0.0' ? 'localhost' : config.host;
  const url = `http://${shown}:${config.port}`;

  const mode = config.localMode
    ? '  Local mode: your own dev servers (localhost, 127.0.0.1, LAN) can be scanned.\n'
    : config.allowPrivateTargets
      ? '  WARNING: bound to a non-loopback address with private targets ENABLED.\n' +
        '           Anyone who can reach this port can scan your internal network.\n'
      : '  Shared mode: private and loopback targets are refused.\n';

  process.stdout.write(
    `\n  Sentinel Scanner  ${url}\n\n` +
      mode +
      '  Scan only systems you own or are explicitly authorized to test.\n\n',
  );

  if (process.env.SENTINEL_OPEN === '1') openBrowser(url);
});

/** Open the default browser, best-effort and never fatal. */
function openBrowser(url) {
  const command =
    process.platform === 'darwin' ? 'open' : process.platform === 'win32' ? 'start' : 'xdg-open';
  try {
    spawn(command, [url], { stdio: 'ignore', detached: true, shell: process.platform === 'win32' })
      .on('error', () => {})
      .unref();
  } catch {
    /* A headless box has no browser to open; the URL is printed above. */
  }
}

export default server;
