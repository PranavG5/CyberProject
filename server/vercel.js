/**
 * Serverless adapter.
 *
 * Vercel hands a Node function the same (IncomingMessage, ServerResponse) pair
 * that http.createServer does, so this is a thin re-export of the router with
 * no translation layer.
 *
 * Each route under api/ imports this. They exist as separate files on purpose:
 * a single `api/[...path].js` catch-all silently matched only one path segment,
 * so every nested route returned Vercel's own 404 without the function ever
 * running — invisible in the logs, because nothing of ours was invoked.
 */

import { handleRequest } from './app.js';

export default async function serverlessHandler(req, res) {
  return handleRequest(req, res);
}
