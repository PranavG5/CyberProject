/**
 * Vercel serverless entry point.
 *
 * A catch-all so every /api/* route reaches the same router the local server
 * uses. Vercel hands a Node function the same (IncomingMessage, ServerResponse)
 * pair that http.createServer does, so there is no adapter here and no second
 * copy of the routing to keep in step.
 *
 * Static files are not served from this function: public/ is published to
 * Vercel's CDN and never reaches Node.
 */

import { handleRequest } from '../server/app.js';

export const config = {
  // Generous ceiling. The scan's own budget (see server/config.js) is set well
  // below this so a slow target ends in a partial report rather than a 504.
  maxDuration: 60,
};

export default async function handler(req, res) {
  return handleRequest(req, res);
}
