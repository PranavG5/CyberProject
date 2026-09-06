/** /api/verify/challenge — see server/vercel.js for why routes are explicit files. */

import handler from '../../server/vercel.js';

export const config = { maxDuration: 60 };

export default handler;
