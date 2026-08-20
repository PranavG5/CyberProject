/**
 * Small parsers for the HTTP header syntaxes the checks need.
 *
 * These are deliberately lenient. The scanner's job is to describe what a real
 * browser would see, and browsers accept a lot of sloppy header syntax, so
 * being stricter than a browser here would produce false positives.
 */

/** Read a header, collapsing the array form Node uses for repeated headers. */
export function headerValue(headers, name) {
  const value = headers?.[name.toLowerCase()];
  if (value === undefined || value === null) return null;
  return Array.isArray(value) ? value.join(', ') : String(value);
}

/** True when the header is present at all, even if empty. */
export function hasHeader(headers, name) {
  return headers?.[name.toLowerCase()] !== undefined;
}

/**
 * Parse a Content-Security-Policy (or Permissions-Policy style) directive list
 * into a Map of directive name to its list of values.
 */
export function parseDirectives(value) {
  const directives = new Map();
  if (!value) return directives;

  for (const part of String(value).split(';')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const [name, ...values] = trimmed.split(/\s+/);
    const key = name.toLowerCase();
    // A repeated directive is ignored by browsers after the first occurrence.
    if (!directives.has(key)) directives.set(key, values);
  }
  return directives;
}

/**
 * Parse one Set-Cookie header value.
 * @returns {{name: string, value: string, attributes: Map<string,string|true>, raw: string}}
 */
export function parseSetCookie(raw) {
  const segments = String(raw).split(';');
  const [namePart, ...attributeParts] = segments;
  const eq = namePart.indexOf('=');
  const name = (eq === -1 ? namePart : namePart.slice(0, eq)).trim();
  const value = eq === -1 ? '' : namePart.slice(eq + 1).trim();

  const attributes = new Map();
  for (const part of attributeParts) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const idx = trimmed.indexOf('=');
    if (idx === -1) attributes.set(trimmed.toLowerCase(), true);
    else attributes.set(trimmed.slice(0, idx).trim().toLowerCase(), trimmed.slice(idx + 1).trim());
  }

  return { name, value, attributes, raw: String(raw) };
}

/** Parse Cache-Control into a Map of directive to value (or true). */
export function parseCacheControl(value) {
  const result = new Map();
  if (!value) return result;
  for (const part of String(value).split(',')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const idx = trimmed.indexOf('=');
    if (idx === -1) result.set(trimmed.toLowerCase(), true);
    else result.set(trimmed.slice(0, idx).toLowerCase(), trimmed.slice(idx + 1));
  }
  return result;
}

/** Best-effort content-type without parameters. */
export function contentType(headers) {
  const value = headerValue(headers, 'content-type');
  return value ? value.split(';')[0].trim().toLowerCase() : null;
}

/** True when the response body is HTML we can meaningfully inspect. */
export function isHtml(response) {
  const type = contentType(response?.headers);
  if (type) return type === 'text/html' || type === 'application/xhtml+xml';
  return /^\s*<(!doctype\s+html|html)\b/i.test(response?.body || '');
}

/** Extract attribute values for a given tag/attribute pair from an HTML string. */
export function extractAttributes(html, tagName, attribute) {
  const results = [];
  const tagPattern = new RegExp(`<${tagName}\\b[^>]*>`, 'gi');
  const attrPattern = new RegExp(`\\b${attribute}\\s*=\\s*("([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i');

  for (const match of String(html).matchAll(tagPattern)) {
    const tag = match[0];
    const attr = tag.match(attrPattern);
    if (attr) {
      results.push({ tag, value: attr[2] ?? attr[3] ?? attr[4] ?? '' });
    }
  }
  return results;
}
