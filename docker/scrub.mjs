const MAX_MESSAGE = 512;
const MAX_INPUT = 2048;
// Anchored at the start of a word so that a long dotted line cannot make the match quadratic.
const SECRET_NAME = String.raw`(?<![\w.-])([\w.-]*(?:token|key|secret|password|passwd|pwd|session[_-]?id|credential|dsn|auth)[\w.-]*)`;
const QUOTED_SECRET = new RegExp(SECRET_NAME + String.raw`(["']\s*[=:]\s*)[\s\S]*`, 'gi');
const PLAIN_SECRET = new RegExp(SECRET_NAME + String.raw`(\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s"'\u0060,;&)}\]]+)`, 'gi');
// "session" alone is an ordinary word (session.js:12, "session: 5 active"): only an assignment or a
// quoted value counts.
const SESSION_SECRET = /(?<![\w.-])([\w.-]*session[\w.-]*)(\s*=\s*|["']?\s*:\s*(?=["']))("[^"]*"|'[^']*'|[^\s"'\u0060,;&)}\]]+)/gi;
const levels = new Set(['debug', 'info', 'notice', 'warn', 'error', 'crit', 'alert', 'emerg']);

export function scrub(text) {
  return String(text).slice(0, MAX_INPUT)
    .replace(/\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])/g, '')
    .replace(/[\x00-\x1f\x7f]+/g, ' ')
    // A password may itself contain / @ or ?, so this runs before the query rule and takes up to the
    // last @ of the token. host:port/path@name is not userinfo.
    .replace(/(\/\/)(?![^/\s:@"'`]*:\d{1,5}(?:[/?#]|[\s"'`]|$))[^/\s:"'`]*:[^\s"'`]*@/g, '$1<redacted>@')
    .replace(/\?[^\s"'`]+/g, '')
    .replace(/\b(?:Bearer|Basic)\s+[^\s"'`]+/gi, '<redacted>')
    .replace(/(\/\/)[^/\s@"'`]+@/g, '$1<redacted>@')
    // These header values have several parts (scheme and token, cookie pairs): drop the rest of the line.
    .replace(/\b(authorization|cookies?)(["']?\s*[=:]\s*)[\s\S]*/gi, '$1$2<redacted>')
    .replace(QUOTED_SECRET, '$1$2<redacted>')
    .replace(PLAIN_SECRET, '$1$2<redacted>')
    .replace(SESSION_SECRET, '$1$2<redacted>')
    .replace(/[^\s@<>"'`()]+@[^\s@<>"'`()]+\.[^\s@<>"'`()]+/g, '<email>')
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, '<ip>')
    .replace(/(?<![\w:])(?=[0-9a-f:]*::|(?:[0-9a-f]{1,4}:){4})[0-9a-f:]{3,39}(?![\w:])/gi, '<ip>')
    .replace(/\+?\d(?:[\d ().-]*\d)?/g, match => (match.replace(/\D/g, '').length >= 6 ? '<digits>' : match))
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, MAX_MESSAGE);
}

export function nginxError(line) {
  const parsed = /^(?:\d{4}\/\d\d\/\d\d \d\d:\d\d:\d\d|nginx:) \[(\w+)\] (.*)$/s.exec(line);
  const level = parsed && levels.has(parsed[1]) ? parsed[1] : 'error';
  const cut = (parsed ? parsed[2] : line).split(/, (?:client|server|request|upstream|host|referrer): /)[0];
  return { level, message: scrub(cut) };
}

export function createLimiter({ limit = 30, windowMs = 60000, report }) {
  let count = 0;
  let suppressed = 0;
  let timer = null;
  function flush() {
    clearTimeout(timer);
    timer = null;
    const dropped = suppressed;
    count = 0;
    suppressed = 0;
    if (dropped > 0) report(dropped);
  }
  return {
    allow() {
      if (!timer) {
        timer = setTimeout(flush, windowMs);
        timer.unref();
      }
      if (count < limit) {
        count += 1;
        return true;
      }
      suppressed += 1;
      return false;
    },
    flush,
  };
}
