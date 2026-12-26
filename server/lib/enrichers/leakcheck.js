import { fetchJson } from '../http.js';

/**
 * LeakCheck public API. Free, no key. Returns the names of the breaches an
 * address appears in and the kinds of data exposed, never the data itself.
 */
async function queryLeakCheck(email) {
  try {
    const { status, body } = await fetchJson(`https://leakcheck.io/api/public?check=${encodeURIComponent(email.toLowerCase())}`);
    if (body?.success && body.found > 0) {
      return {
        success: true,
        found: true,
        breachCount: body.found,
        fields: body.fields || [],
        sources: (body.sources || []).map((source) => ({ name: source.name.replace(/\.(com|net|org|io)$/i, ''), date: source.date || 'unknown' }))
      };
    }
    // "Not found" is how LeakCheck reports a clean address. It is an answer, not a failure.
    if (body?.success || body?.error === 'Not found') return { success: true, found: false, breachCount: 0, sources: [] };
    return { success: false, error: body?.error || `LeakCheck answered HTTP ${status}`, found: false, sources: [] };
  } catch (error) {
    return { success: false, error: error.message, found: false, sources: [] };
  }
}

export { queryLeakCheck };
