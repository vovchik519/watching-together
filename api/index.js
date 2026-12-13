// Единственная точка входа бэкенда: POST /api { action, ... }
import { createHash, randomBytes, randomInt } from 'node:crypto';

const ALPHABET = 'abcdefghjkmnpqrstuvwxyz23456789';
const STATUS = { bad_request: 400, unauthorized: 401, forbidden: 500, bad_code: 404, room_full: 409, rate_limited: 429 };
const MAX_BODY = 8 * 1024;

const sha256 = text => createHash('sha256').update(text).digest('hex');
const newCode = () => Array.from({ length: 8 }, () => ALPHABET[randomInt(ALPHABET.length)]).join('');
const reply = (status, data) => Response.json(data, { status, headers: { 'Cache-Control': 'no-store' } });
const fail = error => reply(STATUS[error] || 500, { error });

const num = v => (Number.isFinite(v) && v >= 0 && v < 1e7 ? v : 0);
const str = (v, max) => (typeof v === 'string' ? v.slice(0, max) : '');

// в базу попадают только известные поля с проверенными типами
function cleanState(s) {
  return {
    tab: num(s?.tab), page: str(s?.page, 500), time: num(s?.time), duration: num(s?.duration),
    rate: Math.min(num(s?.rate), 16), age: Math.min(num(s?.age), 5000),
    paused: !!s?.paused, moving: !!s?.moving, ad: !!s?.ad, ready: !!s?.ready
  };
}
function cleanEvent(e) {
  if (!['play', 'pause', 'seek'].includes(e?.action)) return null;
  return { action: e.action, tab: num(e.tab), page: str(e.page, 500), time: num(e.time), duration: num(e.duration) };
}

export async function handle(request, env = process.env) {
  if (request.method === 'GET') return reply(200, { ok: true, service: 'filmsync' });
  if (request.method !== 'POST') return reply(405, { error: 'method_not_allowed' });
  // обычный сайт не сможет отправить такой запрос из браузера посетителя: CORS не разрешён
  if (!request.headers.get('content-type')?.startsWith('application/json')) return fail('bad_request');

  let body;
  try {
    const text = await request.text();
    if (text.length > MAX_BODY) return fail('bad_request');
    body = JSON.parse(text);
  } catch {
    return fail('bad_request');
  }

  const action = body?.action;
  const ip = request.headers.get('x-real-ip') ||
    request.headers.get('x-forwarded-for')?.split(',')[0].trim() || 'unknown';
  const data = {};
  const out = {};

  if (action === 'create' || action === 'join') {
    data.name = str(body.name, 32).trim() || 'Гость';
    out.token = randomBytes(32).toString('hex');
    data.token_hash = sha256(out.token);
  } else if (['invite', 'leave', 'sync'].includes(action)) {
    const token = request.headers.get('authorization')?.replace(/^Bearer /, '') || '';
    if (!/^[0-9a-f]{64}$/.test(token)) return fail('unauthorized');
    data.token_hash = sha256(token);
  } else {
    return fail('bad_request');
  }

  if (action === 'create' || action === 'invite') {
    out.code = newCode();
    data.code_hash = sha256(out.code);
  } else if (action === 'join') {
    const code = str(body.code, 32).trim().toLowerCase();
    if (code.length !== 8) return fail('bad_code');
    data.code_hash = sha256(code);
  } else if (action === 'sync') {
    data.states = (Array.isArray(body.states) ? body.states : []).slice(0, 5).map(cleanState);
    data.events = (Array.isArray(body.events) ? body.events : []).slice(0, 5).map(cleanEvent).filter(Boolean);
    data.after = Number.isSafeInteger(body.after) ? body.after : null;
  }

  let result;
  try {
    const response = await fetch(`${env.SUPABASE_URL}/rest/v1/rpc/fs_api`, {
      method: 'POST',
      headers: { apikey: env.SUPABASE_KEY, 'Content-Type': 'application/json' },
      body: JSON.stringify({ p_secret: env.API_SECRET, p_action: action, p_ip: sha256(env.API_SECRET + ip), p_data: data }),
      signal: AbortSignal.timeout(8000)
    });
    if (!response.ok) throw new Error(`database ${response.status}`);
    result = await response.json();
  } catch (error) {
    console.error(error.message);
    return reply(502, { error: 'unavailable' });
  }
  if (result.error) return fail(result.error);
  return reply(200, { ...result, ...out });
}

export default { fetch: request => handle(request) };
