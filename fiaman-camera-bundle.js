// ============================================================
// FiAman smart camera — SINGLE-FILE Cloudflare Worker bundle.
// Paste this whole file into the Cloudflare dashboard editor
// (Workers & Pages -> Create -> Worker -> Edit code), Deploy.
//
// Generated 2026-12-22 from cloudflare/src/index.js +
// netlify/functions/analyzePhoto.js +
// netlify/functions/shared/ai_token.js, with Node crypto/Buffer
// (2026-12-23: paid-entitlement verification inlined from
// cloudflare/src/entitlement.js; DISABLED until the enable flag
// + FIAMAN_ENTITLEMENT_SECRET are set — see
// docs/server-entitlement-readiness-2026-12-23.md)
// swapped for WebCrypto/atob so NO nodejs_compat flag is needed.
// Regenerate from source instead of editing this file by hand.
//
// Dashboard setup after Deploy (Settings -> Variables and Secrets):
//   Secret  GEMINI_API_KEY           (Google AI Studio key)
//   Secret  FIAMAN_AI_TOKEN_SECRET   (any long random string, 32+ chars)
//   Var     FIAMAN_AI_GLOBAL_DAILY_CAP = 500   (optional)
//   Paid path (leave UNSET until activation): secret
//   FIAMAN_ENTITLEMENT_SECRET (32+ chars) + var
//   FIAMAN_AI_PAID_ENTITLEMENT_ENABLED = true
//   AI binding (Settings -> Bindings -> Workers AI):
//           variable name AI (second-engine fallback, free neurons)
//   KV binding (Settings -> Bindings -> KV namespace):
//           variable name AI_QUOTA -> create namespace fiaman-ai-quota
// Without the secrets/KV every route fails closed (500).
// No secret values are in this file.
// ============================================================
globalThis.process = globalThis.process || { env: {} };

// FiAman smart-camera access tokens (round2 proxy auth).
//
// Short-lived HMAC-SHA256 signed tokens, issued ONLY by a server
// that has already verified entitlement (Plus AI subscription
// receipt, or a company licence that includes AI, or a bounded
// free-trial allowance). The app never holds the signing secret
// and cannot mint tokens; it only forwards the token it was
// issued as `Authorization: Bearer <token>`.
//
// Format: v1.<base64url(JSON payload)>.<base64url(HMAC)>
// Payload: {sub, scope:'smart-camera', tier, exp} — exp is unix
// seconds. Default lifetime 15 minutes: long enough for a photo
// session, short enough that a leaked token dies quickly.
// Secret: env FIAMAN_AI_TOKEN_SECRET (server only, never in app).

const AI_TOKEN_SCOPE = 'smart-camera';
const AI_TOKEN_DEFAULT_TTL_SECONDS = 15 * 60;
const AI_TOKEN_MAX_TTL_SECONDS = 60 * 60;

function b64url(buf) {
  const bytes = typeof buf === 'string'
    ? new TextEncoder().encode(buf)
    : new Uint8Array(buf);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromB64url(text) {
  const b64 = text.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

async function hmacSha256(secret, body) {
  const key = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(
    await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(body)));
}

async function signAiToken({ sub, tier, ttlSeconds }, secret, nowSeconds) {
  if (!secret || typeof secret !== 'string' || secret.length < 16) {
    throw new Error('AI token secret missing or too short');
  }
  if (!sub || typeof sub !== 'string') {
    throw new Error('AI token subject required');
  }
  const now = nowSeconds || Math.floor(Date.now() / 1000);
  const ttl = Math.min(
    Math.max(60, ttlSeconds || AI_TOKEN_DEFAULT_TTL_SECONDS),
    AI_TOKEN_MAX_TTL_SECONDS,
  );
  const payload = {
    sub,
    scope: AI_TOKEN_SCOPE,
    tier: tier || 'plus-ai',
    // Unique per token: without a nonce, two tokens issued in
    // the same second are byte-identical and the Worker's
    // single-use claim would reject the second analysis.
    jti: globalThis.crypto.randomUUID(),
    iat: now,
    exp: now + ttl,
  };
  const body = 'v1.' + b64url(JSON.stringify(payload));
  const sig = await hmacSha256(secret, body);
  return body + '.' + b64url(sig);
}

/// Returns the payload when the token is valid, else null.
/// Every failure (shape, signature, scope, expiry) is null —
/// callers answer one generic 401 and never say which check failed.
async function verifyAiToken(token, secret, nowSeconds) {
  if (!secret || typeof secret !== 'string' || secret.length < 16) {
    return null;
  }
  if (!token || typeof token !== 'string' || token.length > 2048) {
    return null;
  }
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== 'v1') return null;
  const body = parts[0] + '.' + parts[1];
  const expected = await hmacSha256(secret, body);
  let given;
  try {
    given = fromB64url(parts[2]);
  } catch (e) {
    return null;
  }
  if (given.length !== expected.length) return null;
  let diff = 0;
  for (let i = 0; i < given.length; i++) diff |= given[i] ^ expected[i];
  if (diff !== 0) return null;
  let payload;
  try {
    payload = JSON.parse(new TextDecoder().decode(fromB64url(parts[1])));
  } catch (e) {
    return null;
  }
  const now = nowSeconds || Math.floor(Date.now() / 1000);
  if (!payload || typeof payload !== 'object') return null;
  if (payload.scope !== AI_TOKEN_SCOPE) return null;
  if (!payload.sub || typeof payload.sub !== 'string') return null;
  if (!Number.isFinite(payload.exp) || payload.exp <= now) return null;
  // Reject absurdly long-lived tokens even if signed.
  if (payload.exp - now > AI_TOKEN_MAX_TTL_SECONDS + 300) return null;
  return payload;
}


// FiAman smart camera — Netlify Function: analyzePhoto.
//
// The server proxy for the app's automatic hazard recognition
// (see lib/logic/gemini_vision.dart). The Flutter app POSTs a
// site photo (base64 JPEG) + the analysis prompt; this function
// forwards them to the Gemini Flash vision API and returns the
// parsed detections. The Gemini API key lives ONLY in the
// Netlify environment (env var GEMINI_API_KEY) — it is never in
// the app, never in this repo, and never printed in logs.
//
// Wire format (same envelope style as the licence functions):
//   POST {"imageBase64": "...", "mimeType": "image/jpeg",
//         "prompt": "..."}
//     -> 200 {"result": {"detections": [{"typeId", "confidence",
//          "evidence", "actions": [...]}], "model": "gemini-3.5-flash-lite"}}
//     -> error {"error": {"status": "UPPER_SNAKE", "message": "..."}}
// Live URL after deploy:
//   https://<site>.netlify.app/.netlify/functions/analyzePhoto
//
// Notes / honest limits:
//   * AUTH (round2, before the client flag is ever enabled):
//     every POST must carry `Authorization: Bearer <token>` — a
//     short-lived HMAC token (shared/ai_token.js) issued by a
//     server that verified entitlement (Plus AI subscription,
//     AI company licence, or bounded free allowance). Missing /
//     invalid / expired token = 401 before any Gemini call.
//     The signing secret is env FIAMAN_AI_TOKEN_SECRET; without
//     it the endpoint fails closed (500 not configured). The app
//     holds no secret and cannot mint tokens.
//   * CORS is restricted to FIAMAN_ALLOWED_ORIGINS (comma list;
//     default: the FiAman GitHub Pages origin). Native app calls
//     send no Origin and rely on the token, not CORS.
//   * Rate limit is per token subject + IP. The in-memory map is
//     per instance only; set UPSTASH_REDIS_REST_URL/TOKEN for a
//     distributed counter (required before raising limits or
//     enabling the client flag at scale).
//   * The prompt is built server-side (the canonical prompt
//     below) and the client's prompt is ignored: the list of 13
//     hazard types is the server's source of truth, so a modified
//     client cannot make the model report invented types. The app
//     still sends its prompt (built from the same 13 types) for
//     forward compatibility; it is validated for size only.
//   * Detections are SUGGESTIONS. The server never stores them
//     and never creates a report — the app shows them for the user
//     to confirm, and only the confirmed type lands in a report.
//   * Body limits: Netlify caps function payloads at 6 MB; a
//     1600px JPEG at quality 85 is typically 200-600 KB base64,
//     so the 5 MB decoded cap below has ample headroom and still
//     blocks abuse.
//   * NOT deployed yet: Netlify credits are exhausted until the
//     reset on 2026-12-26, and GEMINI_API_KEY is not set. Until
//     the deploy + key exist, the app's provider reports the
//     service unavailable — deploy with:
//       netlify env:set GEMINI_API_KEY <key-from-Google-AI-Studio>
//     then a normal site deploy (see netlify/README.md).

// The app's 13 hazard types (ids + English names) — the SAME list
// as lib/data/photo_hazard_data.dart (photoHazardTypeIds). Keep
// the two in sync: the model may only report an id from this
// list, and the app drops any id it does not know.
const KNOWN_HAZARD_TYPES = [
  { id: 'missingGuardrail', name: 'Missing guardrail', description: 'A raised platform or walkway with no guardrail on the open edge' },
  { id: 'unprotectedEdge', name: 'Unprotected edge', description: 'An opening or roof edge with no cover or barrier to stop a fall' },
  { id: 'chemicalSpill', name: 'Chemical spill', description: 'Chemical spill/leak, damaged or unlabelled chemical container, leak stains, rust/corrosion from leaking pipework, no containment' },
  { id: 'blockedExit', name: 'Blocked emergency exit', description: 'An emergency exit or escape route blocked by stored materials or tools' },
  { id: 'missingPpe', name: 'Missing PPE', description: 'Workers doing a task without the personal protective equipment it requires' },
  { id: 'housekeeping', name: 'Poor housekeeping', description: 'Blocked walkways, scattered materials, tangled hoses/cables/pipes, spills left uncleaned' },
  { id: 'electrical', name: 'Exposed electrical', description: 'An exposed cable, an open panel, or an overloaded power strip' },
  { id: 'workAtHeight', name: 'Work at height, unprotected', description: 'A worker at height with no guardrail or harness' },
  { id: 'scaffolding', name: 'Unsafe scaffolding', description: 'A scaffold without a guardrail or toe board, or without an inspection tag' },
  { id: 'ladder', name: 'Unsafe ladder', description: 'A ladder that is damaged, unsecured, or used the wrong way' },
  { id: 'machineGuard', name: 'Missing machine guard', description: 'A machine running with its moving parts exposed and no guard' },
  { id: 'trench', name: 'Trench without shoring', description: 'A deep trench with no shoring or safe slope, or spoil piled on its edge' },
  { id: 'fireRisk', name: 'Fire risk', description: 'Flammable materials near a heat source, or hot work without a permit' },
];

const GEMINI_MODEL = 'gemini-3.5-flash-lite';
const GEMINI_URL =
  'https://generativelanguage.googleapis.com/v1beta/models/' +
  GEMINI_MODEL +
  ':generateContent';

// Max decoded photo size (bytes) and max request body (chars).
const MAX_IMAGE_BYTES = 5 * 1024 * 1024;
const MAX_BODY_CHARS = 8 * 1024 * 1024;
const MAX_PROMPT_CHARS = 8000;

// Abuse guard: requests per IP per hour, per function instance.
// This is NOT a distributed limit (Netlify runs many instances),
// it only stops one caller hammering a single instance. The real
// cost control is the Gemini billing budget on the Google Cloud
// project.
const MAX_REQUESTS_PER_IP_PER_HOUR = 60;
const _rateLimits = new Map(); // subject+ip -> {count, resetAt}

const DEFAULT_ALLOWED_ORIGINS = ['https://fahdgamil.github.io'];

function allowedOrigins() {
  const raw = process.env.FIAMAN_ALLOWED_ORIGINS || '';
  const list = raw.split(',').map((s) => s.trim()).filter(Boolean);
  return list.length ? list : DEFAULT_ALLOWED_ORIGINS;
}

/// Origin allowed for CORS, or null. No Origin header (native
/// app) returns '' — allowed to proceed, no CORS header needed.
function corsOrigin(event) {
  const headers = event.headers || {};
  const origin = headers.origin || headers.Origin || '';
  if (!origin) return '';
  return allowedOrigins().includes(origin) ? origin : null;
}

const ALLOWED_MIME_TYPES = ['image/jpeg', 'image/png', 'image/webp'];

/// The canonical analysis prompt — same wording as the app's
/// buildVisionPrompt(), built from the 13 types above. Report
/// ONLY what is visibly present; never invent; say when unsure;
/// strict JSON only. Each detection also carries a tight bounding
/// box (0-1000, the model's native box space), a regulation
/// reference only when the model is confident it applies (never a
/// guessed number), and a 0-100 risk score (likelihood x
/// severity). No polygon outline is asked for: the model returns
/// boxes only — the tight outline comes from a future
/// segmentation step (see the TODO in parseGeminiResponse).
function buildVisionPrompt() {
  const lines = KNOWN_HAZARD_TYPES.map(
    (t) => `- ${t.id}: ${t.name} — ${t.description}`,
  );
  return (
    'You are a construction-site safety inspector looking at ONE site photo. ' +
    'Report ONLY hazards that are clearly visible in this photo. ' +
    'Do NOT invent hazards that are not visible. Do NOT guess: if you are ' +
    'unsure about a hazard, still list it but give it a low confidence ' +
    'and say why you are unsure in the evidence text.\n' +
    'ENUMERATE EXHAUSTIVELY — scan systematically: every worker, then ' +
    'the structure, then the ground/area. Report EVERY visible hazard ' +
    'as its OWN separate detection; never merge different hazards or ' +
    'different workers into one detection, and never stop at the main ' +
    'hazard. For EACH worker separately check and report individually: ' +
    'HEAD CHECK FIRST: look at every visible head — a bare head, missing helmet, is missingPpe, one detection per worker, ' +
    'box tight around that worker, evidence naming the worker by ' +
    'position e.g. top-right worker), and work at height without a ' +
    'harness/lanyard (workAtHeight, one per worker). For a scaffold ' +
    'report each defect separately: unsafe scaffolding itself, missing ' +
    'guardrail (missingGuardrail), unprotected edge, missing toe board ' +
    'or inspection tag, and standing on tubes/poles instead of a full ' +
    'platform — each with its own tight box. Also check exits, ' +
    'housekeeping, electrical, ladders, machine guards, trenches, ' +
    'chemicals and fire risks. MANDATORY WET-AREA CHECK: inspect walls, floor, pipes, valves, sink/tank undersides and every container. ' +
    'Any visible leak, drip, wet patch, water/chemical stain, rust or corrosion streak is its OWN chemicalSpill detection (separate from a damaged container). ' +
    'Any tangled, coiled, trailing or trip-hazard hose/cable/pipe is its OWN housekeeping detection. ' +
    'A damaged, leaking or unlabelled chemical container is also its OWN chemicalSpill detection. Do not merge leak + container + hoses into one finding. Aim for completeness over brevity: a ' +
    'photo with many hazards should return many detections.\n' +
    'You may ONLY report hazards from this list (use the id exactly as written):\n' +
    lines.join('\n') +
    '\nFor each hazard, give a tight bounding box around the visible hazard ' +
    'in 0-1000 coordinates (0,0 is the top-left corner, 1000,1000 the ' +
    'bottom-right). If you cannot place a box, omit boundingBox.\n' +
    'Also give outline: 8-24 points {x,y} in 0-1000 tracing the VISIBLE contour of the hazard itself (around the worker body, along the unguarded edge, around the cables), in order, closed shape, tight to the object — never a rectangle. Omit outline only if you cannot trace it.\n' +
    'Also give a riskScore: your judgement of likelihood (0-10) times ' +
    'severity (0-10), as an integer 0-100.\n' +
    'And a regulationRef: the regulation that applies (for example ' +
    'OSHA 1926.502 for fall protection) — ONLY if you are confident it ' +
    'applies; otherwise an empty string. Never guess a regulation number.\n' +
    'Also give a rootCause: the most likely root cause (السبب الجذري) in ' +
    'one short sentence, from what the photo shows and common causes ' +
    'for this hazard — say when you are unsure. And two actions: a ' +
    'correctiveAction (الإجراء التصحيحي — fix this instance now) and a ' +
    'preventiveAction (الإجراء الوقائي — stop this hazard happening ' +
    'again).\n' +
    'Return STRICT JSON only — no markdown, no explanation outside the JSON:\n' +
    '{"detections": [{"typeId": "<one id from the list>", ' +
    '"confidence": <0.0-1.0>, "evidence": "<what you can actually see, in one short sentence>", ' +
    '"actions": ["<one short corrective action>", ...], ' +
    '"boundingBox": {"xMin": <0-1000>, "yMin": <0-1000>, "xMax": <0-1000>, "yMax": <0-1000>}, "outline": [{"x": <0-1000>, "y": <0-1000>}, ...], ' +
    '"regulationRef": "<regulation or empty string>", ' +
    '"riskScore": <0-100>, ' +
    '"rootCause": "<likely root cause, or empty string>", ' +
    '"correctiveAction": "<fix this instance>", ' +
    '"preventiveAction": "<stop it happening again>", ' +
    '"instanceLabel": "<which instance, e.g. worker 2, left background>", ' +
    '"uncertainty": "<why you are unsure, or empty string>", ' +
    '"severity": <0-10>, "likelihood": <0-10>, ' +
    '"exposure": "<low|medium|high>", ' +
    '"controlsObserved": "<none|partial|present>"}], ' +
    '"summary": "<final report summary in Arabic: total hazards, ' +
    'the most dangerous first, and the immediate action>"}\n' +
    'If no hazard from the list is visible, return ' +
    '{"detections": [], "summary": "<Arabic: no visible hazard>"}. ' +
    'Confidence is your own judgement of how clearly the hazard is visible, from 0.0 to 1.0.'
  );
}

/// The region prompt for a hazard the user circled by hand: the
/// model looks ONLY at the marked region and drafts the type and
/// description for what is visible inside it. Same honesty rules
/// and same JSON schema as [buildVisionPrompt]; the region is
/// given as fractions of the image width/height (0,0 top-left).
function buildRegionPrompt(region) {
  const lines = KNOWN_HAZARD_TYPES.map(
    (t) => `- ${t.id}: ${t.name} — ${t.description}`,
  );
  return (
    'You are a construction-site safety inspector. A user circled a ' +
    'region of ONE site photo that they think shows a hazard your ' +
    'full-photo analysis missed. Look ONLY at the marked region: it ' +
    'covers x from ' + region.xMin.toFixed(2) + ' to ' +
    region.xMax.toFixed(2) + ' and y from ' +
    region.yMin.toFixed(2) + ' to ' + region.yMax.toFixed(2) +
    ', as fractions of the image width and height (0,0 is the top-left corner). ' +
    'Draft the hazard type and description for what is visible inside that region. ' +
    'Report ONLY what is clearly visible inside the region. Do NOT ' +
    'invent a hazard: if nothing hazardous is visible there, return ' +
    '{"detections": []}. Do NOT guess a regulation number — leave ' +
    'regulationRef empty unless you are confident it applies.\n' +
    'You may ONLY report hazards from this list (use the id exactly as written):\n' +
    lines.join('\n') +
    '\nReturn STRICT JSON only — no markdown, no explanation outside the JSON, ' +
    'with the same shape as a full-photo answer:\n' +
    '{"detections": [{"typeId": "<one id from the list>", ' +
    '"confidence": <0.0-1.0>, "evidence": "<what you can actually see in the region, in one short sentence>", ' +
    '"actions": ["<one short corrective action>", ...], ' +
    '"boundingBox": {"xMin": <0-1000>, "yMin": <0-1000>, "xMax": <0-1000>, "yMax": <0-1000>}, "outline": [{"x": <0-1000>, "y": <0-1000>}, ...], ' +
    '"regulationRef": "<regulation or empty string>", ' +
    '"riskScore": <0-100>, ' +
    '"rootCause": "<likely root cause, or empty string>", ' +
    '"correctiveAction": "<fix this instance>", ' +
    '"preventiveAction": "<stop it happening again>", ' +
    '"instanceLabel": "<which instance, e.g. worker 2, left background>", ' +
    '"uncertainty": "<why you are unsure, or empty string>", ' +
    '"severity": <0-10>, "likelihood": <0-10>, ' +
    '"exposure": "<low|medium|high>", ' +
    '"controlsObserved": "<none|partial|present>"]}}\n' +
    'riskScore is your judgement of likelihood (0-10) times severity (0-10), as an integer 0-100.'
  );
}

/// Normalizes a set of coordinate values that share one scale.
/// The model is asked for 0-1000, so that is the default scale:
/// a lone value of 1 is 1/1000 across the photo, NOT the far
/// edge. Only when EVERY value in the set is <= 1 is the set
/// read as already-normalized 0-1 fractions. Any invalid value
/// yields null so the caller can drop the whole box/outline.
function normalizedCoords(values) {
  const nums = [];
  for (const value of values) {
    if (typeof value !== 'number' || !Number.isFinite(value)) return null;
    if (value < 0 || value > 1000) return null;
    nums.push(value);
  }
  const fractionScale = nums.every((v) => v <= 1);
  return nums.map((v) => (fractionScale ? v : v / 1000));
}

/// Reads a bounding box from a detection (0-1000, or 0-1 when
/// all four coordinates are fractions). Returns null when the
/// box is missing or invalid.
function parseBox(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const coords = normalizedCoords([raw.xMin, raw.yMin, raw.xMax, raw.yMax]);
  if (coords === null) return null;
  const [xMin, yMin, xMax, yMax] = coords;
  if (!(xMax > xMin && yMax > yMin)) return null;
  return { xMin, yMin, xMax, yMax };
}

/// Reads a polygon outline from a detection: a list of {x, y}
/// points in 0-1000 or 0-1 coordinates. Needs at least 3 valid
/// points; anything less yields an empty list.
///
/// TODO (future segmentation step, e.g. SAM): the model returns
/// boxes only, so `outline` is empty from Gemini today. When a
/// segmenter is wired, run each detection's boundingBox through
/// it HERE and fill `outline` with the tight polygon points
/// (normalized 0-1). The app already renders `outline` when
/// present and falls back to `boundingBox` — no app change is
/// needed. Do NOT invent a segmentation API call until a real
/// segmenter (model + endpoint + licence) is chosen.
function parseOutline(raw) {
  if (!Array.isArray(raw)) return [];
  const flat = [];
  for (const item of raw.slice(0, 32)) {
    if (!item || typeof item !== 'object') continue;
    const usable = (v) =>
      typeof v === 'number' && Number.isFinite(v) && v >= 0 && v <= 1000;
    if (!usable(item.x) || !usable(item.y)) continue;
    flat.push(item.x, item.y);
  }
  // One scale for the whole outline (see normalizedCoords).
  const coords = normalizedCoords(flat);
  if (coords === null) return [];
  const points = [];
  for (let i = 0; i + 1 < coords.length; i += 2) {
    points.push({ x: coords[i], y: coords[i + 1] });
  }
  return points.length >= 3 ? points : [];
}

/// Parses the model's raw reply text into a validated detections
/// list. The model is asked for strict JSON, but replies sometimes
/// arrive wrapped in ```json fences — strip those first. Unknown
/// type ids are dropped, confidences clamped to 0..1, risk scores
/// clamped to 0..100. Anything malformed yields an empty list,
/// never a crash. Returned most-severe first (risk score, then
/// confidence) so the app can show the list as received.
function parseGeminiResponse(text) {
  const parsed = parseGeminiResponseStrict(text);
  return parsed === null ? [] : parsed;
}

/// Strict form: null when the reply is malformed/truncated/blocked
/// (no usable JSON detections list), so the handler can answer 502
/// instead of a false "no hazard found". A genuine empty list
/// stays [].
function parseGeminiReportStrict(text) {
  if (typeof text !== 'string' || text.trim() === '') return null;
  let cleaned = text.trim();
  if (cleaned.startsWith('```')) {
    cleaned = cleaned
      .replace(/^```(?:json)?\s*/i, '')
      .replace(/\s*```$/, '')
      .trim();
  }
  let decoded;
  try {
    decoded = JSON.parse(cleaned);
  } catch (e) {
    // Reasoning models may wrap the JSON in prose/thinking tags:
    // retry on the outermost {...} span before giving up.
    const start = cleaned.indexOf('{');
    const end = cleaned.lastIndexOf('}');
    if (start < 0 || end <= start) return null;
    try {
      decoded = JSON.parse(cleaned.slice(start, end + 1));
    } catch (e2) {
      return null;
    }
  }
  if (!decoded || typeof decoded !== 'object') return null;
  const raw = decoded.detections;
  if (!Array.isArray(raw)) return null;
  const summary = typeof decoded.summary === 'string' ? decoded.summary.trim().slice(0, 1000) : '';
  const known = new Set(KNOWN_HAZARD_TYPES.map((t) => t.id));
  const detections = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object') continue;
    const typeId = typeof item.typeId === 'string' ? item.typeId : '';
    if (!known.has(typeId)) continue;
    let confidence = Number(item.confidence);
    if (!Number.isFinite(confidence)) confidence = 0;
    confidence = Math.min(1, Math.max(0, confidence));
    // Over-long model text is truncated with an ellipsis, never
    // discarded whole: a 301-char corrective action still
    // carries its substance, and '' would silently lose it.
    // Evidence/actions are also count- and length-capped so a
    // runaway reply cannot flood the report.
    const truncated = (value, max) => {
      const trimmed = typeof value === 'string' ? value.trim() : '';
      return trimmed.length <= max
        ? trimmed
        : trimmed.slice(0, max - 1) + '…';
    };
    const evidence = truncated(item.evidence, 500);
    const actions = Array.isArray(item.actions)
      ? item.actions
          .filter((a) => typeof a === 'string' && a.trim() !== '')
          .slice(0, 5)
          .map((a) => truncated(a, 300))
      : [];
    // A regulation reference is the model's suggestion only;
    // over-long values are dropped rather than shown.
    const regulationRef =
      typeof item.regulationRef === 'string'
        ? item.regulationRef.trim()
        : '';
    let riskScore = Number(item.riskScore);
    if (!Number.isFinite(riskScore)) riskScore = 0;
    riskScore = Math.min(100, Math.max(0, Math.round(riskScore)));
    // Root cause / corrective / preventive: the model's own words,
    // capped so an over-long reply cannot flood the report. The
    // corrective action is kept first in `actions` as well, so the
    // app's suggestion helpers prefer it.
    const capped = (key) => truncated(item[key], 300);
    const correctiveAction = capped('correctiveAction');
    // Additive intelligence fields: absent in older replies,
    // read defensively and clamped/allowlisted when present.
    const score10 = (key) => {
      const value = Number(item[key]);
      return Number.isFinite(value)
        ? Math.min(10, Math.max(0, Math.round(value)))
        : 0;
    };
    const allowlisted = (key, allowed) => {
      const value =
        typeof item[key] === 'string' ? item[key].trim().toLowerCase() : '';
      return allowed.includes(value) ? value : '';
    };
    const severity = score10('severity');
    const likelihood = score10('likelihood');
    // riskScore is DEFINED as likelihood x severity in the
    // prompt; when the model judged both, enforce the product
    // so the report's severity band cannot contradict its own
    // severity/likelihood. 0 means "not judged" — keep the
    // model's riskScore then.
    if (severity > 0 && likelihood > 0) {
      riskScore = severity * likelihood;
    }
    detections.push({
      typeId,
      confidence,
      evidence,
      actions: correctiveAction
        ? [correctiveAction, ...actions.filter((a) => a !== correctiveAction)]
        : actions,
      boundingBox: parseBox(item.boundingBox),
      // Empty from Gemini today — see the TODO in parseOutline.
      outline: parseOutline(item.outline),
      regulationRef:
        regulationRef.length <= 120 ? regulationRef : '',
      riskScore,
      rootCause: capped('rootCause'),
      correctiveAction,
      preventiveAction: capped('preventiveAction'),
      instanceLabel: capped('instanceLabel'),
      uncertainty: capped('uncertainty'),
      severity,
      likelihood,
      exposure: allowlisted('exposure', ['low', 'medium', 'high']),
      controlsObserved: allowlisted('controlsObserved', [
        'none',
        'partial',
        'present',
      ]),
    });
  }
  // Non-empty raw list, all entries invalid/unknown: unreadable,
  // never a false 'no hazard found'.
  if (raw.length > 0 && detections.length === 0) return null;
  detections.sort((a, b) => {
    if (b.riskScore !== a.riskScore) return b.riskScore - a.riskScore;
    return b.confidence - a.confidence;
  });
  // Hard cap after sorting (most severe kept): exhaustive
  // enumeration is wanted, but a runaway/duplicated model reply
  // must not flood the review screen or the report register.
  return { detections: detections.slice(0, 60), summary };
}

function parseGeminiResponseStrict(text) {
  const report = parseGeminiReportStrict(text);
  return report === null ? null : report.detections;
}

function jsonResponse(statusCode, obj, origin) {
  const headers = {
    'Content-Type': 'application/json',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Strict-Transport-Security':
      'max-age=31536000; includeSubDomains',
    'Referrer-Policy': 'no-referrer',
    Vary: 'Origin',
  };
  // CORS restricted to allowlisted FiAman web origins (round2).
  if (origin) headers['Access-Control-Allow-Origin'] = origin;
  return { statusCode, headers, body: JSON.stringify(obj) };
}

function errorResponse(statusCode, status, message, origin) {
  return jsonResponse(
    statusCode,
    { error: { status, message } },
    origin,
  );
}

function clientIp(event) {
  const headers = event.headers || {};
  return (
    headers['x-nf-client-connection-ip'] ||
    (headers['x-forwarded-for'] || '').split(',')[0].trim() ||
    'unknown'
  );
}

function rateLimited(key) {
  const now = Date.now();
  const entry = _rateLimits.get(key);
  if (!entry || now >= entry.resetAt) {
    _rateLimits.set(key, { count: 1, resetAt: now + 60 * 60 * 1000 });
    return false;
  }
  entry.count += 1;
  return entry.count > MAX_REQUESTS_PER_IP_PER_HOUR;
}

/// Optional distributed counter (Upstash Redis REST). Returns
/// true when limited, false when not, null when not configured
/// or unreachable (caller then relies on the per-instance map
/// and must not raise limits — see header note).
async function distributedRateLimited(key) {
  const url = process.env.UPSTASH_REDIS_REST_URL;
  const token = process.env.UPSTASH_REDIS_REST_TOKEN;
  if (!url || !token) return null;
  try {
    const bucket = 'fiaman-ai:' + key + ':' +
      Math.floor(Date.now() / (60 * 60 * 1000));
    const res = await fetch(url + '/incr/' + encodeURIComponent(bucket), {
      headers: { Authorization: 'Bearer ' + token },
      signal: AbortSignal.timeout(3000),
    });
    if (!res.ok) return null;
    const data = await res.json();
    const count = Number(data && data.result);
    if (!Number.isFinite(count)) return null;
    if (count === 1) {
      await fetch(
        url + '/expire/' + encodeURIComponent(bucket) + '/3600',
        {
          headers: { Authorization: 'Bearer ' + token },
          signal: AbortSignal.timeout(3000),
        },
      ).catch(() => {});
    }
    return count > MAX_REQUESTS_PER_IP_PER_HOUR;
  } catch (e) {
    return null;
  }
}

/// The decoded bytes must actually be the claimed image type.
/// A token holder could otherwise forward arbitrary base64 with a
/// spoofed mimeType to Gemini; reject before any provider call.
/// Only the file signature is checked (JPEG SOI, PNG magic, WebP
/// RIFF/WEBP) — full decoding stays with the provider.
function imageMatchesMimeType(imageBase64, mimeType) {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(imageBase64)) return false;
  if (imageBase64.length % 4 !== 0) return false;
  let head;
  try {
    head = Uint8Array.from(atob(imageBase64.slice(0, 24)), (c) => c.charCodeAt(0));
  } catch (e) {
    return false;
  }
  if (mimeType === 'image/jpeg') {
    return head.length >= 3 && head[0] === 0xff && head[1] === 0xd8 &&
      head[2] === 0xff;
  }
  if (mimeType === 'image/png') {
    const magic = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
    return head.length >= magic.length &&
      magic.every((b, i) => head[i] === b);
  }
  if (mimeType === 'image/webp') {
    return head.length >= 12 &&
      String.fromCharCode(...head.slice(0, 4)) === 'RIFF' &&
      String.fromCharCode(...head.slice(8, 12)) === 'WEBP';
  }
  return false;
}


// Second engine (Cloudflare Workers AI Qwen vision, injected
// by the Worker via env.AI — no extra API key). Used when
// Gemini fails/unreadable AND as a second opinion when Gemini
// finds few hazards, so the free neuron allowance (~10k/day,
// ~15-20 analyses) is spent where misses are likeliest; when
// it is exhausted the call fails soft and Gemini's result is
// returned unchanged. Returns {report, model} or null.
const FALLBACK_MODEL = '@cf/qwen/qwen3.8-27b';
function engineLog(event) {
  // Structured, content-free diagnostics: never log the photo,
  // prompt, token or any secret. Visible in Worker logs and
  // mirrored (sanitised) in result.diagnostics.
  try { console.log(JSON.stringify({ tag: 'fiaman_camera_engine', ...event })); } catch (e) {}
}
function sanitiseEngineError(e) {
  const raw = String((e && (e.message || e.code || e.name)) || e || 'unknown error');
  return raw.replace(/[A-Za-z0-9_\-]{32,}/g, '[redacted]').slice(0, 240);
}
async function tryFallbackAnalysis(prompt, imageBase64, mimeType, reason) {
  const started = Date.now();
  const diag = { engine: 'qwen', model: FALLBACK_MODEL, attempted: true,
    reason: reason || 'fallback', ok: false, detections: null,
    durationMs: null, error: null };
  const fn = globalThis.__FIAMAN_FALLBACK_ANALYZE__;
  if (typeof fn !== 'function') {
    diag.error = 'AI binding not injected (env.AI missing)';
    diag.durationMs = Date.now() - started;
    engineLog({ ...diag, event: 'qwen_unavailable' });
    return { report: null, model: FALLBACK_MODEL, diagnostics: diag };
  }
  try {
    const text = await fn({ prompt, imageBase64, mimeType, model: FALLBACK_MODEL });
    const report = parseGeminiReportStrict(text);
    diag.durationMs = Date.now() - started;
    if (!report) {
      diag.error = 'Qwen reply unreadable (empty/malformed JSON, length ' +
        (typeof text === 'string' ? text.length : 0) + ')';
      engineLog({ ...diag, event: 'qwen_unreadable' });
      return { report: null, model: FALLBACK_MODEL, diagnostics: diag };
    }
    diag.ok = true;
    diag.detections = report.detections.length;
    engineLog({ ...diag, event: 'qwen_ok' });
    return { report, model: FALLBACK_MODEL, diagnostics: diag };
  } catch (e) {
    diag.durationMs = Date.now() - started;
    diag.error = sanitiseEngineError(e);
    engineLog({ ...diag, event: 'qwen_failed' });
    return { report: null, model: FALLBACK_MODEL, diagnostics: diag };
  }
}

// Second-opinion merge: when Gemini succeeds but finds few
// hazards (<=2, incl. zero — the sink/scaffold misses), Qwen
// re-scans the same photo and only genuinely new detections
// are added. Dedupe: same typeId with overlapping boxes
// (IoU>=0.3), or same typeId with no boxes and near-identical
// evidence. Distinct workers (separate boxes) are kept.
const SECOND_OPINION_MAX_DETECTIONS = 2;
function boxIou(a, b) {
  if (!a || !b) return 0;
  const x = Math.max(0, Math.min(a.xMax, b.xMax) - Math.max(a.xMin, b.xMin));
  const y = Math.max(0, Math.min(a.yMax, b.yMax) - Math.max(a.yMin, b.yMin));
  const inter = x * y;
  const union = (a.xMax-a.xMin)*(a.yMax-a.yMin) + (b.xMax-b.xMin)*(b.yMax-b.yMin) - inter;
  return union > 0 ? inter / union : 0;
}
function evidenceSimilarity(a, b) {
  const norm = (s) => new Set(
    (s || '')
      .toLowerCase()
      .replace(/[^a-z0-9\u0600-\u06FF ]/g, ' ')
      .split(/\s+/)
      .filter((w) => w.length > 2),
  );
  const wa = norm(a);
  const wb = norm(b);
  // Absence of evidence must never merge two findings.
  if (!wa.size || !wb.size) return 0;
  let shared = 0;
  for (const w of wb) if (wa.has(w)) shared += 1;
  const union = wa.size + wb.size - shared;
  return union === 0 ? 0 : shared / union;
}
function isDuplicateDetection(a, b) {
  if (a.typeId !== b.typeId) return false;
  if (a.boundingBox && b.boundingBox) {
    return boxIou(a.boundingBox, b.boundingBox) >= 0.3;
  }
  // No-box pair, or boxed vs unboxed: same instance only when
  // the evidence substantially matches.
  return evidenceSimilarity(a.evidence, b.evidence) >= 0.6;
}
function mergeReports(primary, secondary) {
  // Annotate consensus so the app can show, per finding, whether
  // the second engine agreed, disagreed, or saw it alone. A
  // single-engine finding is retained for human review, never
  // discarded for lacking a second vote.
  const detections = primary.detections.map(d => ({
    ...d, consensus: 'primaryOnly', supportingEngines: ['gemini'],
  }));
  let added = 0;
  for (const det of secondary.detections) {
    const dupIdx = detections.findIndex(d => isDuplicateDetection(d, det));
    if (dupIdx >= 0) {
      const cur = detections[dupIdx];
      const disagrees =
        Math.abs(cur.confidence - det.confidence) >= 0.35 ||
        (cur.riskScore > 0 && det.riskScore > 0 &&
          Math.abs(cur.riskScore - det.riskScore) >= 40) ||
        (cur.severity > 0 && det.severity > 0 &&
          Math.abs(cur.severity - det.severity) >= 4);
      // Keep the stronger copy; agreement boosts confidence
      // cautiously (max +0.08, cap 0.97), disagreement averages.
      const base = (det.riskScore > cur.riskScore ||
          (det.riskScore === cur.riskScore && det.confidence > cur.confidence))
        ? det : cur;
      const confidence = disagrees
        ? (cur.confidence + det.confidence) / 2
        : Math.min(0.97,
            Math.max(cur.confidence, det.confidence) +
            0.08 * Math.min(cur.confidence, det.confidence));
      detections[dupIdx] = {
        ...base,
        confidence,
        instanceLabel: base.instanceLabel || cur.instanceLabel || det.instanceLabel || '',
        uncertainty: [cur.uncertainty, det.uncertainty]
          .filter((v, i, a) => v && a.indexOf(v) === i).join(' '),
        consensus: disagrees ? 'disagreement' : 'agreed',
        supportingEngines: ['gemini', 'qwen'],
      };
    } else {
      detections.push({
        ...det, consensus: 'secondaryOnly', supportingEngines: ['qwen'],
      });
      added += 1;
    }
  }
  detections.sort((a,b) => b.riskScore - a.riskScore || b.confidence - a.confidence);
  const summary = added > 0
    ? (`بعد رأي ثانٍ من محرك آخر: إجمالي المخاطر المرصودة ${detections.length}. ` +
       (secondary.summary || primary.summary || '')).slice(0, 1000)
    : (primary.summary || secondary.summary || '');
  return { report: { detections, summary }, added };
}

function needsSecondOpinion(report) {
  const types = report.detections.map(d => d.typeId);
  if (types.length <= SECOND_OPINION_MAX_DETECTIONS) return true;
  if (types.some(t => ['workAtHeight','scaffolding','ladder','missingPpe'].includes(t))) return true;
  if (report.detections.some(d => d.confidence < 0.7)) return true;
  // Wet-area / utility scenes: Gemini often reports the socket
  // or container but misses the leak stain or tangled hoses.
  const utility = types.some(t => ['electrical','chemicalSpill','housekeeping'].includes(t));
  const wetPair = types.includes('chemicalSpill') && types.includes('housekeeping');
  return utility && !wetPair;
}

/// Validates one analyze request body (JSON shape, image
/// presence/type/size/magic bytes, prompt size, region) without
/// any provider call. Exported so the Cloudflare Worker can run
/// the SAME validation BEFORE claiming the single-use token —
/// a malformed request must not burn the user's quota. Returns
/// {error: {statusCode, status, message}} or the parsed fields.
function validateAnalyzeRequest(rawBody) {
  const fail = (statusCode, message) => ({
    error: { statusCode, status: 'INVALID_ARGUMENT', message },
  });
  if (typeof rawBody !== 'string' || rawBody.length > MAX_BODY_CHARS) {
    return fail(413, 'Request too large');
  }
  let body;
  try {
    body = JSON.parse(rawBody);
  } catch (e) {
    return fail(400, 'Invalid JSON body');
  }
  if (!body || typeof body !== 'object') {
    return fail(400, 'Invalid JSON body');
  }
  const imageBase64 =
    typeof body.imageBase64 === 'string' ? body.imageBase64 : '';
  const mimeType =
    typeof body.mimeType === 'string' ? body.mimeType : 'image/jpeg';
  const clientPrompt =
    typeof body.prompt === 'string' ? body.prompt : '';
  if (!imageBase64) return fail(400, 'imageBase64 is required');
  if (!ALLOWED_MIME_TYPES.includes(mimeType)) {
    return fail(400, 'Unsupported image type');
  }
  if (clientPrompt.length > MAX_PROMPT_CHARS) {
    return fail(413, 'Prompt too long');
  }
  // Base64 inflates by 4/3 — check the decoded size, not the string.
  const decodedBytes = Math.floor((imageBase64.length * 3) / 4);
  if (decodedBytes > MAX_IMAGE_BYTES) return fail(413, 'Image too large');
  if (!imageMatchesMimeType(imageBase64, mimeType)) {
    return fail(400, 'Image data does not match its type');
  }
  // Optional user-marked region (fractions 0..1): when present the
  // model looks ONLY at that region and drafts its hazard.
  let region = null;
  if (body.region !== undefined && body.region !== null) {
    // Client regions are fractions (0..1) only. parseBox also
    // accepts the model's 0-1000 space, which would silently
    // shrink a mis-scaled client region to a corner of the photo.
    const r = body.region;
    const isFraction = (v) =>
      typeof v === 'number' && Number.isFinite(v) && v >= 0 && v <= 1;
    region =
      r && typeof r === 'object' &&
        isFraction(r.xMin) && isFraction(r.yMin) &&
        isFraction(r.xMax) && isFraction(r.yMax)
        ? parseBox(r)
        : null;
    if (region === null) return fail(400, 'Invalid region');
  }
  return { body, imageBase64, mimeType, region };
}

async function handler(event) {
  const origin = corsOrigin(event);
  if (origin === null) {
    return errorResponse(403, 'PERMISSION_DENIED', 'Origin not allowed');
  }
  // CORS preflight: browsers send OPTIONS before the real POST.
  if (event.httpMethod === 'OPTIONS') {
    return {
      statusCode: 204,
      headers: {
        ...(origin
          ? { 'Access-Control-Allow-Origin': origin }
          : {}),
        'Access-Control-Allow-Methods': 'POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, Authorization',
        'Access-Control-Max-Age': '86400',
        Vary: 'Origin',
      },
      body: '',
    };
  }
  if (event.httpMethod !== 'POST') {
    return errorResponse(405, 'INVALID_ARGUMENT', 'POST only', origin);
  }

  // Auth first (round2): fail closed without the token secret,
  // reject missing/invalid/expired tokens before any other work.
  const tokenSecret = process.env.FIAMAN_AI_TOKEN_SECRET;
  if (!tokenSecret) {
    return errorResponse(
      500,
      'INTERNAL',
      'Analysis service is not configured (no auth secret)',
      origin,
    );
  }
  const headers = event.headers || {};
  const auth = headers.authorization || headers.Authorization || '';
  const bearer = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  const claims = await verifyAiToken(bearer, tokenSecret);
  if (!claims) {
    return errorResponse(
      401,
      'UNAUTHENTICATED',
      'A valid smart-camera access token is required',
      origin,
    );
  }

  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey && typeof globalThis.__FIAMAN_FALLBACK_ANALYZE__ !== 'function') {
    return errorResponse(
      500,
      'INTERNAL',
      'Analysis service is not configured (no API key)',
      origin,
    );
  }

  const rateKey = claims.sub + '|' + clientIp(event);
  if (
    rateLimited(rateKey) ||
    (await distributedRateLimited(rateKey)) === true
  ) {
    return errorResponse(
      429,
      'RESOURCE_EXHAUSTED',
      'Too many analysis requests — try again later',
      origin,
    );
  }

  const rawBody = event.isBase64Encoded
    ? new TextDecoder().decode(
        Uint8Array.from(atob(event.body || ''), (c) => c.charCodeAt(0)))
    : event.body || '';
  const validated = validateAnalyzeRequest(rawBody);
  if (validated.error) {
    return errorResponse(
      validated.error.statusCode,
      validated.error.status,
      validated.error.message,
      origin,
    );
  }
  const { body, imageBase64, mimeType, region } = validated;

  const prompt = region ? buildRegionPrompt(region) : buildVisionPrompt();
  let report = null;
  let model = GEMINI_MODEL;
  const diagnostics = {
    gemini: { engine: 'gemini', model: GEMINI_MODEL, attempted: false,
      ok: false, detections: null, attempts: 0, error: null },
    qwen: { engine: 'qwen', model: FALLBACK_MODEL, attempted: false,
      ok: false, detections: null, added: null, reason: null, error: null },
    forcedEngine: null,
  };
  // Qwen-primary test mode: server env FIAMAN_AI_FORCE_ENGINE=qwen
  // (dashboard var, toggle for live tests), or a per-request
  // testEngine:'qwen' ONLY when FIAMAN_AI_ALLOW_QWEN_TEST=1.
  // Never client-controlled by default: Qwen neurons are scarce.
  const forceQwen = process.env.FIAMAN_AI_FORCE_ENGINE === 'qwen' ||
    (process.env.FIAMAN_AI_ALLOW_QWEN_TEST === '1' && body.testEngine === 'qwen');
  if (forceQwen) diagnostics.forcedEngine = 'qwen';
  for (let attempt = 0; !forceQwen && apiKey && report === null && attempt < 2; attempt++) {
   diagnostics.gemini.attempted = true;
   diagnostics.gemini.attempts = attempt + 1;
   if (attempt) await new Promise(r => setTimeout(r, 1500));
   try {
    const geminiResponse = await fetch(GEMINI_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-goog-api-key': apiKey,
      },
      body: JSON.stringify({
        contents: [
          {
            parts: [
              // The server builds the prompt itself — the client's
              // prompt is validated for size only and never used.
              { text: prompt },
              { inlineData: { mimeType: mimeType, data: imageBase64 } },
            ],
          },
        ],
        generationConfig: {
          responseMimeType: 'application/json',
          temperature: 0.2,
          maxOutputTokens: 4096,
        },
      }),
      signal: AbortSignal.timeout(60000),
    });
    if (!geminiResponse.ok) {
      diagnostics.gemini.error = 'HTTP ' + geminiResponse.status;
      engineLog({ engine: 'gemini', event: 'gemini_http_error', status: geminiResponse.status, attempt: attempt + 1 });
    } else {
      const geminiJson = await geminiResponse.json().catch(() => null);
      const parts =
        geminiJson &&
        geminiJson.candidates &&
        geminiJson.candidates[0] &&
        geminiJson.candidates[0].content &&
        geminiJson.candidates[0].content.parts;
      const replyText = Array.isArray(parts)
        ? parts.map((part) => (typeof part.text === 'string' ? part.text : '')).join('')
        : '';
      report = parseGeminiReportStrict(replyText);
      if (report === null) {
        diagnostics.gemini.error = 'unreadable reply';
        engineLog({ engine: 'gemini', event: 'gemini_unreadable', attempt: attempt + 1 });
      } else {
        diagnostics.gemini.ok = true;
        diagnostics.gemini.detections = report.detections.length;
        diagnostics.gemini.error = null;
        engineLog({ engine: 'gemini', event: 'gemini_ok', detections: report.detections.length, attempt: attempt + 1 });
      }
    }
   } catch (e) {
    diagnostics.gemini.error = sanitiseEngineError(e);
    engineLog({ engine: 'gemini', event: 'gemini_failed', error: diagnostics.gemini.error, attempt: attempt + 1 });
   }
  }
  if (forceQwen) {
    const forced = await tryFallbackAnalysis(prompt, imageBase64, mimeType, 'forced_primary_test');
    diagnostics.qwen = { ...forced.diagnostics, added: null };
    if (forced.report) { report = forced.report; model = forced.model; }
  } else if (report === null) {
    // Gemini 502s intermittently: second engine before failing.
    const fallback = await tryFallbackAnalysis(prompt, imageBase64, mimeType, 'gemini_failed');
    diagnostics.qwen = { ...fallback.diagnostics, added: null };
    if (fallback.report) {
      report = fallback.report;
      model = fallback.model;
    }
  } else if (!region && needsSecondOpinion(report)) {
    const found = report.detections.map(d => d.typeId).join(', ') || 'none';
    const secondPrompt = prompt +
      '\nSECOND OPINION: another inspector already reported these hazard types: ' +
      found + '. Re-scan the WHOLE photo independently and exhaustively, ' +
      'especially small/easily-missed items: missing helmets/PPE per worker, ' +
      'damaged or unlabelled chemical containers, LEAKS and rust/corrosion ' +
      'stains on walls/floor/pipes (chemicalSpill, separate detection), ' +
      'TANGLED HOSES/CABLES (housekeeping, separate detection), and ' +
      'housekeeping. Report every visible hazard, ' +
      'including ones already listed, each as its own detection.';
    const second = await tryFallbackAnalysis(secondPrompt, imageBase64, mimeType, 'second_opinion');
    diagnostics.qwen = { ...second.diagnostics, added: 0 };
    if (second.report) {
      const merged = mergeReports(report, second.report);
      report = merged.report;
      diagnostics.qwen.added = merged.added;
      // Model field names every engine that actually ran and
      // answered, even when it added nothing new — otherwise a
      // successful second opinion is invisible live.
      model = model + '+' + second.model;
      engineLog({ engine: 'qwen', event: 'second_opinion_merged',
        added: merged.added, total: report.detections.length });
    }
  }
  if (report === null) {
    // Both engines failed: an honest 502, never a false
    // "no hazard found".
    const err = errorResponse(
      502,
      'UNAVAILABLE',
      'AI service returned an unreadable answer — try again later',
      origin,
    );
    const parsedErr = JSON.parse(err.body);
    parsedErr.error.diagnostics = diagnostics;
    err.body = JSON.stringify(parsedErr);
    return err;
  }
  return jsonResponse(
    200,
    { result: { detections: report.detections, summary: report.summary, model, diagnostics } },
    origin,
  );
}


// --- Inlined from cloudflare/src/entitlement.js (verify-only;
// the minter is never bundled) ---
// FiAman paid AI entitlement tokens — server-side verification
// (readiness only, 2026-12-23; Plus AI / Team are NOT sold and
// this path is disabled until every activation step in
// docs/server-entitlement-readiness-2026-12-23.md is done).
//
// Why a separate entitlement token: the app must never be able
// to grant itself paid analyses. A future purchase-verification
// endpoint (Play Developer API / company-licence server) checks
// the real purchase server-side and only then mints one of these
// short-lived signed tokens (see entitlement_mint.js — the
// Worker itself never mints, it only verifies). The app presents
// the entitlement token to /issueAiToken, which verifies the
// signature here and issues the existing single-use 15-minute
// smart-camera token against the paid tier's monthly quota.
//
// Format mirrors the existing ai_token pattern:
//   ent1.<base64url(JSON payload)>.<base64url(HMAC-SHA256)>
// Payload: {sub, scope:'ai-entitlement', tier, productId, jti,
//           iat, exp} — times are unix seconds.
//   sub       opaque entitlement subject: a hash of the purchase
//             token / licence id, minted server-side. Quota is
//             keyed to sub, never to the install id, so
//             reinstalling cannot reset a paid allowance and one
//             purchase cannot fan out across installs unnoticed.
//   tier      'plus-ai' | 'company-ai' (allowlist below).
//   productId Play product id for plus-ai; internal licence
//             label (or absent) for company-ai.
//   jti       unique id, so a revoked entitlement can be
//             denylisted in KV (`ent-revoked:<jti>`) by the
//             future RTDN / licence-revocation handler.
//
// Secret: FIAMAN_ENTITLEMENT_SECRET (Worker secret, >=32 chars,
// DIFFERENT from FIAMAN_AI_TOKEN_SECRET so leaking one does not
// forge the other). It does not exist yet; without it — or
// without FIAMAN_AI_PAID_ENTITLEMENT_ENABLED === 'true' — every
// paid request fails closed and the free 3/month path is
// untouched.
//
// Pure WebCrypto only (no Node imports) so the same code runs in
// the Worker, in the dashboard bundle, and under `node --test`.

const ENTITLEMENT_SCOPE = 'ai-entitlement';
const ENTITLEMENT_PREFIX = 'ent1';
const ENTITLEMENT_SECRET_MIN_LENGTH = 32;

// An entitlement token is a bearer credential, so its lifetime
// is capped hard even if correctly signed: the minter re-checks
// the purchase and re-mints per app session (<=24h recommended
// in the readiness doc); 7 days is the absolute ceiling so a
// cancelled/refunded subscription cannot ride a stale token.
const ENTITLEMENT_MAX_TTL_SECONDS = 7 * 24 * 60 * 60;

// Paid tiers and their monthly analysis caps. The caps are a
// cost backstop, NOT approved pricing: the numbers below are
// conservative placeholders that Fahd must confirm (and the
// paywall copy must match — see the readiness doc on the
// current "unlimited" wording) before the tier is sold. Each
// cap is overridable by Worker var without a code change.
const PAID_TIERS = {
  'plus-ai': {
    capEnvVar: 'FIAMAN_AI_PLUS_AI_MONTHLY_CAP',
    defaultMonthlyCap: 100,
    // Must match PlusBillingService.plusAiMonthlyProductId.
    productIds: ['fiaman_plus_ai_monthly'],
    productIdRequired: true,
  },
  'company-ai': {
    capEnvVar: 'FIAMAN_AI_COMPANY_AI_MONTHLY_CAP',
    defaultMonthlyCap: 500,
    productIds: [],
    productIdRequired: false,
  },
};

function b64urlEncode(bytes) {
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary)
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

function b64urlDecode(text) {
  const padded = text.replace(/-/g, '+').replace(/_/g, '/');
  const binary = atob(padded + '='.repeat((4 - (padded.length % 4)) % 4));
  return Uint8Array.from(binary, (c) => c.charCodeAt(0));
}

function entitlementSecretOk(secret) {
  return (
    typeof secret === 'string' &&
    secret.length >= ENTITLEMENT_SECRET_MIN_LENGTH
  );
}

/// Paid issuance is live only when BOTH the explicit enable flag
/// and a strong secret are present. Anything else (flag unset,
/// '1', 'yes', short secret) is disabled — fail closed.
function paidEntitlementEnabled(env) {
  return (
    !!env &&
    env.FIAMAN_AI_PAID_ENTITLEMENT_ENABLED === 'true' &&
    entitlementSecretOk(env.FIAMAN_ENTITLEMENT_SECRET)
  );
}

/// Monthly cap for a paid tier from env, or null when the tier
/// is unknown or the configured cap is invalid (issuance then
/// refuses rather than guessing a number).
function paidMonthlyCap(env, tier) {
  const policy = PAID_TIERS[tier];
  if (!policy) return null;
  const raw = env ? env[policy.capEnvVar] : undefined;
  if (raw === undefined || raw === null || raw === '') {
    return policy.defaultMonthlyCap;
  }
  const cap = Number(raw);
  if (!Number.isInteger(cap) || cap <= 0 || cap > 100000) return null;
  return cap;
}

async function hmacKey(secret) {
  return crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify'],
  );
}

/// HMAC-SHA256 signature (base64url) over the token body.
/// Exported for the minter module; the Worker never calls it.
async function entitlementSignature(body, secret) {
  const key = await hmacKey(secret);
  const sig = await crypto.subtle.sign(
    'HMAC',
    key,
    new TextEncoder().encode(body),
  );
  return b64urlEncode(new Uint8Array(sig));
}

function entitlementTokenBody(payload) {
  return (
    ENTITLEMENT_PREFIX +
    '.' +
    b64urlEncode(new TextEncoder().encode(JSON.stringify(payload)))
  );
}

/// Returns the verified claims, or null for ANY failure (shape,
/// signature, scope, tier, product, lifetime). Callers answer
/// one generic 401 and never say which check failed.
async function verifyEntitlementToken(token, secret, nowSeconds) {
  if (!entitlementSecretOk(secret)) return null;
  if (!token || typeof token !== 'string' || token.length > 2048) {
    return null;
  }
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== ENTITLEMENT_PREFIX) return null;
  const body = parts[0] + '.' + parts[1];
  let given;
  try {
    given = b64urlDecode(parts[2]);
  } catch {
    return null;
  }
  if (given.length !== 32) return null; // SHA-256 output size
  const key = await hmacKey(secret);
  const ok = await crypto.subtle.verify(
    'HMAC',
    key,
    given,
    new TextEncoder().encode(body),
  );
  if (!ok) return null;
  let payload;
  try {
    payload = JSON.parse(new TextDecoder().decode(b64urlDecode(parts[1])));
  } catch {
    return null;
  }
  if (!payload || typeof payload !== 'object') return null;
  if (payload.scope !== ENTITLEMENT_SCOPE) return null;
  const policy = PAID_TIERS[payload.tier];
  if (!policy) return null;
  if (
    typeof payload.sub !== 'string' ||
    !/^[A-Za-z0-9_-]{16,128}$/.test(payload.sub)
  ) {
    return null;
  }
  if (
    typeof payload.jti !== 'string' ||
    !/^[A-Za-z0-9_-]{8,80}$/.test(payload.jti)
  ) {
    return null;
  }
  if (policy.productIdRequired && !payload.productId) return null;
  if (
    payload.productId !== undefined &&
    policy.productIds.length > 0 &&
    !policy.productIds.includes(payload.productId)
  ) {
    return null;
  }
  const now = nowSeconds || Math.floor(Date.now() / 1000);
  if (!Number.isFinite(payload.iat) || !Number.isFinite(payload.exp)) {
    return null;
  }
  if (payload.exp <= now) return null; // expired
  if (payload.iat > now + 300) return null; // minted in the future
  if (payload.exp - payload.iat > ENTITLEMENT_MAX_TTL_SECONDS) return null;
  if (payload.exp - payload.iat <= 0) return null;
  return payload;
}

// FiAman smart-camera proxy on Cloudflare Workers (free-plan
// alternative to Netlify, prepared 2026-12-22).
//
// Routes:
//   POST /issueAiToken  {installId} -> {result:{token,expiresIn}}
//   POST /analyzePhoto  Bearer token + photo -> detections
//
// Secrets (Worker secrets, never in repo/app):
//   GEMINI_API_KEY, FIAMAN_AI_TOKEN_SECRET (>=16 chars)
// Binding: AI_QUOTA (Workers KV) — free-quota + token single-use
// + global daily cap. Without KV or secrets every route fails
// closed. The Gemini key never reaches the app.
//
// Scope honesty: Plus AI / Team are NOT sold. Paid issuance is
// readiness only and stays disabled (403) until the enable flag
// + entitlement secret exist and a purchase-verification
// endpoint mints entitlement tokens. Free 3/month unchanged.
const analyzeHandler = handler;

const FREE_PER_MONTH = 3;
// Max rewarded-ads bonus analyses honoured on top of the free
// allowance (see issueToken). Bounds the client-claimed bonus.
const MAX_BONUS_ANALYSES = 6;
const TOKEN_TTL_SECONDS = 15 * 60;
const DEFAULT_GLOBAL_DAILY_CAP = 500;
const ALLOWED_ORIGINS = ['https://fahdgamil.github.io'];

function json(status, obj, origin) {
  const headers = {
    'Content-Type': 'application/json',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    Vary: 'Origin',
  };
  if (origin) headers['Access-Control-Allow-Origin'] = origin;
  return new Response(JSON.stringify(obj), { status, headers });
}

function error(status, code, message, origin) {
  return json(status, { error: { status: code, message } }, origin);
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(text),
  );
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function monthKey(now = new Date()) {
  return `${now.getUTCFullYear()}-${String(now.getUTCMonth() + 1).padStart(2, '0')}`;
}

function dayKey(now = new Date()) {
  return now.toISOString().slice(0, 10);
}

async function issueToken(request, env, origin) {
  if (!env.AI_QUOTA || !env.FIAMAN_AI_TOKEN_SECRET || !env.GEMINI_API_KEY) {
    return error(500, 'INTERNAL', 'Analysis service is not configured', origin);
  }
  let body;
  try {
    body = await request.json();
  } catch {
    return error(400, 'INVALID_ARGUMENT', 'Invalid JSON body', origin);
  }
  const installId = typeof body?.installId === 'string' ? body.installId : '';
  if (!/^[A-Za-z0-9_-]{16,80}$/.test(installId)) {
    return error(400, 'INVALID_ARGUMENT', 'installId is required', origin);
  }
  // Rewarded-ads bonus still unspent, client-claimed: honoured
  // only up to MAX_BONUS_ANALYSES over the free allowance, with
  // the global daily cap bounding total cost (ad-funded, small
  // ceiling; never an owner/paid bypass). See src/index.js.
  let bonusRemainingClaim = 0;
  if (body?.bonusAnalyses !== undefined) {
    if (
      typeof body.bonusAnalyses !== 'number' ||
      !Number.isFinite(body.bonusAnalyses) ||
      body.bonusAnalyses < 0
    ) {
      return error(400, 'INVALID_ARGUMENT', 'Invalid bonusAnalyses', origin);
    }
    bonusRemainingClaim = Math.floor(body.bonusAnalyses);
  }
  let tier = 'free';
  let subject = await sha256Hex(installId);
  let monthlyLimit = FREE_PER_MONTH;
  let quotaKey = `free:${monthKey()}:${subject}`;
  if (body?.entitlementToken !== undefined) {
    if (typeof body.entitlementToken !== 'string' || !body.entitlementToken) {
      return error(400, 'INVALID_ARGUMENT', 'Invalid entitlement token', origin);
    }
    if (!paidEntitlementEnabled(env)) {
      return error(403, 'PERMISSION_DENIED', 'Paid analysis is not available yet', origin);
    }
    const claims = await verifyEntitlementToken(
      body.entitlementToken,
      env.FIAMAN_ENTITLEMENT_SECRET,
    );
    if (!claims) {
      return error(401, 'UNAUTHENTICATED', 'A valid entitlement is required', origin);
    }
    if (await env.AI_QUOTA.get(`ent-revoked:${claims.jti}`)) {
      return error(401, 'UNAUTHENTICATED', 'A valid entitlement is required', origin);
    }
    const paidCap = paidMonthlyCap(env, claims.tier);
    if (paidCap === null) {
      return error(500, 'INTERNAL', 'Analysis service is not configured', origin);
    }
    tier = claims.tier;
    subject = claims.sub;
    monthlyLimit = paidCap;
    quotaKey = `paid:${tier}:${monthKey()}:${subject}`;
  }
  const used = Number((await env.AI_QUOTA.get(quotaKey)) || 0);
  if (tier === 'free' && Number.isFinite(used)) {
    // Claim = bonus still unspent; spent bonus is the part of
    // `used` beyond the free 3. Total capped, so the limit does
    // not shrink as the bonus is used up.
    const bonusTotal = Math.min(
      MAX_BONUS_ANALYSES,
      Math.max(0, used - FREE_PER_MONTH) + bonusRemainingClaim,
    );
    monthlyLimit = FREE_PER_MONTH + bonusTotal;
  }
  if (!Number.isFinite(used) || used >= monthlyLimit) {
    return error(
      429,
      tier === 'free' ? 'FREE_QUOTA_EXHAUSTED' : 'MONTHLY_QUOTA_EXHAUSTED',
      tier === 'free'
        ? 'Free analyses used up this month'
        : 'Monthly analysis allowance used up',
      origin,
    );
  }
  // Global daily cap covers ALL tiers (hard Gemini-cost ceiling).
  // Configured cap 0 = NO issuance (fail closed), never the
  // default; only unset/empty gets the default, invalid -> 0.
  const rawCap = env.FIAMAN_AI_GLOBAL_DAILY_CAP;
  const cap =
    rawCap === undefined || rawCap === null || rawCap === ''
      ? DEFAULT_GLOBAL_DAILY_CAP
      : Number.isFinite(Number(rawCap)) && Number(rawCap) >= 0
        ? Math.floor(Number(rawCap))
        : 0;
  const globalKey = `global:${dayKey()}`;
  const globalUsed = Number((await env.AI_QUOTA.get(globalKey)) || 0);
  if (!Number.isFinite(globalUsed) || globalUsed >= cap) {
    return error(429, 'DAILY_CAPACITY_REACHED', 'Daily analysis capacity reached', origin);
  }
  // Reserve before issuing: a token is single-use (claimed in
  // /analyzePhoto), so reserving here cannot mint extra analyses.
  // KV is eventually consistent; the global cap + Gemini budget
  // alert are the hard cost backstops.
  await env.AI_QUOTA.put(quotaKey, String(used + 1), {
    expirationTtl: 40 * 24 * 60 * 60,
  });
  await env.AI_QUOTA.put(globalKey, String(globalUsed + 1), {
    expirationTtl: 2 * 24 * 60 * 60,
  });
  const token = await signAiToken(
    { sub: subject, tier, ttlSeconds: TOKEN_TTL_SECONDS },
    env.FIAMAN_AI_TOKEN_SECRET,
  );
  // Remember which counters this token reserved so a failed
  // analysis can refund them (best-effort; see refundReservation).
  try {
    await env.AI_QUOTA.put(
      `res:${await sha256Hex(token)}`,
      JSON.stringify({ quotaKey, globalKey }),
      { expirationTtl: TOKEN_TTL_SECONDS + 300 },
    );
  } catch (e) { /* refund falls back to claim reconstruction */ }
  return json(
    200,
    {
      result: {
        token,
        expiresIn: TOKEN_TTL_SECONDS,
        tier,
        remainingThisMonth: monthlyLimit - used - 1,
      },
    },
    origin,
  );
}

/// Best-effort refund of the counters a token reserved at
/// issuance, when the analysis did not succeed (provider 502,
/// rate limit, handler error): the user must not lose a free
/// analysis to a failed attempt. The token itself stays
/// single-use (its used: claim is kept), so a retry needs a
/// fresh token and re-reserves — refunding cannot mint extra
/// analyses. KV is eventually consistent and the decrement is
/// read-modify-write, hence best-effort.
async function refundReservation(env, bearer, claims) {
  try {
    const hash = await sha256Hex(bearer);
    let quotaKey = null;
    let globalKey = null;
    const raw = await env.AI_QUOTA.get(`res:${hash}`);
    if (raw) {
      try {
        const parsed = JSON.parse(raw);
        quotaKey = parsed.quotaKey || null;
        globalKey = parsed.globalKey || null;
      } catch (e) { /* reconstruct below */ }
    }
    if (!quotaKey || !globalKey) {
      const tier = claims.tier || 'free';
      quotaKey =
        tier === 'free'
          ? `free:${monthKey()}:${claims.sub}`
          : `paid:${tier}:${monthKey()}:${claims.sub}`;
      globalKey = `global:${dayKey()}`;
    }
    for (const [key, ttl] of [
      [quotaKey, 40 * 24 * 60 * 60],
      [globalKey, 2 * 24 * 60 * 60],
    ]) {
      const current = Number((await env.AI_QUOTA.get(key)) || 0);
      if (Number.isFinite(current) && current > 0) {
        await env.AI_QUOTA.put(key, String(current - 1), {
          expirationTtl: ttl,
        });
      }
    }
    if (typeof env.AI_QUOTA.delete === 'function') {
      await env.AI_QUOTA.delete(`res:${hash}`);
    }
  } catch (e) { /* best-effort only */ }
}

async function analyze(request, env, origin) {
  if (!env.AI_QUOTA || !env.FIAMAN_AI_TOKEN_SECRET || !env.GEMINI_API_KEY) {
    return error(500, 'INTERNAL', 'Analysis service is not configured', origin);
  }
  const auth = request.headers.get('authorization') || '';
  const bearer = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  if (!bearer) {
    return error(401, 'UNAUTHENTICATED', 'A valid smart-camera access token is required', origin);
  }
  // Verify the signature BEFORE any KV write (no unauthenticated
  // used: entries), then validate body/image BEFORE claiming
  // the token (a malformed request must not burn quota).
  const claims = await verifyAiToken(bearer, env.FIAMAN_AI_TOKEN_SECRET);
  if (!claims) {
    return error(401, 'UNAUTHENTICATED', 'A valid smart-camera access token is required', origin);
  }
  const bodyText = await request.text();
  const validated = validateAnalyzeRequest(bodyText);
  if (validated.error) {
    return error(
      validated.error.statusCode,
      'INVALID_ARGUMENT',
      validated.error.message,
      origin,
    );
  }
  // Single-use claim: one issued token = one analysis attempt
  // that reaches the provider gate. Claimed before the handler
  // so replaying a token cannot spend Gemini quota twice.
  const claimKey = `used:${await sha256Hex(bearer)}`;
  if (await env.AI_QUOTA.get(claimKey)) {
    return error(401, 'UNAUTHENTICATED', 'A valid smart-camera access token is required', origin);
  }
  await env.AI_QUOTA.put(claimKey, '1', { expirationTtl: TOKEN_TTL_SECONDS + 300 });

  // Adapt the proven Netlify handler (server prompt, 13-type
  // allowlist, image magic-byte check, rate limit, honest 502s).
  globalThis.process = globalThis.process || { env: {} };
  Object.assign(globalThis.process.env, {
    GEMINI_API_KEY: env.GEMINI_API_KEY,
    FIAMAN_AI_TOKEN_SECRET: env.FIAMAN_AI_TOKEN_SECRET,
    FIAMAN_ALLOWED_ORIGINS: ALLOWED_ORIGINS.join(','),
    FIAMAN_AI_FORCE_ENGINE: env.FIAMAN_AI_FORCE_ENGINE || '',
    FIAMAN_AI_ALLOW_QWEN_TEST: env.FIAMAN_AI_ALLOW_QWEN_TEST || '',
  });
  // Second engine: Workers AI Qwen vision via the AI binding
  // (existing Cloudflare account, free neuron allowance, no
  // extra key). The handler calls it when Gemini fails or finds few hazards.
  globalThis.__FIAMAN_FALLBACK_ANALYZE__ = env.AI
    ? async ({ prompt, imageBase64, mimeType, model }) => {
        const result = await env.AI.run(model, {
          messages: [
            {
              role: 'user',
              content: [
                { type: 'image_url', image_url: { url: `data:${mimeType};base64,${imageBase64}` } },
                { type: 'text', text: prompt +
                  // Exhaustive-scan reminder for the second engine:
                  // it is called precisely when the primary may
                  // have missed instances, so separate-instance
                  // enumeration is restated last, where it is
                  // least likely to be skimmed past.
                  '\nSECOND-OPINION REMINDER: scan every quadrant, the centre, foreground, background and edges. Enumerate every person and object; check PPE per person, energy sources, guarding, access/egress, housekeeping, leaks/corrosion/labels, lifting, vehicles, fire, electrical, height, confined-space openings and visible environmental cues. Return one separate detection per instance (each worker, object and defect) with its own tight box and instanceLabel — never collapse same-type instances into one finding. Evidence must state only what is visibly there; lower confidence and fill uncertainty when unsure. Include severity, likelihood, exposure and controlsObserved per detection when you can judge them.' +
                  '\nReturn the JSON object only. No thinking, no markdown.' },
              ],
            },
          ],
          max_tokens: 3072,
          temperature: 0.1,
          reasoning_effort: 'low',
        });
        const choice = result && result.choices && result.choices[0];
        const message = choice && choice.message;
        const content = message && message.content;
        // Content-free shape log so a silent empty reply is
        // diagnosable from Worker logs (keys/finish/usage only).
        try { console.log(JSON.stringify({ tag: 'fiaman_camera_engine',
          engine: 'qwen', event: 'qwen_raw_shape',
          keys: result ? Object.keys(result).slice(0, 12) : [],
          finishReason: (choice && (choice.finish_reason || choice.finishReason)) || null,
          contentType: Array.isArray(content) ? 'array' : typeof content,
          contentLength: typeof content === 'string' ? content.length : null,
          hasReasoning: !!(message && message.reasoning_content),
          usage: (result && result.usage) || null })); } catch (e) {}
        if (typeof content === 'string' && content) return content;
        if (Array.isArray(content)) {
          const joined = content.map(p => (p && typeof p.text === 'string') ? p.text : '').join('');
          if (joined) return joined;
        }
        if (message && typeof message.reasoning_content === 'string' &&
            message.reasoning_content.includes('{')) {
          return message.reasoning_content;
        }
        if (result && typeof result.response === 'string') return result.response;
        if (result && result.response && typeof result.response === 'object') {
          return JSON.stringify(result.response);
        }
        return '';
      }
    : null;
  const headers = {};
  request.headers.forEach((value, key) => { headers[key] = value; });
  headers['x-forwarded-for'] =
    request.headers.get('cf-connecting-ip') || headers['x-forwarded-for'] || '';
  let result;
  try {
    result = await analyzeHandler({
      httpMethod: request.method,
      headers,
      body: bodyText,
      isBase64Encoded: false,
    });
  } catch (e) {
    await refundReservation(env, bearer, claims);
    return error(502, 'UNAVAILABLE', 'AI service returned an unreadable answer — try again later', origin);
  }
  if (result.statusCode !== 200) {
    await refundReservation(env, bearer, claims);
  }
  return new Response(result.body, {
    status: result.statusCode,
    headers: result.headers,
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const originHeader = request.headers.get('origin') || '';
    const origin = !originHeader
      ? ''
      : ALLOWED_ORIGINS.includes(originHeader)
        ? originHeader
        : null;
    if (origin === null) {
      return error(403, 'PERMISSION_DENIED', 'Origin not allowed');
    }
    if (request.method === 'OPTIONS') {
      return new Response(null, {
        status: 204,
        headers: {
          ...(origin ? { 'Access-Control-Allow-Origin': origin } : {}),
          'Access-Control-Allow-Methods': 'POST, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type, Authorization',
          'Access-Control-Max-Age': '86400',
          Vary: 'Origin',
        },
      });
    }
    if (request.method !== 'POST') {
      return error(405, 'INVALID_ARGUMENT', 'POST only', origin);
    }
    if (url.pathname === '/issueAiToken') return issueToken(request, env, origin);
    if (url.pathname === '/analyzePhoto') return analyze(request, env, origin);
    return error(404, 'NOT_FOUND', 'Not found', origin);
  },
};
