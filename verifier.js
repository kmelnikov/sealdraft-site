/**
 * SealDraft 100% client-side offline SHA-256 provenance receipt verifier.
 * Byte-for-byte parity with `sealdraft-core` (`sealdraft-provenance-v1` + `sealdraft-seal-v1`).
 * Zero external dependencies; runs in modern browsers and Node.js 18+ via WebCrypto.
 */

const SPEC = {
  schemaVersion: 1n,
  maxTargetWords: 500_000n,
  maxTargetMinutes: 480n,
  maxU64: 18_446_744_073_709_551_615n,
  minI64: -9_223_372_036_854_775_808n,
  maxI64: 9_223_372_036_854_775_807n,
  maxJsonDepth: 16,
  outcomes: new Set(["completed", "emergency_exited"]),
  goalModes: new Set(["words", "minutes", "words_and_minutes", "words_or_minutes"]),
  editKinds: new Set(["typed", "pasted", "delete", "checkpoint"]),
  sha256Re: /^[0-9a-f]{64}$/,
  alnumRe: /^[\p{Alphabetic}\p{Number}]$/u,
  encoder: new TextEncoder(),
};

function isCombiningMark(code) {
  return (
    (code >= 0x0300 && code <= 0x036f) ||
    (code >= 0x1ab0 && code <= 0x1aff) ||
    (code >= 0x1dc0 && code <= 0x1dff) ||
    (code >= 0x20d0 && code <= 0x20ff) ||
    (code >= 0xfe20 && code <= 0xfe2f)
  );
}

function isWordChar(ch) {
  return Boolean(ch) && (SPEC.alnumRe.test(ch) || isCombiningMark(ch.codePointAt(0)));
}

function isWordJoiner(ch) {
  return ch === "'" || ch === "\u2019" || ch === "-" || ch === "\u2010";
}

export function countWords(text) {
  const chars = Array.from(String(text));
  let count = 0;
  let inWord = false;
  for (let i = 0; i < chars.length; i += 1) {
    if (isWordChar(chars[i])) {
      count += inWord ? 0 : 1;
      inWord = true;
    } else if (!(inWord && isWordJoiner(chars[i]) && isWordChar(chars[i + 1]))) {
      inWord = false;
    }
  }
  return count;
}

function bytesToHex(buffer) {
  return Array.from(new Uint8Array(buffer), (b) => b.toString(16).padStart(2, "0")).join("");
}

function concatBytes(chunks) {
  const total = chunks.reduce((acc, c) => acc + c.length, 0);
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.length;
  }
  return merged;
}

function u64ToBeBytes(value) {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(value), false);
  return out;
}

async function sha256Bytes(bytes) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("WebCrypto SubtleCrypto API is unavailable.");
  }
  return bytesToHex(await subtle.digest("SHA-256", bytes));
}

export async function sha256Hex(text) {
  return sha256Bytes(SPEC.encoder.encode(String(text)));
}

function encodeParts(parts) {
  const nul = new Uint8Array([0]);
  const chunks = [];
  for (let i = 0; i < parts.length; i += 1) {
    if (i > 0) chunks.push(nul);
    chunks.push(typeof parts[i] === "string" ? SPEC.encoder.encode(parts[i]) : parts[i]);
  }
  return concatBytes(chunks);
}

export async function computeGenesisHash(input) {
  const sessionBytes = SPEC.encoder.encode(input.sessionId);
  return sha256Bytes(encodeParts([
    "sealdraft-provenance-v1",
    concatBytes([u64ToBeBytes(sessionBytes.length), sessionBytes]),
    String(input.startedAtUnixMs),
    input.goalMode,
    String(input.targetWords),
    String(input.targetMinutes),
    String(input.baselineWords),
    input.baselineSha256,
  ]));
}

export async function computeEventHash(input) {
  return sha256Bytes(encodeParts([
    "ev",
    input.prevHash,
    String(input.seq),
    String(input.tMs),
    input.kind,
    String(input.insertedChars),
    String(input.deletedChars),
    String(input.wordCount),
  ]));
}

export async function computeSealHash(input) {
  return sha256Bytes(encodeParts([
    "sealdraft-seal-v1",
    input.finalChainHash,
    input.outcome,
    String(input.finishedAtUnixMs),
    String(input.durationMs),
    String(input.finalWords),
    input.finalDocumentSha256,
  ]));
}

/* --- Strict RFC 8259 JSON parser (duplicate-key rejection + exact u64/f64) --- */

function parseHex4(src, pos) {
  const slice = src.slice(pos, pos + 4);
  if (slice.length !== 4 || !/^[0-9a-fA-F]{4}$/.test(slice)) {
    throw new Error(`Invalid \\uXXXX escape at offset ${pos}.`);
  }
  return Number.parseInt(slice, 16);
}

function decodeNumberToken(raw, isFloat) {
  if (isFloat) {
    const num = Number(raw);
    if (!Number.isFinite(num)) throw new Error(`Non-finite float in JSON: ${raw}`);
    return { type: "float", value: num };
  }
  const big = BigInt(raw);
  if (big >= 0n && big <= SPEC.maxU64) return { type: "uint", value: big };
  if (big >= SPEC.minI64 && big <= SPEC.maxI64) return { type: "int", value: big };
  throw new Error(`JSON integer out of 64-bit range: ${raw}`);
}

class StrictJsonParser {
  constructor(src) {
    this.src = src;
    this.pos = 0;
  }

  skipWs() {
    while (this.pos < this.src.length) {
      const c = this.src.charCodeAt(this.pos);
      if (c === 0x20 || c === 0x0a || c === 0x0d || c === 0x09) this.pos += 1;
      else break;
    }
  }

  expectChar(expected) {
    if (this.src[this.pos] !== expected) {
      throw new Error(`Expected '${expected}' at offset ${this.pos}.`);
    }
    this.pos += 1;
  }

  parseValue(depth) {
    if (depth > SPEC.maxJsonDepth) throw new Error(`JSON nesting depth limit (${SPEC.maxJsonDepth}) exceeded.`);
    this.skipWs();
    const ch = this.src[this.pos];
    if (ch === "{") return this.parseObject(depth + 1);
    if (ch === "[") return this.parseArray(depth + 1);
    if (ch === '"') return { type: "string", value: this.parseString() };
    if (ch === "t") return this.parseLiteral("true", true);
    if (ch === "f") return this.parseLiteral("false", false);
    if (ch === "n") return this.parseLiteral("null", null);
    if (ch === "-" || (ch >= "0" && ch <= "9")) return this.parseNumber();
    throw new Error(`Unexpected token at offset ${this.pos}.`);
  }

  parseLiteral(lit, val) {
    if (!this.src.startsWith(lit, this.pos)) throw new Error(`Invalid JSON literal at offset ${this.pos}.`);
    this.pos += lit.length;
    return { type: val === null ? "null" : "bool", value: val };
  }

  parseObject(depth) {
    this.expectChar("{");
    this.skipWs();
    const map = new Map();
    if (this.src[this.pos] === "}") {
      this.pos += 1;
      return { type: "object", value: map };
    }
    for (;;) {
      this.skipWs();
      const key = this.parseString();
      this.skipWs();
      this.expectChar(":");
      const val = this.parseValue(depth);
      if (map.has(key)) throw new Error(`Duplicate key in JSON object: "${key}".`);
      map.set(key, val);
      this.skipWs();
      if (this.src[this.pos] === ",") { this.pos += 1; continue; }
      if (this.src[this.pos] === "}") { this.pos += 1; return { type: "object", value: map }; }
      throw new Error(`Expected ',' or '}' in JSON object at offset ${this.pos}.`);
    }
  }

  parseArray(depth) {
    this.expectChar("[");
    this.skipWs();
    const items = [];
    if (this.src[this.pos] === "]") {
      this.pos += 1;
      return { type: "array", value: items };
    }
    for (;;) {
      items.push(this.parseValue(depth));
      this.skipWs();
      if (this.src[this.pos] === ",") { this.pos += 1; continue; }
      if (this.src[this.pos] === "]") { this.pos += 1; return { type: "array", value: items }; }
      throw new Error(`Expected ',' or ']' in JSON array at offset ${this.pos}.`);
    }
  }

  parseString() {
    this.expectChar('"');
    let out = "";
    while (this.pos < this.src.length) {
      const code = this.src.charCodeAt(this.pos);
      if (code === 0x22) { this.pos += 1; return out; }
      if (code === 0x5c) { this.pos += 1; out += this.parseEscape(); continue; }
      if (code < 0x20) throw new Error(`Unescaped control character in JSON string at offset ${this.pos}.`);
      out += this.readUtf16Scalar(code);
    }
    throw new Error("Unterminated JSON string.");
  }

  readUtf16Scalar(code) {
    if (code >= 0xd800 && code <= 0xdbff) {
      const low = this.src.charCodeAt(this.pos + 1);
      if (!(low >= 0xdc00 && low <= 0xdfff)) throw new Error(`Unpaired UTF-16 high surrogate at offset ${this.pos}.`);
      const pair = this.src.slice(this.pos, this.pos + 2);
      this.pos += 2;
      return pair;
    }
    if (code >= 0xdc00 && code <= 0xdfff) throw new Error(`Unpaired UTF-16 low surrogate at offset ${this.pos}.`);
    const ch = this.src[this.pos];
    this.pos += 1;
    return ch;
  }

  parseEscape() {
    const ch = this.src[this.pos];
    if (ch === undefined) throw new Error("Truncated JSON escape sequence.");
    this.pos += 1;
    const simple = { '"': '"', "\\": "\\", "/": "/", b: "\b", f: "\f", n: "\n", r: "\r", t: "\t" };
    if (Object.prototype.hasOwnProperty.call(simple, ch)) return simple[ch];
    if (ch === "u") return this.parseUnicodeEscape();
    throw new Error(`Invalid JSON escape sequence: \\${ch}`);
  }

  parseUnicodeEscape() {
    const first = parseHex4(this.src, this.pos);
    this.pos += 4;
    if (first >= 0xd800 && first <= 0xdbff) {
      if (this.src.slice(this.pos, this.pos + 2) !== "\\u") throw new Error("Unpaired UTF-16 high surrogate escape.");
      this.pos += 2;
      const low = parseHex4(this.src, this.pos);
      this.pos += 4;
      if (low < 0xdc00 || low > 0xdfff) throw new Error("Invalid UTF-16 low surrogate escape.");
      return String.fromCodePoint(0x10000 + ((first - 0xd800) << 10) + (low - 0xdc00));
    }
    if (first >= 0xdc00 && first <= 0xdfff) throw new Error("Lone UTF-16 low surrogate escape.");
    return String.fromCodePoint(first);
  }

  consumeDigits() {
    const start = this.pos;
    while (this.pos < this.src.length) {
      const code = this.src.charCodeAt(this.pos);
      if (code >= 0x30 && code <= 0x39) this.pos += 1;
      else break;
    }
    if (this.pos === start) throw new Error(`Missing digits in JSON number at offset ${this.pos}.`);
  }

  parseNumber() {
    const start = this.pos;
    if (this.src[this.pos] === "-") this.pos += 1;
    if (this.src[this.pos] === "0") {
      this.pos += 1;
      if (this.src[this.pos] >= "0" && this.src[this.pos] <= "9") {
        throw new Error(`Leading zero in JSON number at offset ${this.pos}.`);
      }
    } else {
      this.consumeDigits();
    }
    let isFloat = false;
    if (this.src[this.pos] === ".") {
      isFloat = true;
      this.pos += 1;
      this.consumeDigits();
    }
    if (this.src[this.pos] === "e" || this.src[this.pos] === "E") {
      isFloat = true;
      this.pos += 1;
      if (this.src[this.pos] === "+" || this.src[this.pos] === "-") this.pos += 1;
      this.consumeDigits();
    }
    return decodeNumberToken(this.src.slice(start, this.pos), isFloat);
  }
}

export function parseStrictJson(text) {
  if (typeof text !== "string") throw new Error("JSON payload must be a UTF-8 string.");
  const parser = new StrictJsonParser(text);
  parser.skipWs();
  const value = parser.parseValue(0);
  parser.skipWs();
  if (parser.pos !== parser.src.length) {
    throw new Error(`JSON payload has trailing data at offset ${parser.pos}.`);
  }
  return value;
}

/* --- Typed Accessors & Verification Pipeline --- */

function optStr(map, key) {
  const node = map.get(key);
  return node && node.type === "string" ? node.value : null;
}

function optU64(map, key) {
  const node = map.get(key);
  if (node && node.type === "uint") return node.value;
  if (node && node.type === "int" && node.value >= 0n) return node.value;
  return null;
}

function optF64(map, key) {
  const node = map.get(key);
  if (!node) return null;
  if (node.type === "float") return node.value;
  if (node.type === "uint" || node.type === "int") return Number(node.value);
  return null;
}

function reqStr(map, key) {
  const val = optStr(map, key);
  if (val === null) throw new Error(`Missing receipt string field: ${key}`);
  return val;
}

function reqU64(map, key) {
  const val = optU64(map, key);
  if (val === null) throw new Error(`Missing receipt integer field: ${key}`);
  return val;
}

function reqF64(map, key) {
  const val = optF64(map, key);
  if (val === null) throw new Error(`Missing receipt float field: ${key}`);
  return val;
}

function reqArray(map, key) {
  const node = map.get(key);
  if (!node || node.type !== "array") throw new Error(`Missing receipt array field: ${key}`);
  return node.value;
}

function buildGoalConfig(mode, rawWords, rawMinutes) {
  if (!SPEC.goalModes.has(mode)) throw new Error(`Unknown goal mode name: ${mode}`);
  const usesWords = mode !== "minutes";
  const usesMinutes = mode !== "words";
  if (!usesWords && rawWords !== 0n) throw new Error("Unused word target must be zero");
  if (!usesMinutes && rawMinutes !== 0n) throw new Error("Unused minute target must be zero");
  if (usesWords && (rawWords === 0n || rawWords > SPEC.maxTargetWords)) {
    throw new Error(`Target word count out of range: ${rawWords}`);
  }
  if (usesMinutes && (rawMinutes === 0n || rawMinutes > SPEC.maxTargetMinutes)) {
    throw new Error(`Target minutes out of range: ${rawMinutes}`);
  }
  return {
    mode,
    targetWords: usesWords ? rawWords : 0n,
    targetMinutes: usesMinutes ? rawMinutes : 0n,
  };
}

function isGoalSatisfied(goal, addedWords, durationMs) {
  const wordsMet = addedWords >= goal.targetWords;
  const timeMet = durationMs >= goal.targetMinutes * 60_000n;
  if (goal.mode === "words") return wordsMet;
  if (goal.mode === "minutes") return timeMet;
  if (goal.mode === "words_and_minutes") return wordsMet && timeMet;
  return wordsMet || timeMet;
}

function computePasteRatio(typed, pasted) {
  const total = typed + pasted;
  return total === 0n ? 0 : Math.min(1, Math.max(0, Number(pasted) / Number(total)));
}

function computeWpm(addedWords, durationMs) {
  return durationMs === 0n ? 0 : Number(addedWords) / (Number(durationMs) / 60_000);
}

function extractSummary(map) {
  const sessionId = optStr(map, "session_id");
  const outcome = optStr(map, "outcome");
  const goalMode = optStr(map, "goal_mode");
  if (!sessionId || !outcome || !goalMode) return null;
  const toNum = (key) => { const v = optU64(map, key); return v === null ? null : Number(v); };
  return {
    sessionId,
    outcome,
    goalMode,
    targetWords: toNum("target_words"),
    targetMinutes: toNum("target_minutes"),
    baselineWords: toNum("baseline_words"),
    finalWords: toNum("final_words"),
    addedWords: toNum("added_words"),
    durationMs: toNum("duration_ms"),
    wpm: optF64(map, "wpm"),
    typedChars: toNum("typed_chars"),
    pastedChars: toNum("pasted_chars"),
    pasteRatio: optF64(map, "paste_ratio"),
    startedAtUnixMs: toNum("started_at_unix_ms"),
    finishedAtUnixMs: toNum("finished_at_unix_ms"),
    baselineDocumentSha256: optStr(map, "baseline_document_sha256"),
    finalDocumentSha256: optStr(map, "final_document_sha256"),
    genesisHash: optStr(map, "genesis_hash"),
    finalChainHash: optStr(map, "final_chain_hash"),
    sealHash: optStr(map, "seal_hash"),
  };
}

function failReport(detail, ctx) {
  return {
    valid: false,
    eventsChecked: ctx.eventsChecked ?? 0,
    documentHashChecked: ctx.documentHashChecked ?? false,
    documentHashMatched: false,
    documentWordsMatched: false,
    detail,
    checks: ctx.checks,
    summary: ctx.summary ?? null,
  };
}

async function verifyHeaderAndGenesis(map, ctx) {
  const schema = reqU64(map, "schema_version");
  if (schema !== SPEC.schemaVersion) {
    return { error: failReport(`Unsupported schema_version: ${schema}`, ctx) };
  }
  const outcome = reqStr(map, "outcome");
  if (!SPEC.outcomes.has(outcome)) {
    return { error: failReport(`Invalid outcome value: ${outcome}`, ctx) };
  }
  const goal = buildGoalConfig(reqStr(map, "goal_mode"), reqU64(map, "target_words"), reqU64(map, "target_minutes"));
  const baselineSha = reqStr(map, "baseline_document_sha256");
  const finalDocSha = reqStr(map, "final_document_sha256");
  if (!SPEC.sha256Re.test(baselineSha) || !SPEC.sha256Re.test(finalDocSha)) {
    return { error: failReport("Invalid SHA-256 hex digest format in receipt", ctx) };
  }
  const expectedGenesis = await computeGenesisHash({
    sessionId: reqStr(map, "session_id"),
    startedAtUnixMs: reqU64(map, "started_at_unix_ms"),
    goalMode: goal.mode,
    targetWords: goal.targetWords,
    targetMinutes: goal.targetMinutes,
    baselineWords: reqU64(map, "baseline_words"),
    baselineSha256: baselineSha,
  });
  if (reqStr(map, "genesis_hash") !== expectedGenesis) {
    return { error: failReport("Genesis hash mismatch", ctx) };
  }
  ctx.checks.genesisValid = true;
  return { expectedGenesis, goal, outcome, finalDocSha };
}

async function verifySingleEvent(evMap, idx, state) {
  const seq = optU64(evMap, "seq");
  if (seq === null) return { error: `Event ${idx} missing seq` };
  if (seq !== BigInt(idx)) return { error: `Event sequence gap at index ${idx} (got ${seq})` };
  const tMs = optU64(evMap, "t_ms");
  if (tMs === null) return { error: `Event ${idx} missing t_ms` };
  if (idx > 0 && tMs < state.lastTMs) return { error: `Non-monotonic timestamp at event ${idx}` };
  const kind = optStr(evMap, "kind");
  if (kind === null) return { error: `Event ${idx} missing kind` };
  if (!SPEC.editKinds.has(kind)) return { error: `Unknown event kind in receipt: ${kind}` };
  const ins = optU64(evMap, "inserted_chars");
  const del = optU64(evMap, "deleted_chars");
  const wc = optU64(evMap, "word_count");
  const claimedHash = optStr(evMap, "event_hash");
  if (ins === null || del === null || wc === null || claimedHash === null) {
    return { error: `Event ${idx} missing required fields` };
  }
  const expected = await computeEventHash({
    prevHash: state.headHash, seq, tMs, kind, insertedChars: ins, deletedChars: del, wordCount: wc,
  });
  if (claimedHash !== expected) return { error: `Hash mismatch at event ${idx}` };
  return { tMs, kind, ins, wc, hash: expected };
}

function recordReplayedEvent(state, ev) {
  if (state.firstKind === null) {
    state.firstKind = ev.kind;
    state.firstWordCount = ev.wc;
  }
  if (ev.kind === "typed") state.typedSum += ev.ins;
  else if (ev.kind === "pasted") state.pastedSum += ev.ins;
  state.headHash = ev.hash;
  state.lastTMs = ev.tMs;
  state.lastKind = ev.kind;
  state.lastWordCount = ev.wc;
  state.checked += 1;
}

async function replayEvents(expectedGenesis, events) {
  const state = {
    checked: 0, headHash: expectedGenesis, typedSum: 0n, pastedSum: 0n,
    lastTMs: 0n, firstKind: null, firstWordCount: null, lastKind: null, lastWordCount: null,
  };
  for (let idx = 0; idx < events.length; idx += 1) {
    if (!events[idx] || events[idx].type !== "object") return { error: `Event ${idx} is not an object` };
    const ev = await verifySingleEvent(events[idx].value, idx, state);
    if (ev.error) return { error: ev.error };
    recordReplayedEvent(state, ev);
  }
  return { totals: state };
}

function roundHalfEven(value, places) {
  const scale = 10 ** places;
  const scaled = value * scale;
  const floor = Math.floor(scaled);
  const diff = scaled - floor;
  if (Math.abs(diff - 0.5) <= 1e-12) {
    return (floor % 2 === 0 ? floor : floor + 1) / scale;
  }
  return Math.round(scaled) / scale;
}

function matchesMetric(claim, expected, places) {
  if (!Number.isFinite(claim) || claim < 0) return false;
  const eps = (0.5 + 1e-9) / 10 ** places;
  return Math.abs(claim - expected) <= eps || claim === roundHalfEven(expected, places);
}

function verifyChainAndCounts(map, totals, checks) {
  if (totals.headHash !== reqStr(map, "final_chain_hash")) return "Final chain hash mismatch";
  if (totals.firstKind !== "checkpoint" || totals.lastKind !== "checkpoint") {
    return "Event chain must open and close with checkpoint events";
  }
  checks.chainValid = true;
  if (totals.typedSum !== reqU64(map, "typed_chars") || totals.pastedSum !== reqU64(map, "pasted_chars")) {
    return "Typed or pasted character totals mismatch event chain";
  }
  const ratio = reqF64(map, "paste_ratio");
  if (ratio < 0 || ratio > 1) return "Paste ratio outside range";
  if (!matchesMetric(ratio, computePasteRatio(totals.typedSum, totals.pastedSum), 4)) {
    return "Paste ratio mismatch";
  }
  return null;
}

async function verifyMaterialAndSeal(map, header, totals, checks) {
  const started = reqU64(map, "started_at_unix_ms");
  const finished = reqU64(map, "finished_at_unix_ms");
  const durationMs = reqU64(map, "duration_ms");
  if (finished < started || durationMs !== totals.lastTMs) {
    return "Receipt timestamps or duration disagree with final checkpoint";
  }
  const baseWords = reqU64(map, "baseline_words");
  const finalWords = reqU64(map, "final_words");
  const addedWords = reqU64(map, "added_words");
  if (totals.firstWordCount !== baseWords || totals.lastWordCount !== finalWords) {
    return "Baseline or final word count disagrees with event checkpoints";
  }
  if (addedWords !== (finalWords > baseWords ? finalWords - baseWords : 0n)) {
    return "Added words claim disagrees with baseline and final words";
  }
  if (!matchesMetric(reqF64(map, "wpm"), computeWpm(addedWords, durationMs), 2)) {
    return "WPM claim disagrees with added words and duration";
  }
  if (header.outcome === "completed" && !isGoalSatisfied(header.goal, addedWords, durationMs)) {
    return "Completed outcome contradicts declared goal target";
  }
  checks.totalsValid = true;
  const expectedSeal = await computeSealHash({
    finalChainHash: totals.headHash,
    outcome: header.outcome,
    finishedAtUnixMs: finished,
    durationMs,
    finalWords,
    finalDocumentSha256: header.finalDocSha,
  });
  if (reqStr(map, "seal_hash") !== expectedSeal) return "Terminal seal hash mismatch";
  checks.sealValid = true;
  return null;
}

function formatBindingDetail(checked, hashMatched, wordsMatched) {
  if (hashMatched && wordsMatched) {
    return `Valid receipt (${checked} events); document SHA-256 and word count match.`;
  }
  return hashMatched
    ? "Document word count does not match receipt final_words"
    : "Document SHA-256 does not match receipt final_document_sha256";
}

async function verifyDocumentBinding(binding) {
  if (binding.optionalDocText === null || binding.optionalDocText === undefined) {
    return {
      valid: true,
      eventsChecked: binding.checked,
      documentHashChecked: false,
      documentHashMatched: false,
      documentWordsMatched: true,
      detail: `Valid receipt hash chain and seal (${binding.checked} events).`,
      checks: binding.ctx.checks,
      summary: binding.ctx.summary,
    };
  }
  const hashMatched = (await sha256Hex(binding.optionalDocText)) === binding.finalDocSha;
  const wordsMatched = BigInt(countWords(binding.optionalDocText)) === binding.finalWords;
  binding.ctx.checks.documentHashValid = hashMatched;
  binding.ctx.checks.documentWordsValid = wordsMatched;
  return {
    valid: hashMatched && wordsMatched,
    eventsChecked: binding.checked,
    documentHashChecked: true,
    documentHashMatched: hashMatched,
    documentWordsMatched: wordsMatched,
    detail: formatBindingDetail(binding.checked, hashMatched, wordsMatched),
    checks: binding.ctx.checks,
    summary: binding.ctx.summary,
  };
}

async function verifyParsedReceipt(map, optionalDocText, ctx) {
  const header = await verifyHeaderAndGenesis(map, ctx);
  if (header.error) return header.error;
  const events = reqArray(map, "events");
  if (events.length < 2) {
    return failReport("Receipt must contain opening and closing checkpoint events", ctx);
  }
  const replay = await replayEvents(header.expectedGenesis, events);
  if (replay.error) return failReport(replay.error, ctx);
  ctx.eventsChecked = replay.totals.checked;
  const countErr = verifyChainAndCounts(map, replay.totals, ctx.checks);
  if (countErr) return failReport(countErr, ctx);
  const sealErr = await verifyMaterialAndSeal(map, header, replay.totals, ctx.checks);
  if (sealErr) return failReport(sealErr, ctx);
  return verifyDocumentBinding({
    checked: replay.totals.checked,
    finalDocSha: header.finalDocSha,
    finalWords: reqU64(map, "final_words"),
    optionalDocText,
    ctx,
  });
}

export async function verifyReceipt(receiptJsonText, optionalDocText = null) {
  const ctx = {
    eventsChecked: 0,
    documentHashChecked: false,
    summary: null,
    checks: {
      jsonValid: false, genesisValid: false, chainValid: false,
      totalsValid: false, sealValid: false, documentHashValid: null, documentWordsValid: null,
    },
  };
  try {
    const root = parseStrictJson(receiptJsonText);
    ctx.checks.jsonValid = true;
    if (root.type !== "object") return failReport("Receipt root must be a JSON object", ctx);
    ctx.summary = extractSummary(root.value);
    return await verifyParsedReceipt(root.value, optionalDocText, ctx);
  } catch (err) {
    return failReport(err instanceof Error ? err.message : "Invalid receipt JSON.", ctx);
  }
}
