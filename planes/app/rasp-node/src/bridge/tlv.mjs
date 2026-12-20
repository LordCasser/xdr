/**
 * Zero-JSON compact binary TLV request frame builder (`"XDRB"` v1) and fixed 64-byte
 * `VerdictWire` (`"XDRV"`) decoder matching `crates/xdr-appsec-engine/src/wire.rs`.
 *
 * All multi-byte integers are big-endian.
 */

export const WIRE_MAGIC = Buffer.from("XDRB", "ascii");
export const WIRE_VERSION = 1;
export const WIRE_HEADER_LEN = 10;

export const VERDICT_MAGIC = Buffer.from("XDRV", "ascii");
export const VERDICT_WIRE_LEN = 64;

export const VERDICT_FLAG_SHOULD_BLOCK = 0x01;
export const VERDICT_FLAG_EMIT_EVENT = 0x02;
export const VERDICT_FLAG_BUDGET_EXCEEDED = 0x04;

export const SINK_FLAG_PRIMARY_BIT = 0x01;

// --- Request context tags (0x01..=0x0B) ---
export const TAG_REQUEST_ID = 0x01;
export const TAG_TRACE_ID = 0x02;
export const TAG_SPAN_ID = 0x03;
export const TAG_CLIENT_IP = 0x04;
export const TAG_METHOD = 0x05;
export const TAG_PATH = 0x06;
export const TAG_ROUTE = 0x07;
export const TAG_USER_ID = 0x08;
export const TAG_PARAM_VALUE = 0x09;
export const TAG_HEADER_KV = 0x0a;
export const TAG_QUERY = 0x0b;

// --- Sink evaluation tags (0x20..=0x26) ---
export const TAG_SINK_KIND = 0x20;
export const TAG_DIALECT = 0x21;
export const TAG_SINK_FLAGS = 0x22;
export const TAG_TARGET_PRIMARY = 0x23;
export const TAG_TARGET_SECONDARY = 0x24;
export const TAG_PORT_U16 = 0x25;
export const TAG_RAW_BYTES = 0x26;

// --- VM detection report tags (0x30..=0x37) ---
export const TAG_VM_RUNTIME = 0x30;
export const TAG_VM_DETECTOR_ID = 0x31;
export const TAG_VM_CATEGORY = 0x32;
export const TAG_VM_HIGH_CONFIDENCE = 0x33;
export const TAG_VM_SUMMARY = 0x34;
export const TAG_VM_EVIDENCE = 0x35;
export const TAG_VM_STACK_FRAME = 0x36;
export const TAG_VM_DUMP_ID = 0x37;

export const FrameKind = Object.freeze({
  EVAL_LEXICAL_SINK: 1,
  REPORT_VM_DETECTION: 2,
  CHECK_ENTRY: 3,
});

export const SinkKind = Object.freeze({
  SQL: 1,
  COMMAND_EXEC: 2,
  FILE_ACCESS: 3,
  SSRF_CONNECT: 4,
  JVM_CLASS_LOAD: 5,
  PYTHON_PICKLE: 6,
  DESER_TARGET: 7,
});

export const SqlDialect = Object.freeze({
  ANSI: 0,
  MYSQL: 1,
  POSTGRES: 2,
  SQLITE: 3,
  MSSQL: 4,
});

export const VerdictAction = Object.freeze({
  ALLOW: 0,
  AUDIT_WOULD_BLOCK: 1,
  BLOCK_REQUEST: 2,
  CIRCUIT_ISOLATED: 3,
  FAIL_OPEN_BUDGET: 4,
});

export const OCSF_CLASS_RASP_DETECTION = 6002;
export const OCSF_CLASS_ENTRY_PATCH = 6003;

const MAX_TLV_ENTRIES = 0xffff;
const MAX_REQUEST_PARAMS = 64;
const MAX_REQUEST_HEADERS = 64;
const MAX_STACK_FRAMES = 32;

const DIALECT_BY_NAME = new Map([
  ["", SqlDialect.ANSI],
  ["ansi", SqlDialect.ANSI],
  ["standard", SqlDialect.ANSI],
  ["sql", SqlDialect.ANSI],
  ["mysql", SqlDialect.MYSQL],
  ["mariadb", SqlDialect.MYSQL],
  ["postgres", SqlDialect.POSTGRES],
  ["postgresql", SqlDialect.POSTGRES],
  ["pg", SqlDialect.POSTGRES],
  ["pgx", SqlDialect.POSTGRES],
  ["sqlite", SqlDialect.SQLITE],
  ["sqlite3", SqlDialect.SQLITE],
  ["mssql", SqlDialect.MSSQL],
  ["sqlserver", SqlDialect.MSSQL],
  ["tsql", SqlDialect.MSSQL],
  ["t-sql", SqlDialect.MSSQL],
]);

/**
 * Resolves a numeric or string SQL dialect identifier into its 1-byte wire value.
 * @param {number|string|undefined} dialect
 * @returns {number}
 */
export function resolveSqlDialect(dialect) {
  if (typeof dialect === "number" && Number.isInteger(dialect) && dialect >= 0 && dialect <= 4) {
    return dialect;
  }
  if (typeof dialect === "string") {
    const mapped = DIALECT_BY_NAME.get(dialect.trim().toLowerCase());
    if (mapped !== undefined) {
      return mapped;
    }
  }
  return SqlDialect.ANSI;
}

/**
 * Compact binary TLV frame builder producing a single contiguous Buffer.
 */
export class TlvBuilder {
  #kind;
  #flags;
  /** @type {Array<{ tag: number, value: Buffer }>} */
  #entries = [];
  #payloadBytes = 0;

  /**
   * @param {number} kind One of {@link FrameKind}
   * @param {number} [flags=0]
   */
  constructor(kind, flags = 0) {
    this.#kind = kind & 0xff;
    this.#flags = flags & 0xffff;
  }

  /**
   * Appends a raw byte payload for `tag`.
   * @param {number} tag
   * @param {Buffer|Uint8Array} value
   * @returns {this}
   */
  pushBytes(tag, value) {
    if (this.#entries.length >= MAX_TLV_ENTRIES) {
      return this;
    }
    const buf = Buffer.isBuffer(value) ? value : Buffer.from(value);
    this.#entries.push({ tag: tag & 0xff, value: buf });
    this.#payloadBytes += 5 + buf.length;
    return this;
  }

  /**
   * Appends a single unsigned byte TLV entry.
   * @param {number} tag
   * @param {number} byteVal
   * @returns {this}
   */
  pushU8(tag, byteVal) {
    const b = Buffer.allocUnsafe(1);
    b[0] = byteVal & 0xff;
    return this.pushBytes(tag, b);
  }

  /**
   * Appends a big-endian uint16 TLV entry.
   * @param {number} tag
   * @param {number} val
   * @returns {this}
   */
  pushU16(tag, val) {
    const b = Buffer.allocUnsafe(2);
    b.writeUInt16BE(val & 0xffff, 0);
    return this.pushBytes(tag, b);
  }

  /**
   * Appends a UTF-8 string TLV entry (always written, even if empty).
   * @param {number} tag
   * @param {string} str
   * @returns {this}
   */
  pushString(tag, str) {
    return this.pushBytes(tag, Buffer.from(String(str), "utf8"));
  }

  /**
   * Appends a non-empty UTF-8 string TLV entry.
   * @param {number} tag
   * @param {string|undefined|null} str
   * @returns {this}
   */
  pushNonEmptyString(tag, str) {
    if (typeof str === "string" && str.length > 0) {
      this.pushBytes(tag, Buffer.from(str, "utf8"));
    }
    return this;
  }

  /**
   * Appends request context metadata (supports both camelCase `RequestScope` and snake_case keys).
   * @param {object|null|undefined} req
   * @returns {this}
   */
  pushRequest(req) {
    if (!req || typeof req !== "object") {
      return this;
    }
    this.pushNonEmptyString(TAG_REQUEST_ID, req.requestId ?? req.request_id);
    this.pushNonEmptyString(TAG_TRACE_ID, req.traceId ?? req.trace_id);
    this.pushNonEmptyString(TAG_SPAN_ID, req.spanId ?? req.span_id);
    this.pushNonEmptyString(TAG_CLIENT_IP, req.clientIp ?? req.client_ip);
    this.pushNonEmptyString(TAG_METHOD, req.method);
    this.pushNonEmptyString(TAG_PATH, req.path);
    this.pushNonEmptyString(TAG_ROUTE, req.route);
    this.pushNonEmptyString(TAG_USER_ID, req.userId ?? req.user_id);
    this.pushNonEmptyString(TAG_QUERY, req.query);

    const params = req.paramValues ?? req.param_values;
    if (Array.isArray(params)) {
      const limit = Math.min(params.length, MAX_REQUEST_PARAMS);
      for (let i = 0; i < limit; i++) {
        const val = params[i];
        if (typeof val === "string" && val.length > 0) {
          this.pushBytes(TAG_PARAM_VALUE, Buffer.from(val, "utf8"));
        }
      }
    }

    const headers = req.headers;
    if (Array.isArray(headers)) {
      const limit = Math.min(headers.length, MAX_REQUEST_HEADERS);
      for (let i = 0; i < limit; i++) {
        const pair = headers[i];
        if (Array.isArray(pair) && pair.length >= 2) {
          this.pushBytes(TAG_HEADER_KV, Buffer.from(`${pair[0]}:${pair[1]}`, "utf8"));
        }
      }
    } else if (headers && typeof headers === "object") {
      let count = 0;
      for (const [k, v] of Object.entries(headers)) {
        if (count >= MAX_REQUEST_HEADERS) {
          break;
        }
        if (v !== undefined) {
          this.pushBytes(TAG_HEADER_KV, Buffer.from(`${k}:${Array.isArray(v) ? v.join(", ") : String(v)}`, "utf8"));
          count++;
        }
      }
    }

    return this;
  }

  /**
   * Materializes the binary TLV frame buffer.
   * @returns {Buffer}
   */
  finish() {
    const out = Buffer.allocUnsafe(WIRE_HEADER_LEN + this.#payloadBytes);
    WIRE_MAGIC.copy(out, 0);
    out[4] = WIRE_VERSION;
    out[5] = this.#kind;
    out.writeUInt16BE(this.#flags, 6);
    out.writeUInt16BE(this.#entries.length, 8);

    let offset = WIRE_HEADER_LEN;
    for (let i = 0; i < this.#entries.length; i++) {
      const { tag, value } = this.#entries[i];
      out[offset] = tag;
      out.writeUInt32BE(value.length, offset + 1);
      value.copy(out, offset + 5);
      offset += 5 + value.length;
    }
    return out;
  }
}

/**
 * Encodes an HTTP entry check (`CheckEntry`) TLV frame.
 * @param {object} req
 * @returns {Buffer}
 */
export function encodeCheckEntryFrame(req) {
  return new TlvBuilder(FrameKind.CHECK_ENTRY).pushRequest(req).finish();
}

/**
 * Encodes a Path A SQL sink evaluation TLV frame.
 * @param {object|null|undefined} req
 * @param {{ dialect?: number|string, query: string, parameterized?: boolean }} payload
 * @returns {Buffer}
 */
export function encodeSqlFrame(req, payload) {
  const b = new TlvBuilder(FrameKind.EVAL_LEXICAL_SINK);
  b.pushRequest(req);
  b.pushU8(TAG_SINK_KIND, SinkKind.SQL);
  b.pushU8(TAG_DIALECT, resolveSqlDialect(payload.dialect));
  b.pushU8(TAG_SINK_FLAGS, payload.parameterized ? SINK_FLAG_PRIMARY_BIT : 0);
  b.pushString(TAG_TARGET_PRIMARY, payload.query ?? "");
  return b.finish();
}

/**
 * Encodes a Path A OS command execution sink TLV frame.
 * @param {object|null|undefined} req
 * @param {{ program: string, args?: string[], viaShell?: boolean }} payload
 * @returns {Buffer}
 */
export function encodeCommandFrame(req, payload) {
  const b = new TlvBuilder(FrameKind.EVAL_LEXICAL_SINK);
  b.pushRequest(req);
  b.pushU8(TAG_SINK_KIND, SinkKind.COMMAND_EXEC);
  b.pushU8(TAG_SINK_FLAGS, payload.viaShell ? SINK_FLAG_PRIMARY_BIT : 0);
  b.pushString(TAG_TARGET_PRIMARY, payload.program ?? "");
  if (Array.isArray(payload.args)) {
    for (const arg of payload.args) {
      b.pushString(TAG_TARGET_SECONDARY, String(arg));
    }
  }
  return b.finish();
}

/**
 * Encodes a Path A filesystem access / archive extraction sink TLV frame.
 * @param {object|null|undefined} req
 * @param {{ path: string, write?: boolean, archiveRoot?: string|null }} payload
 * @returns {Buffer}
 */
export function encodeFileAccessFrame(req, payload) {
  const b = new TlvBuilder(FrameKind.EVAL_LEXICAL_SINK);
  b.pushRequest(req);
  b.pushU8(TAG_SINK_KIND, SinkKind.FILE_ACCESS);
  b.pushU8(TAG_SINK_FLAGS, payload.write ? SINK_FLAG_PRIMARY_BIT : 0);
  b.pushString(TAG_TARGET_PRIMARY, payload.path ?? "");
  if (typeof payload.archiveRoot === "string" && payload.archiveRoot.length > 0) {
    b.pushString(TAG_TARGET_SECONDARY, payload.archiveRoot);
  }
  return b.finish();
}

/**
 * Encodes a Path A post-DNS SSRF connection sink TLV frame.
 * @param {object|null|undefined} req
 * @param {{ hostOrUrl: string, resolvedIps?: string[], port?: number }} payload
 * @returns {Buffer}
 */
export function encodeSsrfFrame(req, payload) {
  const b = new TlvBuilder(FrameKind.EVAL_LEXICAL_SINK);
  b.pushRequest(req);
  b.pushU8(TAG_SINK_KIND, SinkKind.SSRF_CONNECT);
  b.pushString(TAG_TARGET_PRIMARY, payload.hostOrUrl ?? "");
  if (Array.isArray(payload.resolvedIps)) {
    for (const ip of payload.resolvedIps) {
      if (typeof ip === "string" && ip.length > 0) {
        b.pushString(TAG_TARGET_SECONDARY, ip);
      }
    }
  }
  b.pushU16(TAG_PORT_U16, Number.isInteger(payload.port) ? payload.port : 0);
  return b.finish();
}

/**
 * Encodes a Path B language-native VM detector report TLV frame.
 * @param {object|null|undefined} req
 * @param {{
 *   runtime?: string,
 *   detectorId: string,
 *   category?: string,
 *   highConfidence?: boolean,
 *   summary?: string,
 *   evidence?: string,
 *   stackFrames?: string[],
 *   dumpId?: string,
 * }} report
 * @returns {Buffer}
 */
export function encodeVmReportFrame(req, report) {
  const b = new TlvBuilder(FrameKind.REPORT_VM_DETECTION);
  b.pushRequest(req);
  b.pushNonEmptyString(TAG_VM_RUNTIME, report.runtime ?? "nodejs");
  b.pushNonEmptyString(TAG_VM_DETECTOR_ID, report.detectorId ?? report.detector_id);
  b.pushNonEmptyString(TAG_VM_CATEGORY, report.category);
  b.pushU8(TAG_VM_HIGH_CONFIDENCE, report.highConfidence === false ? 0 : 1);
  b.pushNonEmptyString(TAG_VM_SUMMARY, report.summary);
  b.pushNonEmptyString(TAG_VM_EVIDENCE, report.evidence);

  const frames = report.stackFrames ?? report.stack_frames;
  if (Array.isArray(frames)) {
    const limit = Math.min(frames.length, MAX_STACK_FRAMES);
    for (let i = 0; i < limit; i++) {
      if (typeof frames[i] === "string" && frames[i].length > 0) {
        b.pushString(TAG_VM_STACK_FRAME, frames[i]);
      }
    }
  }
  b.pushNonEmptyString(TAG_VM_DUMP_ID, report.dumpId ?? report.dump_id);
  return b.finish();
}

function readNulTrimmedUtf8(buf, start, end) {
  let nul = start;
  while (nul < end && buf[nul] !== 0) {
    nul++;
  }
  return buf.toString("utf8", start, nul);
}

/**
 * Decodes the fixed 64-byte `VerdictWire` (`"XDRV"`) returned by `evalTlv`.
 * @param {Buffer|Uint8Array} raw
 * @returns {{
 *   action: number,
 *   httpStatus: number,
 *   flags: number,
 *   ruleId: string,
 *   ioaId: string,
 *   detailCode: number,
 *   classUid: number,
 *   shouldBlock: boolean,
 *   emitEvent: boolean,
 *   budgetExceeded: boolean,
 *   circuitIsolated: boolean,
 * }}
 */
export function decodeVerdictWire(raw) {
  const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
  if (buf.length !== VERDICT_WIRE_LEN) {
    throw new RangeError(
      `invalid VerdictWire length: expected ${VERDICT_WIRE_LEN}, got ${buf.length}`,
    );
  }
  if (
    buf[0] !== VERDICT_MAGIC[0] ||
    buf[1] !== VERDICT_MAGIC[1] ||
    buf[2] !== VERDICT_MAGIC[2] ||
    buf[3] !== VERDICT_MAGIC[3]
  ) {
    throw new RangeError("invalid VerdictWire magic header");
  }

  const action = buf.readUInt8(4);
  if (action > VerdictAction.FAIL_OPEN_BUDGET) {
    throw new RangeError(`unknown VerdictAction discriminant: ${action}`);
  }
  const httpStatus = buf.readUInt16BE(5);
  const flags = buf.readUInt8(7);
  const ruleId = readNulTrimmedUtf8(buf, 8, 36);
  const ioaId = readNulTrimmedUtf8(buf, 36, 56);
  const detailCode = buf.readUInt32BE(56);
  const classUid = buf.readUInt32BE(60);

  return {
    action,
    httpStatus,
    flags,
    ruleId,
    ioaId,
    detailCode,
    classUid,
    shouldBlock: (flags & VERDICT_FLAG_SHOULD_BLOCK) !== 0,
    emitEvent: (flags & VERDICT_FLAG_EMIT_EVENT) !== 0,
    budgetExceeded: (flags & VERDICT_FLAG_BUDGET_EXCEEDED) !== 0,
    circuitIsolated: action === VerdictAction.CIRCUIT_ISOLATED,
  };
}

/**
 * Returns a clean fail-open `ALLOW` verdict object.
 * @param {number} [classUid=OCSF_CLASS_RASP_DETECTION]
 */
export function makeAllowVerdict(classUid = OCSF_CLASS_RASP_DETECTION) {
  return {
    action: VerdictAction.ALLOW,
    httpStatus: 200,
    flags: 0,
    ruleId: "",
    ioaId: "",
    detailCode: 0,
    classUid,
    shouldBlock: false,
    emitEvent: false,
    budgetExceeded: false,
    circuitIsolated: false,
  };
}
