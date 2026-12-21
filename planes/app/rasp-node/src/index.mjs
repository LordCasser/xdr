/**
 * Public entrypoint for `@xdr/rasp-node` — zero-dependency Node.js 18-22+ ESM/CJS
 * in-process RASP probe backed by the unified Rust `xdr-appsec-ffi` Node-API v8 addon.
 */

// [bridge/] Binary TLV codec & Node-API v8 native runtime bridge
export {
  FrameKind,
  OCSF_CLASS_ENTRY_PATCH,
  OCSF_CLASS_RASP_DETECTION,
  SINK_FLAG_PRIMARY_BIT,
  SinkKind,
  SqlDialect,
  TAG_CLIENT_IP,
  TAG_CLIENT_IP_TRUST,
  TAG_DIALECT,
  TAG_HEADER_KV,
  TAG_METHOD,
  TAG_PARAM_VALUE,
  TAG_PATH,
  TAG_PEER_IP,
  TAG_PORT_U16,
  TAG_QUERY,
  TAG_RAW_BYTES,
  TAG_REQUEST_ID,
  TAG_ROUTE,
  TAG_SINK_FLAGS,
  TAG_SINK_KIND,
  TAG_SPAN_ID,
  TAG_TARGET_PRIMARY,
  TAG_TARGET_SECONDARY,
  TAG_TRACE_ID,
  TAG_USER_ID,
  TAG_VM_CATEGORY,
  TAG_VM_DETECTOR_ID,
  TAG_VM_DUMP_ID,
  TAG_VM_EVIDENCE,
  TAG_VM_HIGH_CONFIDENCE,
  TAG_VM_RUNTIME,
  TAG_VM_STACK_FRAME,
  TAG_VM_SUMMARY,
  TlvBuilder,
  VERDICT_FLAG_BUDGET_EXCEEDED,
  VERDICT_FLAG_EMIT_EVENT,
  VERDICT_FLAG_SHOULD_BLOCK,
  VERDICT_MAGIC,
  VERDICT_WIRE_LEN,
  VerdictAction,
  WIRE_HEADER_LEN,
  WIRE_MAGIC,
  WIRE_VERSION,
  decodeVerdictWire,
  encodeCheckEntryFrame,
  encodeCommandFrame,
  encodeFileAccessFrame,
  encodeSqlFrame,
  encodeSsrfFrame,
  encodeVmReportFrame,
  makeAllowVerdict,
  resolveSqlDialect,
  retainRequestHeaders,
} from "./bridge/tlv.mjs";

export {
  EXPECTED_ABI_VERSION,
  GLOBAL_AGENT_SYMBOL,
  RaspAgent,
  RaspCircuitIsolatedError,
  RaspSecurityError,
  getGlobalAgent,
  loadNativeAddon,
  resolveAddonPath,
  resolveAgent,
  setGlobalAgent,
} from "./bridge/native.mjs";

// [context/] AsyncLocalStorage request propagation & HTTP instrumentation
export {
  RequestScope,
  ensureRequestScope,
  enterRequestScope,
  getRequestScope,
  isInRequestScope,
  parseTraceparent,
  recordRequestParams,
  requestStorage,
  runWithRequestScope,
} from "./context/async_scope.mjs";

export {
  attachHttpDiagnosticsChannel,
  createConnectMiddleware,
  createErrorMiddleware,
  extractScopeFromIncomingMessage,
  readJsonBodyGuarded,
  wrapHttpHandler,
  writeBlockedResponse,
} from "./context/http_middleware.mjs";

// [sinks_common/] Cross-language lexical & post-DNS sink guards
export { checkSql, createSqlGuards, wrapMysqlPool, wrapPgClient } from "./sinks_common/sql.mjs";

export {
  checkCommand,
  createCommandGuards,
  safeExec,
  safeExecAsync,
  safeExecFile,
  safeExecFileSync,
  safeExecSync,
  safeFork,
  safeSpawn,
  safeSpawnSync,
} from "./sinks_common/command.mjs";

export {
  checkArchiveEntry,
  checkFileAccess,
  createFilesystemGuards,
  safeReadFile,
  safeReadFileSync,
  safeWriteFile,
  safeWriteFileSync,
  wrapFsModule,
  wrapFsPromisesModule,
} from "./sinks_common/filesystem.mjs";

export {
  checkSsrf,
  createGuardedHttpAgent,
  createGuardedHttpRequest,
  createGuardedHttpsAgent,
  createGuardedLookup,
  createGuardedNetConnect,
  createSsrfGuards,
  resolveAndCheckSsrf,
  safeConnect,
} from "./sinks_common/ssrf.mjs";

// [detectors_vm/] V8 & Node.js runtime-native VM detectors
export {
  DANGEROUS_PROTO_GADGET_KEYS,
  DETECTOR_ID_PROTO_GADGET,
  DETECTOR_ID_PROTO_OVERFLOW,
  DETECTOR_ID_PROTO_PAYLOAD,
  checkPrototypeGadgets,
  detectPrototypeGadgets,
  inspectProtoPollution,
  inspectQueryStringForProtoPollution,
  scanObjectForProtoPollution,
  scanQueryStringForProtoPollution,
  snapshotObjectPrototypeBaseline,
} from "./detectors_vm/prototype_pollution.mjs";

export {
  DETECTOR_ID_VM_CODE_EXEC,
  checkVmCode,
  createGuardedScriptClass,
  createVmGuards,
  safeCompileFunction,
  safeCreateScript,
  safeNewFunction,
  safeRunInContext,
  safeRunInNewContext,
  safeRunInThisContext,
} from "./detectors_vm/vm_code.mjs";

export {
  DETECTOR_ID_MEMSHELL_MIDDLEWARE,
  protectMiddlewareStack,
} from "./detectors_vm/memshell_middleware.mjs";
