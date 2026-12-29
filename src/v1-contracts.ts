/**
 * Strict, closed-schema read-only validators and JCS digest helpers for the
 * candidate v1 ecosystem contracts:
 * - seif.object-ref.v1
 * - seif.typed-relation.v1
 * - seif.perspective.v1 (structural/authority guardrails)
 * - seif.package.v1
 * - seif.composition.v1
 *
 * These helpers perform zero I/O, hold no store, and grant no authority.
 */

import { jcs, sha256, type Json } from "./index.js";

export type ValidationResult<T> =
  | Readonly<{ ok: true; value: T }>
  | Readonly<{ ok: false; error: string }>;

export type ObjectScopeV1 = Readonly<{ kind: string; id: string }>;

export type ObjectRefV1 = Readonly<{
  schema: "seif.object-ref.v1";
  kind: string;
  id: string;
  scope: ObjectScopeV1;
  version?: string;
  digest?: `sha256:${string}`;
}>;

export type TypedRelationPredicateV1 =
  | "depends-on"
  | "composes"
  | "observes"
  | "belongs-to"
  | "delivers-to";

export type TypedRelationAccessConditionV1 =
  | Readonly<{ state: "not-specified" }>
  | Readonly<{ state: "requires-evaluation"; authority_contract: string }>;

export type TypedRelationV1 = Readonly<{
  schema: "seif.typed-relation.v1";
  source: ObjectRefV1;
  predicate: TypedRelationPredicateV1;
  target: ObjectRefV1;
  scope: ObjectRefV1;
  access_condition: TypedRelationAccessConditionV1;
}>;

export type PerspectiveSignalStateV1 = "fresh" | "stale" | "unknown";

export type PerspectiveV1 = Readonly<{
  schema: "seif.perspective.v1";
  subject: Readonly<Record<string, unknown>>;
  situation: Readonly<Record<string, unknown>>;
  spaces: Readonly<Record<string, unknown>>;
  limits: Readonly<Record<string, unknown>>;
  signals: Readonly<Record<string, Readonly<Record<string, unknown>>>>;
  context: Readonly<Record<string, unknown>>;
  origin: Readonly<Record<string, unknown>>;
  revision: `sha256:${string}`;
  observed_at: string;
  unknowns: readonly unknown[];
  perception?: Readonly<Record<string, unknown>>;
}>;

export type PackageContentV1 = Readonly<{
  ref: ObjectRefV1;
  media_type: string;
  digest: `sha256:${string}`;
  size_bytes: number;
}>;

export type PackageCompositionPointV1 = Readonly<{
  id: string;
  kind: string;
  ref: ObjectRefV1;
  cardinality: "one" | "many";
}>;

export type PackageV1 = Readonly<{
  schema: "seif.package.v1";
  id: string;
  scope: ObjectScopeV1;
  version: string;
  digest: `sha256:${string}`;
  origin: Readonly<{ source: ObjectRefV1; license: string }>;
  dependencies: readonly ObjectRefV1[];
  requirements: readonly ObjectRefV1[];
  capabilities_requested: readonly ObjectRefV1[];
  content: readonly PackageContentV1[];
  composition_points: readonly PackageCompositionPointV1[];
}>;

export type CompositionMemberV1 = Readonly<{
  package_ref: ObjectRefV1;
  composition_point_id: string;
  target_ref: ObjectRefV1;
}>;

export type CompositionV1 = Readonly<{
  schema: "seif.composition.v1";
  id: string;
  scope: ObjectScopeV1;
  version: string;
  digest: `sha256:${string}`;
  target_ref: ObjectRefV1;
  project_ref: ObjectRefV1;
  composition_lock: Readonly<{
    schema: "seif.runtime.source-composition-lock.v1";
    digest: `sha256:${string}`;
  }>;
  build_profile_ref: ObjectRefV1 | null;
  members: readonly CompositionMemberV1[];
}>;

const DIGEST_RE = /^sha256:[0-9a-f]{64}$/;
const TEXT_RE = /^[^\u0000-\u001F\u007F]+$/;
const ID_RE = /^[a-z0-9][a-z0-9._-]*$/;
const MEDIA_TYPE_RE = /^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/;
const AUTHORITY_CONTRACT_RE = /^seif\.[a-z][a-z0-9.-]{1,126}\.v[1-9][0-9]*$/;
const DRIVE_PATH_RE = /^[A-Za-z]:[\\/]/;
const PREDICATES = new Set<string>(["depends-on", "composes", "observes", "belongs-to", "delivers-to"]);
const SIGNAL_NAMES = ["daemon_heartbeat", "session_presence", "claim_renewal", "activity_evidence"] as const;
const SIGNAL_STATES = new Set<string>(["fresh", "stale", "unknown"]);
const PERSP_UTC_TS_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$/;
const PERSP_TS_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})$/;
const PERSP_ID_START_RE = /^[^/~\\\u0000-\u001F][^\\\u0000-\u001F]*$/;
const PERSP_DOT_SEG_RE = /(^|\/)\.\.?(\/|$)/;
const PERSP_SAFE_TEXT_RE = /^[^\u0000-\u001F\u007F]*$/;
const PERSP_EMBEDDED_ABS_RE = /(^|[^A-Za-z0-9_.~-])(?:\/(?:Users|home|root|private|var|tmp|etc|opt|mnt|Volumes|usr)\/|[A-Za-z]:\\|file:\/\/)/;
const PERSP_KEY_RE = /^[a-z][a-z0-9_.-]{0,63}$/;
const PERSP_LAYOUT_REF_RE = /^view:[a-z0-9][a-z0-9.-]{0,63}$/;
const PERSP_ATTR_REF_RE = /^field:[a-z0-9][a-z0-9.-]{0,63}$/;
const PERSP_UNKNOWN_FIELD_RE = /^[A-Za-z0-9_.#/[\]-]{1,128}$/;
const PERSP_TYPED_REF_RE = /^(?:environment|nexus|pod|workspace|store|project|team|agent|asset|build|cycle|decision|evidence|flow|invariant|member|memo|memory|pending|process|receipt|release|routine|skill|tool|trace):[^/~\\\u0000-\u001F][^\\\u0000-\u001F]*$/;
const PERSP_TYPED_REF_DRIVE_RE = /^[a-z]+:[A-Za-z]:[\\/]/;
const PERSP_TYPED_REF_DOT_RE = /(^[a-z]+:|\/)\.\.?(\/|$)/;
const PERSP_COORD_KEY_RE = /^seif:\/server=[^\u0000-\u001F]+$/;
const PERSP_PATH_LEVELS = new Set<string>([
  "nexus", "pod", "workspace", "store", "project", "team", "agent", "asset", "build",
  "cycle", "decision", "evidence", "flow", "invariant", "member", "memo", "memory",
  "pending", "process", "receipt", "release", "routine", "skill", "tool", "trace",
]);
const PERSP_UNKNOWN_CODES = new Set<string>([
  "NOT_IN_SOURCE", "NO_OBSERVATION_CHANNEL", "SOURCE_UNREADABLE", "REDACTED",
  "IDENTITY_NOT_DECLARED", "WORKSPACE_NOT_RESOLVED", "NOT_BOUND_TO_WORKSPACE",
  "DAEMON_NOT_REACHABLE", "PRESENCE_NOT_OBSERVED", "NO_CLAIM_HELD",
  "NO_ACTIVITY_RECORDED", "NO_CONTEXT_TRACE",
]);
const PERSP_SIGNAL_SOURCES: Record<(typeof SIGNAL_NAMES)[number], ReadonlySet<string>> = {
  daemon_heartbeat: new Set(["daemon-probe", "daemon-process"]),
  session_presence: new Set(["workspace-lease", "room-member", "session-registry", "listener-session"]),
  claim_renewal: new Set(["claim-record"]),
  activity_evidence: new Set(["room-output"]),
};
const PERSP_VALIDITY_FROM = new Set<string>(["source", "reader"]);
const PERSP_CHANNELS = new Set<string>(["cli", "mcp", "workstation"]);
const PERSP_SUBJECT_KINDS = new Set<string>(["agent", "human", "workstation-session"]);
const PERSP_ASSURANCES = new Set<string>(["declared", "listener-issued", "none"]);
const PERSP_EPISTEMIC_OBS = new Set<string>(["OBSERVED", "UNKNOWN"]);
const PERSP_ACCESS = new Set<string>(["read-only", "per-verb"]);
const PERSP_CHECKOUT_LEASE = new Set<string>(["self", "other", "none", "unknown"]);
const PERSP_CAP_STATE = new Set<string>(["enabled", "paused"]);
const MAX_COUNT = 1_000_000;
const PERSPECTIVE_ROOT_KEYS = new Set<string>([
  "schema", "subject", "situation", "spaces", "limits", "signals",
  "context", "origin", "revision", "observed_at", "unknowns", "perception",
]);

function hasOwn(obj: Record<string, unknown>, key: string): boolean {
  return Object.hasOwn(obj, key);
}

function isPerspId(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length >= 1 &&
    value.length <= 512 &&
    PERSP_ID_START_RE.test(value) &&
    !DRIVE_PATH_RE.test(value) &&
    !PERSP_DOT_SEG_RE.test(value)
  );
}

function isPerspSafeText(value: unknown, maxLen = 512, minLen = 0): value is string {
  return (
    typeof value === "string" &&
    value.length >= minLen &&
    value.length <= maxLen &&
    PERSP_SAFE_TEXT_RE.test(value) &&
    !PERSP_EMBEDDED_ABS_RE.test(value)
  );
}

function isPerspKey(value: unknown): value is string {
  return typeof value === "string" && PERSP_KEY_RE.test(value);
}

function isPerspCount(value: unknown, min = 0): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= min && value <= MAX_COUNT;
}

function isPerspTypedRef(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length <= 600 &&
    PERSP_TYPED_REF_RE.test(value) &&
    !PERSP_TYPED_REF_DRIVE_RE.test(value) &&
    !PERSP_TYPED_REF_DOT_RE.test(value)
  );
}

function checkPerspCoord(value: unknown, label: string): string | null {
  if (!isRecord(value)) return `${label}: expected object`;
  const keyErr = checkClosedKeys(value, ["path", "key", "digest", "anchored"], new Set(["path", "key", "digest", "anchored"]), label);
  if (keyErr) return keyErr;
  if (!Array.isArray(value.path) || value.path.length < 1 || value.path.length > 16) {
    return `${label}.path: expected array of length 1..16`;
  }
  for (let i = 0; i < value.path.length; i += 1) {
    const seg = value.path[i];
    if (!Array.isArray(seg) || seg.length !== 2) return `${label}.path[${i}]: expected [level, id] tuple`;
    if (i === 0 ? seg[0] !== "server" : typeof seg[0] !== "string" || !PERSP_PATH_LEVELS.has(seg[0])) {
      return `${label}.path[${i}][0]: invalid level`;
    }
    if (!isPerspId(seg[1])) return `${label}.path[${i}][1]: invalid id`;
  }
  if (typeof value.key !== "string" || value.key.length > 4096 || !PERSP_COORD_KEY_RE.test(value.key)) {
    return `${label}.key: invalid coordinate key`;
  }
  if (!isDigest(value.digest)) return `${label}.digest: invalid sha256 digest`;
  if (typeof value.anchored !== "boolean") return `${label}.anchored: expected boolean`;
  return null;
}

function checkPerspNullable<T>(value: unknown, predicate: (v: unknown) => v is T, label: string): string | null {
  if (value === null) return null;
  if (!predicate(value)) return `${label}: invalid value`;
  return null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function fail<T>(error: string): ValidationResult<T> {
  return { ok: false, error };
}

function checkClosedKeys(
  obj: Record<string, unknown>,
  required: readonly string[],
  allowed: ReadonlySet<string>,
  label: string,
): string | null {
  for (const key of required) {
    if (!hasOwn(obj, key)) return `${label}: missing required field "${key}"`;
  }
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) return `${label}: unknown field "${key}"`;
  }
  return null;
}

function isNonEmptyText(value: unknown, maxLen = 512): value is string {
  return typeof value === "string" && value.length >= 1 && value.length <= maxLen && TEXT_RE.test(value);
}

function isAbsolutePathLike(value: string): boolean {
  return value.startsWith("/") || value.startsWith("\\\\") || DRIVE_PATH_RE.test(value);
}

function isDigest(value: unknown): value is `sha256:${string}` {
  return typeof value === "string" && DIGEST_RE.test(value);
}

function isId(value: unknown): value is string {
  return typeof value === "string" && value.length >= 1 && value.length <= 128 && ID_RE.test(value);
}

function validateScope(value: unknown, label: string): string | null {
  if (!isRecord(value)) return `${label}: expected object`;
  const keyErr = checkClosedKeys(value, ["kind", "id"], new Set(["kind", "id"]), label);
  if (keyErr) return keyErr;
  if (!isNonEmptyText(value.kind)) return `${label}.kind: invalid text`;
  if (!isNonEmptyText(value.id) || isAbsolutePathLike(value.id)) return `${label}.id: invalid identifier`;
  return null;
}

function checkObjectRef(value: unknown, label: string, requirePinned = false): string | null {
  if (!isRecord(value)) return `${label}: expected object`;
  const allowed = new Set(["schema", "kind", "id", "scope", "version", "digest"]);
  const required = requirePinned
    ? ["schema", "kind", "id", "scope", "version", "digest"]
    : ["schema", "kind", "id", "scope"];
  const keyErr = checkClosedKeys(value, required, allowed, label);
  if (keyErr) return keyErr;
  if (value.schema !== "seif.object-ref.v1") return `${label}.schema: expected "seif.object-ref.v1"`;
  if (!isNonEmptyText(value.kind)) return `${label}.kind: invalid text`;
  if (!isNonEmptyText(value.id) || isAbsolutePathLike(value.id)) return `${label}.id: invalid identifier`;
  const scopeErr = validateScope(value.scope, `${label}.scope`);
  if (scopeErr) return scopeErr;
  if (hasOwn(value, "version") && !isNonEmptyText(value.version)) return `${label}.version: invalid text`;
  if (hasOwn(value, "digest") && !isDigest(value.digest)) return `${label}.digest: invalid sha256 digest`;
  return null;
}

function compareBytes(a: readonly Buffer[], b: readonly Buffer[]): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i += 1) {
    const cmp = Buffer.compare(a[i], b[i]);
    if (cmp !== 0) return cmp;
  }
  return a.length - b.length;
}

function refOrderKey(ref: ObjectRefV1): Buffer[] {
  return [
    Buffer.from(ref.scope.kind, "utf8"),
    Buffer.from(ref.scope.id, "utf8"),
    Buffer.from(ref.kind, "utf8"),
    Buffer.from(ref.id, "utf8"),
  ];
}

function assertSortedUnique(keys: readonly Buffer[][], label: string): string | null {
  for (let i = 1; i < keys.length; i += 1) {
    const cmp = compareBytes(keys[i - 1], keys[i]);
    if (cmp >= 0) return `${label}: entries must be strictly sorted and unique`;
  }
  return null;
}

export function computeDocumentDigestV1(document: Record<string, unknown>): `sha256:${string}` {
  const unsigned: Record<string, Json> = {};
  for (const [key, value] of Object.entries(document)) {
    if (key !== "digest") unsigned[key] = value as Json;
  }
  return `sha256:${sha256(Buffer.from(jcs(unsigned), "utf8"))}`;
}

export function validateObjectRefV1(value: unknown): ValidationResult<ObjectRefV1> {
  const err = checkObjectRef(value, "object-ref");
  if (err) return fail(err);
  return { ok: true, value: value as ObjectRefV1 };
}

export function validateTypedRelationV1(value: unknown): ValidationResult<TypedRelationV1> {
  if (!isRecord(value)) return fail("typed-relation: expected object");
  const keyErr = checkClosedKeys(
    value,
    ["schema", "source", "predicate", "target", "scope", "access_condition"],
    new Set(["schema", "source", "predicate", "target", "scope", "access_condition"]),
    "typed-relation",
  );
  if (keyErr) return fail(keyErr);
  if (value.schema !== "seif.typed-relation.v1") {
    return fail('typed-relation.schema: expected "seif.typed-relation.v1"');
  }
  for (const endpoint of ["source", "target", "scope"] as const) {
    const err = checkObjectRef(value[endpoint], `typed-relation.${endpoint}`);
    if (err) return fail(err);
  }
  if (typeof value.predicate !== "string" || !PREDICATES.has(value.predicate)) {
    return fail("typed-relation.predicate: invalid predicate");
  }
  const ac = value.access_condition;
  if (!isRecord(ac)) return fail("typed-relation.access_condition: expected object");
  if (ac.state === "not-specified") {
    const acErr = checkClosedKeys(ac, ["state"], new Set(["state"]), "typed-relation.access_condition");
    if (acErr) return fail(acErr);
  } else if (ac.state === "requires-evaluation") {
    const acErr = checkClosedKeys(
      ac,
      ["state", "authority_contract"],
      new Set(["state", "authority_contract"]),
      "typed-relation.access_condition",
    );
    if (acErr) return fail(acErr);
    if (typeof ac.authority_contract !== "string" || !AUTHORITY_CONTRACT_RE.test(ac.authority_contract)) {
      return fail("typed-relation.access_condition.authority_contract: invalid contract identifier");
    }
  } else {
    return fail("typed-relation.access_condition.state: unsupported state");
  }
  return { ok: true, value: value as TypedRelationV1 };
}

export function validatePerspectiveV1(value: unknown): ValidationResult<PerspectiveV1> {
  if (!isRecord(value)) return fail("perspective: expected object");
  const required = [
    "schema", "subject", "situation", "spaces", "limits",
    "signals", "context", "origin", "revision", "observed_at", "unknowns",
  ];
  const keyErr = checkClosedKeys(value, required, PERSPECTIVE_ROOT_KEYS, "perspective");
  if (keyErr) return fail(keyErr);
  if (value.schema !== "seif.perspective.v1") return fail('perspective.schema: expected "seif.perspective.v1"');
  if (!isDigest(value.revision)) return fail("perspective.revision: invalid sha256 digest");
  if (typeof value.observed_at !== "string" || !PERSP_UTC_TS_RE.test(value.observed_at)) {
    return fail("perspective.observed_at: expected UTC RFC3339 timestamp");
  }

  // subject
  const subject = value.subject;
  if (!isRecord(subject)) return fail("perspective.subject: expected object");
  const subjErr = checkClosedKeys(
    subject,
    ["epistemic", "kind", "assurance", "executor_id", "session_id", "client", "role"],
    new Set(["epistemic", "kind", "assurance", "executor_id", "session_id", "client", "role"]),
    "perspective.subject",
  );
  if (subjErr) return fail(subjErr);
  if (typeof subject.epistemic !== "string" || !PERSP_EPISTEMIC_OBS.has(subject.epistemic)) {
    return fail("perspective.subject.epistemic: must be OBSERVED or UNKNOWN");
  }
  if (typeof subject.kind !== "string" || !PERSP_SUBJECT_KINDS.has(subject.kind)) {
    return fail("perspective.subject.kind: invalid kind");
  }
  if (typeof subject.assurance !== "string" || !PERSP_ASSURANCES.has(subject.assurance)) {
    return fail("perspective.subject.assurance: invalid assurance");
  }
  const subjFieldErr =
    checkPerspNullable(subject.executor_id, isPerspId, "perspective.subject.executor_id") ??
    checkPerspNullable(subject.session_id, isPerspId, "perspective.subject.session_id") ??
    checkPerspNullable(subject.client, (v): v is string => isPerspSafeText(v, 64), "perspective.subject.client") ??
    checkPerspNullable(subject.role, isPerspKey, "perspective.subject.role");
  if (subjFieldErr) return fail(subjFieldErr);

  // situation
  const situation = value.situation;
  if (!isRecord(situation)) return fail("perspective.situation: expected object");
  const sitErr = checkClosedKeys(
    situation,
    ["epistemic", "nexus", "workspace", "pod", "task", "room", "member"],
    new Set(["epistemic", "nexus", "workspace", "pod", "task", "room", "member"]),
    "perspective.situation",
  );
  if (sitErr) return fail(sitErr);
  if (typeof situation.epistemic !== "string" || !PERSP_EPISTEMIC_OBS.has(situation.epistemic)) {
    return fail("perspective.situation.epistemic: must be OBSERVED or UNKNOWN");
  }
  if (situation.nexus !== "host" && situation.nexus !== null) {
    return fail('perspective.situation.nexus: must be "host" or null');
  }
  const sitIdErr =
    checkPerspNullable(situation.workspace, isPerspId, "perspective.situation.workspace") ??
    checkPerspNullable(situation.pod, isPerspId, "perspective.situation.pod");
  if (sitIdErr) return fail(sitIdErr);

  if (!isRecord(situation.task)) return fail("perspective.situation.task: expected object");
  const taskErr = checkClosedKeys(
    situation.task,
    ["cycle_id", "track", "branch", "objective"],
    new Set(["cycle_id", "track", "branch", "objective"]),
    "perspective.situation.task",
  );
  if (taskErr) return fail(taskErr);
  const taskFieldErr =
    checkPerspNullable(situation.task.cycle_id, isPerspId, "perspective.situation.task.cycle_id") ??
    checkPerspNullable(situation.task.track, (v): v is string => isPerspSafeText(v, 64), "perspective.situation.task.track") ??
    checkPerspNullable(situation.task.branch, (v): v is string => isPerspSafeText(v, 512), "perspective.situation.task.branch") ??
    checkPerspNullable(situation.task.objective, (v): v is string => isPerspSafeText(v, 512), "perspective.situation.task.objective");
  if (taskFieldErr) return fail(taskFieldErr);

  if (!isRecord(situation.room)) return fail("perspective.situation.room: expected object");
  const roomErr = checkClosedKeys(
    situation.room,
    ["member_id", "role", "others"],
    new Set(["member_id", "role", "others"]),
    "perspective.situation.room",
  );
  if (roomErr) return fail(roomErr);
  const roomFieldErr =
    checkPerspNullable(situation.room.member_id, isPerspId, "perspective.situation.room.member_id") ??
    checkPerspNullable(situation.room.others, (v): v is number => isPerspCount(v, 0), "perspective.situation.room.others");
  if (roomFieldErr) return fail(roomFieldErr);
  if (situation.room.role !== "human" && situation.room.role !== "agent" && situation.room.role !== null) {
    return fail("perspective.situation.room.role: invalid role");
  }

  if (!isRecord(situation.member)) return fail("perspective.situation.member: expected object");
  const memberErr = checkClosedKeys(
    situation.member,
    ["name", "role"],
    new Set(["name", "role"]),
    "perspective.situation.member",
  );
  if (memberErr) return fail(memberErr);
  const memberFieldErr =
    checkPerspNullable(situation.member.name, isPerspId, "perspective.situation.member.name") ??
    checkPerspNullable(situation.member.role, (v): v is string => isPerspSafeText(v, 64), "perspective.situation.member.role");
  if (memberFieldErr) return fail(memberFieldErr);

  // spaces (closed, no visual coordinates)
  if (!isRecord(value.spaces)) return fail("perspective.spaces: expected object");
  const spacesErr = checkClosedKeys(
    value.spaces,
    ["membership", "layout", "attributes"],
    new Set(["membership", "layout", "attributes"]),
    "perspective.spaces",
  );
  if (spacesErr) return fail(spacesErr);
  const membership = value.spaces.membership;
  if (!isRecord(membership)) return fail("perspective.spaces.membership: expected object");
  const memErr = checkClosedKeys(membership, ["coord"], new Set(["coord"]), "perspective.spaces.membership");
  if (memErr) return fail(memErr);
  if (membership.coord !== null) {
    const coordErr = checkPerspCoord(membership.coord, "perspective.spaces.membership.coord");
    if (coordErr) return fail(coordErr);
  }
  const layout = value.spaces.layout;
  if (!isRecord(layout)) return fail("perspective.spaces.layout: expected object");
  const layErr = checkClosedKeys(layout, ["ref"], new Set(["ref"]), "perspective.spaces.layout");
  if (layErr) return fail(layErr);
  if (layout.ref !== null && (typeof layout.ref !== "string" || !PERSP_LAYOUT_REF_RE.test(layout.ref))) {
    return fail("perspective.spaces.layout.ref: must be null or view:<id>");
  }
  const attributes = value.spaces.attributes;
  if (!isRecord(attributes)) return fail("perspective.spaces.attributes: expected object");
  const attrErr = checkClosedKeys(attributes, ["ref"], new Set(["ref"]), "perspective.spaces.attributes");
  if (attrErr) return fail(attrErr);
  if (attributes.ref !== null && (typeof attributes.ref !== "string" || !PERSP_ATTR_REF_RE.test(attributes.ref))) {
    return fail("perspective.spaces.attributes.ref: must be null or field:<id>");
  }

  // limits
  const limits = value.limits;
  if (!isRecord(limits)) return fail("perspective.limits: expected object");
  const limErr = checkClosedKeys(
    limits,
    ["epistemic", "access", "checkout_lease", "own_claims", "capabilities", "denied"],
    new Set(["epistemic", "access", "checkout_lease", "own_claims", "capabilities", "denied"]),
    "perspective.limits",
  );
  if (limErr) return fail(limErr);
  if (limits.epistemic !== "DERIVED") return fail('perspective.limits.epistemic: must be "DERIVED"');
  if (typeof limits.access !== "string" || !PERSP_ACCESS.has(limits.access)) {
    return fail("perspective.limits.access: invalid access");
  }
  if (typeof limits.checkout_lease !== "string" || !PERSP_CHECKOUT_LEASE.has(limits.checkout_lease)) {
    return fail("perspective.limits.checkout_lease: invalid value");
  }
  const ownClaimsErr = checkPerspNullable(limits.own_claims, (v): v is number => isPerspCount(v, 0), "perspective.limits.own_claims");
  if (ownClaimsErr) return fail(ownClaimsErr);
  if (!Array.isArray(limits.capabilities) || limits.capabilities.length > 64) {
    return fail("perspective.limits.capabilities: expected array of length <= 64");
  }
  for (let i = 0; i < limits.capabilities.length; i += 1) {
    const cap = limits.capabilities[i];
    if (!isRecord(cap)) return fail(`perspective.limits.capabilities[${i}]: expected object`);
    const capErr = checkClosedKeys(cap, ["id", "state", "source"], new Set(["id", "state", "source"]), `perspective.limits.capabilities[${i}]`);
    if (capErr) return fail(capErr);
    if (!isPerspKey(cap.id)) return fail(`perspective.limits.capabilities[${i}].id: invalid key`);
    if (typeof cap.state !== "string" || !PERSP_CAP_STATE.has(cap.state)) {
      return fail(`perspective.limits.capabilities[${i}].state: invalid state`);
    }
    if (cap.source !== "daemon-config") {
      return fail(`perspective.limits.capabilities[${i}].source: must be "daemon-config"`);
    }
  }
  if (!Array.isArray(limits.denied) || limits.denied.length > 3) {
    return fail("perspective.limits.denied: expected array of length <= 3");
  }
  for (let i = 0; i < limits.denied.length; i += 1) {
    const entry = limits.denied[i];
    if (!isRecord(entry)) return fail(`perspective.limits.denied[${i}]: expected object`);
    const denErr = checkClosedKeys(entry, ["code", "source"], new Set(["code", "source", "count"]), `perspective.limits.denied[${i}]`);
    if (denErr) return fail(denErr);
    if (entry.code === "SURFACE_READ_ONLY") {
      if (entry.source !== "surface" || hasOwn(entry, "count")) {
        return fail(`perspective.limits.denied[${i}]: invalid SURFACE_READ_ONLY pairing`);
      }
    } else if (entry.code === "CHECKOUT_HELD_BY_OTHER") {
      if (entry.source !== "checkout-lease" || hasOwn(entry, "count")) {
        return fail(`perspective.limits.denied[${i}]: invalid CHECKOUT_HELD_BY_OTHER pairing`);
      }
    } else if (entry.code === "PATHS_CLAIMED_BY_OTHERS") {
      if (entry.source !== "claim" || !hasOwn(entry, "count") || !isPerspCount(entry.count, 1)) {
        return fail(`perspective.limits.denied[${i}]: invalid PATHS_CLAIMED_BY_OTHERS pairing`);
      }
    } else {
      return fail(`perspective.limits.denied[${i}].code: invalid denied code`);
    }
  }

  // signals
  if (!isRecord(value.signals)) return fail("perspective.signals: expected object");
  const sigsErr = checkClosedKeys(value.signals, SIGNAL_NAMES, new Set(SIGNAL_NAMES), "perspective.signals");
  if (sigsErr) return fail(sigsErr);
  for (const name of SIGNAL_NAMES) {
    const signal = value.signals[name];
    if (!isRecord(signal)) return fail(`perspective.signals.${name}: expected object`);
    const sigErr = checkClosedKeys(
      signal,
      ["state", "source", "observed_at", "validity_from", "valid_until"],
      new Set(["state", "source", "observed_at", "validity_from", "valid_until", "items"]),
      `perspective.signals.${name}`,
    );
    if (sigErr) return fail(sigErr);
    if (typeof signal.state !== "string" || !SIGNAL_STATES.has(signal.state)) {
      return fail(`perspective.signals.${name}.state: must be fresh, stale, or unknown`);
    }
    const allowedSources = PERSP_SIGNAL_SOURCES[name];
    if (signal.source !== null && (typeof signal.source !== "string" || !allowedSources.has(signal.source))) {
      return fail(`perspective.signals.${name}.source: invalid source`);
    }
    if (signal.observed_at !== null && (typeof signal.observed_at !== "string" || !PERSP_UTC_TS_RE.test(signal.observed_at))) {
      return fail(`perspective.signals.${name}.observed_at: invalid UTC timestamp`);
    }
    if (signal.validity_from !== null && (typeof signal.validity_from !== "string" || !PERSP_VALIDITY_FROM.has(signal.validity_from))) {
      return fail(`perspective.signals.${name}.validity_from: invalid value`);
    }
    if (signal.valid_until !== null && (typeof signal.valid_until !== "string" || !PERSP_UTC_TS_RE.test(signal.valid_until))) {
      return fail(`perspective.signals.${name}.valid_until: invalid UTC timestamp`);
    }
    if (hasOwn(signal, "items")) {
      const items = signal.items;
      if (!isRecord(items)) return fail(`perspective.signals.${name}.items: expected object`);
      const itemsErr = checkClosedKeys(items, ["total", "fresh", "stale"], new Set(["total", "fresh", "stale"]), `perspective.signals.${name}.items`);
      if (itemsErr) return fail(itemsErr);
      if (!isPerspCount(items.total, 0) || !isPerspCount(items.fresh, 0) || !isPerspCount(items.stale, 0)) {
        return fail(`perspective.signals.${name}.items: counts must be valid integers`);
      }
    }
    if (signal.state === "fresh" || signal.state === "stale") {
      if (
        typeof signal.source !== "string" ||
        typeof signal.observed_at !== "string" ||
        typeof signal.validity_from !== "string" ||
        typeof signal.valid_until !== "string"
      ) {
        return fail(`perspective.signals.${name}: ${signal.state} signal requires source, observed_at, validity_from, valid_until`);
      }
    } else if (signal.valid_until !== null || signal.validity_from !== null) {
      return fail(`perspective.signals.${name}: unknown signal must have null validity_from and valid_until`);
    }
  }

  // context
  const context = value.context;
  if (!isRecord(context)) return fail("perspective.context: expected object");
  const ctxErr = checkClosedKeys(
    context,
    ["epistemic", "state", "trace", "delivered", "delivered_at"],
    new Set(["epistemic", "state", "trace", "delivered", "delivered_at"]),
    "perspective.context",
  );
  if (ctxErr) return fail(ctxErr);
  if (typeof context.epistemic !== "string" || !PERSP_EPISTEMIC_OBS.has(context.epistemic)) {
    return fail("perspective.context.epistemic: must be OBSERVED or UNKNOWN");
  }
  if (!Array.isArray(context.delivered) || context.delivered.length > 200) {
    return fail("perspective.context.delivered: expected array of length <= 200");
  }
  for (let i = 0; i < context.delivered.length; i += 1) {
    if (!isPerspTypedRef(context.delivered[i])) {
      return fail(`perspective.context.delivered[${i}]: invalid typed ref`);
    }
  }
  const ctxNullErr =
    checkPerspNullable(context.trace, isPerspId, "perspective.context.trace") ??
    checkPerspNullable(context.delivered_at, (v): v is string => typeof v === "string" && PERSP_TS_RE.test(v), "perspective.context.delivered_at");
  if (ctxNullErr) return fail(ctxNullErr);
  if (context.state === "unknown") {
    if (context.epistemic !== "UNKNOWN" || context.trace !== null || context.delivered.length !== 0 || context.delivered_at !== null) {
      return fail("perspective.context: unknown context requires UNKNOWN epistemic, null trace/delivered_at, and empty delivered");
    }
  } else if (context.state === "known") {
    if (context.epistemic !== "OBSERVED" || typeof context.trace !== "string" || typeof context.delivered_at !== "string") {
      return fail("perspective.context: known context requires OBSERVED epistemic, trace, and delivered_at");
    }
  } else {
    return fail('perspective.context.state: must be "known" or "unknown"');
  }

  // origin
  const origin = value.origin;
  if (!isRecord(origin)) return fail("perspective.origin: expected object");
  const origErr = checkClosedKeys(origin, ["producer", "producer_version", "channel"], new Set(["producer", "producer_version", "channel"]), "perspective.origin");
  if (origErr) return fail(origErr);
  if (!isPerspSafeText(origin.producer, 64)) return fail("perspective.origin.producer: invalid text");
  const pvErr = checkPerspNullable(origin.producer_version, (v): v is string => isPerspSafeText(v, 64), "perspective.origin.producer_version");
  if (pvErr) return fail(pvErr);
  if (typeof origin.channel !== "string" || !PERSP_CHANNELS.has(origin.channel)) {
    return fail("perspective.origin.channel: invalid channel");
  }

  // unknowns
  if (!Array.isArray(value.unknowns) || value.unknowns.length > 64) {
    return fail("perspective.unknowns: expected array of length <= 64");
  }
  for (let i = 0; i < value.unknowns.length; i += 1) {
    const u = value.unknowns[i];
    if (!isRecord(u)) return fail(`perspective.unknowns[${i}]: expected object`);
    const uErr = checkClosedKeys(u, ["field", "code"], new Set(["field", "code", "detail"]), `perspective.unknowns[${i}]`);
    if (uErr) return fail(uErr);
    if (typeof u.field !== "string" || !PERSP_UNKNOWN_FIELD_RE.test(u.field)) {
      return fail(`perspective.unknowns[${i}].field: invalid field path`);
    }
    if (typeof u.code !== "string" || !PERSP_UNKNOWN_CODES.has(u.code)) {
      return fail(`perspective.unknowns[${i}].code: invalid unknown code`);
    }
    if (hasOwn(u, "detail") && !isPerspSafeText(u.detail, 200, 1)) {
      return fail(`perspective.unknowns[${i}].detail: invalid detail text`);
    }
  }

  // optional perception
  if (hasOwn(value, "perception") && !isRecord(value.perception)) {
    return fail("perspective.perception: expected object");
  }
  return { ok: true, value: value as PerspectiveV1 };
}

export function validatePackageV1(value: unknown): ValidationResult<PackageV1> {
  if (!isRecord(value)) return fail("package: expected object");
  const required = [
    "schema", "id", "scope", "version", "digest", "origin",
    "dependencies", "requirements", "capabilities_requested", "content", "composition_points",
  ];
  const keyErr = checkClosedKeys(value, required, new Set(required), "package");
  if (keyErr) return fail(keyErr);
  if (value.schema !== "seif.package.v1") return fail('package.schema: expected "seif.package.v1"');
  if (!isId(value.id)) return fail("package.id: invalid id");
  const scopeErr = validateScope(value.scope, "package.scope");
  if (scopeErr) return fail(scopeErr);
  if (!isNonEmptyText(value.version)) return fail("package.version: invalid text");
  if (!isDigest(value.digest)) return fail("package.digest: invalid sha256 digest");

  if (!isRecord(value.origin)) return fail("package.origin: expected object");
  const originErr = checkClosedKeys(value.origin, ["source", "license"], new Set(["source", "license"]), "package.origin");
  if (originErr) return fail(originErr);
  const srcErr = checkObjectRef(value.origin.source, "package.origin.source", true);
  if (srcErr) return fail(srcErr);
  if (!isNonEmptyText(value.origin.license)) return fail("package.origin.license: invalid text");

  for (const [field, pinned] of [
    ["dependencies", true],
    ["requirements", true],
    ["capabilities_requested", false],
  ] as const) {
    const arr = value[field];
    if (!Array.isArray(arr)) return fail(`package.${field}: expected array`);
    const keys: Buffer[][] = [];
    for (let i = 0; i < arr.length; i += 1) {
      const err = checkObjectRef(arr[i], `package.${field}[${i}]`, pinned);
      if (err) return fail(err);
      keys.push(refOrderKey(arr[i] as ObjectRefV1));
    }
    const orderErr = assertSortedUnique(keys, `package.${field}`);
    if (orderErr) return fail(orderErr);
  }

  if (!Array.isArray(value.content) || value.content.length < 1) {
    return fail("package.content: expected non-empty array");
  }
  const contentKeys: Buffer[][] = [];
  for (let i = 0; i < value.content.length; i += 1) {
    const item = value.content[i];
    if (!isRecord(item)) return fail(`package.content[${i}]: expected object`);
    const cErr = checkClosedKeys(
      item,
      ["ref", "media_type", "digest", "size_bytes"],
      new Set(["ref", "media_type", "digest", "size_bytes"]),
      `package.content[${i}]`,
    );
    if (cErr) return fail(cErr);
    const refErr = checkObjectRef(item.ref, `package.content[${i}].ref`);
    if (refErr) return fail(refErr);
    if (typeof item.media_type !== "string" || !MEDIA_TYPE_RE.test(item.media_type)) {
      return fail(`package.content[${i}].media_type: invalid media type`);
    }
    if (!isDigest(item.digest)) return fail(`package.content[${i}].digest: invalid sha256 digest`);
    if (typeof item.size_bytes !== "number" || !Number.isSafeInteger(item.size_bytes) || item.size_bytes < 0) {
      return fail(`package.content[${i}].size_bytes: invalid integer`);
    }
    contentKeys.push(refOrderKey(item.ref as ObjectRefV1));
  }
  const contentOrderErr = assertSortedUnique(contentKeys, "package.content");
  if (contentOrderErr) return fail(contentOrderErr);

  if (!Array.isArray(value.composition_points)) return fail("package.composition_points: expected array");
  const cpKeys: Buffer[][] = [];
  for (let i = 0; i < value.composition_points.length; i += 1) {
    const pt = value.composition_points[i];
    if (!isRecord(pt)) return fail(`package.composition_points[${i}]: expected object`);
    const pErr = checkClosedKeys(
      pt,
      ["id", "kind", "ref", "cardinality"],
      new Set(["id", "kind", "ref", "cardinality"]),
      `package.composition_points[${i}]`,
    );
    if (pErr) return fail(pErr);
    if (!isId(pt.id)) return fail(`package.composition_points[${i}].id: invalid id`);
    if (!isNonEmptyText(pt.kind)) return fail(`package.composition_points[${i}].kind: invalid text`);
    const refErr = checkObjectRef(pt.ref, `package.composition_points[${i}].ref`);
    if (refErr) return fail(refErr);
    if (pt.cardinality !== "one" && pt.cardinality !== "many") {
      return fail(`package.composition_points[${i}].cardinality: must be "one" or "many"`);
    }
    cpKeys.push([Buffer.from(pt.id, "utf8")]);
  }
  const cpOrderErr = assertSortedUnique(cpKeys, "package.composition_points");
  if (cpOrderErr) return fail(cpOrderErr);
  if (computeDocumentDigestV1(value) !== value.digest) return fail("package.digest: JCS digest mismatch");
  return { ok: true, value: value as PackageV1 };
}

export function validateCompositionV1(value: unknown): ValidationResult<CompositionV1> {
  if (!isRecord(value)) return fail("composition: expected object");
  const required = [
    "schema", "id", "scope", "version", "digest", "target_ref",
    "project_ref", "composition_lock", "build_profile_ref", "members",
  ];
  const keyErr = checkClosedKeys(value, required, new Set(required), "composition");
  if (keyErr) return fail(keyErr);
  if (value.schema !== "seif.composition.v1") {
    return fail('composition.schema: expected "seif.composition.v1"');
  }
  if (!isId(value.id)) return fail("composition.id: invalid id");
  const scopeErr = validateScope(value.scope, "composition.scope");
  if (scopeErr) return fail(scopeErr);
  if (!isNonEmptyText(value.version)) return fail("composition.version: invalid text");
  if (!isDigest(value.digest)) return fail("composition.digest: invalid sha256 digest");

  const targetErr = checkObjectRef(value.target_ref, "composition.target_ref");
  if (targetErr) return fail(targetErr);
  const projectErr = checkObjectRef(value.project_ref, "composition.project_ref", true);
  if (projectErr) return fail(projectErr);
  if ((value.project_ref as ObjectRefV1).kind !== "project") {
    return fail('composition.project_ref.kind: expected "project"');
  }
  if (!isRecord(value.composition_lock)) return fail("composition.composition_lock: expected object");
  const lockErr = checkClosedKeys(
    value.composition_lock,
    ["schema", "digest"],
    new Set(["schema", "digest"]),
    "composition.composition_lock",
  );
  if (lockErr) return fail(lockErr);
  if (value.composition_lock.schema !== "seif.runtime.source-composition-lock.v1") {
    return fail("composition.composition_lock.schema: unexpected schema");
  }
  if (!isDigest(value.composition_lock.digest)) {
    return fail("composition.composition_lock.digest: invalid sha256 digest");
  }
  if (value.build_profile_ref !== null) {
    const bpErr = checkObjectRef(value.build_profile_ref, "composition.build_profile_ref", true);
    if (bpErr) return fail(bpErr);
  }
  if (!Array.isArray(value.members) || value.members.length < 1) {
    return fail("composition.members: expected non-empty array");
  }
  const orderKeys: Buffer[][] = [];
  for (let i = 0; i < value.members.length; i += 1) {
    const m = value.members[i];
    if (!isRecord(m)) return fail(`composition.members[${i}]: expected object`);
    const mErr = checkClosedKeys(
      m,
      ["package_ref", "composition_point_id", "target_ref"],
      new Set(["package_ref", "composition_point_id", "target_ref"]),
      `composition.members[${i}]`,
    );
    if (mErr) return fail(mErr);
    const pRefErr = checkObjectRef(m.package_ref, `composition.members[${i}].package_ref`, true);
    if (pRefErr) return fail(pRefErr);
    if ((m.package_ref as ObjectRefV1).kind !== "package") {
      return fail(`composition.members[${i}].package_ref.kind: expected "package"`);
    }
    if (!isId(m.composition_point_id)) {
      return fail(`composition.members[${i}].composition_point_id: invalid id`);
    }
    const tRefErr = checkObjectRef(m.target_ref, `composition.members[${i}].target_ref`);
    if (tRefErr) return fail(tRefErr);
    orderKeys.push([
      ...refOrderKey(m.package_ref as ObjectRefV1),
      Buffer.from(m.composition_point_id, "utf8"),
      Buffer.from(jcs(m.target_ref as Json), "utf8"),
    ]);
  }
  const orderErr = assertSortedUnique(orderKeys, "composition.members");
  if (orderErr) return fail(orderErr);
  if (computeDocumentDigestV1(value) !== value.digest) return fail("composition.digest: JCS digest mismatch");
  return { ok: true, value: value as CompositionV1 };
}
