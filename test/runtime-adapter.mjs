import { createObservationEvidence } from "../dist/index.js";

// External-consumer-shaped adapter: Core accepts the resolved handle contract,
// but imports no application runtime types.
export function observationFromContextHandle(handle, measured = { ready: true }) {
  const snapshot = handle.snapshot ?? handle;
  const store = snapshot.store_identity ?? {};
  const sourceAnchors = {
    git: typeof store.git_head === "string"
      ? { status: "known", value: store.git_head }
      : { status: "unknown" },
    observed_source_root: store.observed_source_root === "UNKNOWN" || store.observed_source_root === undefined
      ? { status: "unknown" }
      : { status: "known", value: store.observed_source_root },
    binary: snapshot.binary_identity
      ? { status: "known", value: snapshot.binary_identity }
      : { status: "unknown" },
    pod_composition: snapshot.composition_revision
      ? { status: "known", value: snapshot.composition_revision }
      : { status: "unknown" },
  };
  return createObservationEvidence({
    workspaceId: snapshot.home_workspace_id,
    classification: "INTERNAL",
    observation: {
      observationId: `obs_${snapshot.home_workspace_id}`,
      observationType: "runtime_context",
      observerRef: "runtime-adapter:fixture",
      subjectRef: snapshot.home_workspace_id,
      sourceRevision: store.git_head ?? "runtime-frame:unknown",
      sourceAnchors,
      measured,
      method: "context-handle-snapshot",
      observedAt: "2026-08-24T20:00:00.000Z",
      completeness: store.git_clean === false ? "insufficiently_observed" : "complete",
      limits: store.git_clean === false ? ["observed_source_root unavailable"] : [],
      contextRefs: {
        ...(snapshot.pod_id ? { pod: snapshot.pod_id } : {}),
        ...(snapshot.objective ? { objective: snapshot.objective } : {}),
      },
    },
  });
}
