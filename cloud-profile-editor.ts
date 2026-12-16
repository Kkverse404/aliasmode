// Temporary compatibility shim for mihomo.test.ts (owned by perf-engine); delete after migrating mihomo.test.ts to ./profile-edit.ts.
export { applyProfileEdits, ProfileEditError as CloudProfileEditorError, type ApplyProfileEditsOptions } from "./profile-edit.ts";
