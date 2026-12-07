import { isSafeProfileId } from "./profile-id.ts";
import type { Launcher } from "./launcher.ts";
import type { ProfileStore } from "./store.ts";

export interface TrashProfileView {
  id: string;
  name: string;
  group: string;
  trashedAt: number;
  canRestore: boolean;
  canPurge: boolean;
}

export interface TrashMutationResult {
  ok: true;
  results: Array<{ id: string; status: "restored" | "purged" | "failed"; code?: string }>;
}

export async function handleTrashRequest(req: Request, store: ProfileStore, launcher: Launcher): Promise<Response> {
  const json = (body: unknown, status = 200) => Response.json(body, { status, headers: { "Cache-Control": "no-store" } });
  try {
    const profiles: TrashProfileView[] = store.listTrashed().map((p) => ({ ...p, canRestore: true, canPurge: true }));
    const path = new URL(req.url).pathname;
    if (req.method === "GET" && path === "/ui/api/trash") return json({ ok: true, profiles });
    if (req.method !== "POST" || !["/ui/api/trash/restore", "/ui/api/trash/purge"].includes(path)) return json({ ok: false, error: "Unknown Trash operation" }, 404);
    const body = await req.json();
    if (!Array.isArray(body?.ids) || !body.ids.length || body.ids.some((id: unknown) => typeof id !== "string" || !isSafeProfileId(id))) return json({ ok: false, error: "Select profiles in Trash" }, 400);
    const purge = path.endsWith("/purge");
    const byId = new Map(profiles.map((p) => [p.id, p]));
    const ids = [...new Set<string>(body.ids)];
    const results: TrashMutationResult["results"] = [];
    for (const id of ids) {
      if (req.signal.aborted) {
        results.push({ id, status: "failed", code: "cancelled" });
        continue;
      }
      if (!byId.has(id)) {
        results.push({ id, status: "failed", code: "not_in_trash" });
        continue;
      }
      await launcher.cacheCleanupSettled(id);
      if (launcher.profileDeletionBlocked(id)) {
        results.push({ id, status: "failed", code: "profile_open" });
        continue;
      }
      try {
        if (purge) {
          if (!store.isTrashed(id)) {
            results.push({ id, status: "failed", code: "not_in_trash" });
            continue;
          }
          if (!launcher.removeUserDataDir(id)) throw new Error("cleanup refused");
          store.deleteProfile(id);
        } else if (!store.restoreProfile(id)) {
          results.push({ id, status: "failed", code: "not_in_trash" });
          continue;
        }
        results.push({ id, status: purge ? "purged" : "restored" });
      } catch {
        results.push({ id, status: "failed", code: "operation_failed" });
      }
    }
    return json({ ok: true, results } satisfies TrashMutationResult);
  } catch {
    return json({ ok: false, error: "Trash could not be updated. Refresh and try again." }, 500);
  }
}
