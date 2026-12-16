/**
 * "New identity", like Mullvad Browser's: a profile gets fresh cookies and a fresh fingerprint.
 * Its whole browser data folder on this computer (cookies, logins, history, bookmarks, saved
 * passwords, cache, site storage, add-ons installed in the browser) and saved session are deleted, and it
 * gets a new seed, screen and hardware on the same system, engine and runtime. Name, folder,
 * proxy, notes, tags, login details and extensions stay. An open profile is closed, reset and
 * opened again; a closed one stays closed. There is no undo.
 */

import { freshIdentity } from "./create.ts";
import { waitForHostGpu } from "./host-gpu.ts";
import type { Launcher } from "./launcher.ts";
import { assertSafeProfileId } from "./profile-id.ts";
import type { ProfileStore } from "./store.ts";
import type { Profile } from "./types.ts";

export interface NewIdentityDeps {
  launcher: Pick<Launcher, "start" | "stop" | "resetUserData" | "resetUserDataRefusal">;
  store: ProfileStore;
  /** True while a script run has the profile queued or running. */
  scriptBusy?: (profileId: string) => boolean;
}

export interface NewIdentityResult {
  profileId: string;
  reopened: boolean;
  warning?: string;
}

export class NewIdentityError extends Error {
  constructor(message: string, readonly status: number) {
    super(message);
    this.name = "NewIdentityError";
  }
}

export function newIdentityErrorStatus(error: unknown): number {
  return error instanceof NewIdentityError ? error.status : 500;
}

export async function startNewIdentity(deps: NewIdentityDeps, profileId: string): Promise<NewIdentityResult> {
  const { launcher, store } = deps;
  try {
    assertSafeProfileId(profileId);
  } catch (error) {
    throw new NewIdentityError(error instanceof Error ? error.message : String(error), 400);
  }
  // The run owns that browser; closing it under the script would leave its next open unowned.
  if (deps.scriptBusy?.(profileId)) throw new NewIdentityError("A script is using this profile; stop it first", 409);
  const launch = store.getLaunch(profileId);
  const headless = launch?.headless !== undefined ? { headless: launch.headless } : {};
  await waitForHostGpu();
  const seeds = new Set(store.listProfiles().map((profile) => profile.fingerprintSeed));
  const fresh = (profile: Profile) => freshIdentity(profile, (seed) => seeds.has(seed));
  const refusal = launcher.resetUserDataRefusal(profileId);
  if (refusal) throw new NewIdentityError(refusal, 409);
  const profile = store.getProfile(profileId);
  if (!profile) throw new NewIdentityError("no such profile", 404);
  if (launch && !(await launcher.stop(profileId, launch))) throw new NewIdentityError("browser teardown unconfirmed", 500);
  // Browser data first: a profile left with a new fingerprint and its old cookies would link the two.
  await launcher.resetUserData(profileId);
  store.resetIdentity(fresh(profile));

  if (!launch) return { profileId, reopened: false };
  try {
    await launcher.start(profileId, [], headless);
    return { profileId, reopened: true };
  } catch (error) {
    return {
      profileId,
      reopened: false,
      warning: `The new identity is ready, but the profile did not open again: ${error instanceof Error ? error.message : String(error)}`,
    };
  }
}
