/**
 * The GPU vendor of this computer, which new profiles keep to (GPU-family rule): a profile that
 * claims another vendor's GPU draws its pages on this one, and a site can compare the two.
 */
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { dlopen, FFIType, ptr } from "bun:ffi";
import { intelMacGraphicsVendor } from "./firefox-config.ts";

export type GpuVendor = "nvidia" | "intel" | "amd" | "apple" | "qualcomm";

// PCI vendor ids. Virtual and server display adapters (Hyper-V, VMware, VirtualBox, QEMU, ASPEED)
// have none here: such a computer draws in software and has no GPU family.
const PCI_VENDORS: Record<string, GpuVendor> = { "10de": "nvidia", "8086": "intel", "1002": "amd", "1022": "amd", "5143": "qualcomm" };

/** One display adapter from `Win32_VideoController`. */
interface WindowsAdapter { PNPDeviceID?: unknown; CurrentHorizontalResolution?: unknown }

/**
 * The vendor of the adapter Chrome and Firefox draw on, from `Get-CimInstance Win32_VideoController`
 * as JSON: the one that drives a display, as the integrated GPU does in a laptop with two.
 */
export function windowsGpuVendor(json: string): GpuVendor | undefined {
  let parsed: unknown;
  try { parsed = JSON.parse(json); } catch { return undefined; }
  const adapters = (Array.isArray(parsed) ? parsed : [parsed]) as WindowsAdapter[];
  const vendorOf = (adapter: WindowsAdapter): GpuVendor | undefined => {
    const id = String(adapter?.PNPDeviceID ?? "").toUpperCase();
    if (/^ACPI\\QCOM/.test(id)) return "qualcomm";
    return PCI_VENDORS[/^PCI\\VEN_([0-9A-F]{4})/.exec(id)?.[1]?.toLowerCase() ?? ""];
  };
  const known = adapters.filter((adapter) => vendorOf(adapter));
  const active = known.find((adapter) => Number(adapter.CurrentHorizontalResolution) > 0);
  return vendorOf(active ?? known[0]!);
}

/** The vendor of the boot display GPU, or of the first GPU, under /sys/class/drm. */
export function linuxGpuVendor(drm = "/sys/class/drm", read = (path: string) => readFileSync(path, "utf8")): GpuVendor | undefined {
  let cards: string[];
  try { cards = readdirSync(drm).filter((name) => /^card\d+$/.test(name)).sort(); } catch { return undefined; }
  const vendors = cards.flatMap((card) => {
    try {
      const vendor = PCI_VENDORS[read(join(drm, card, "device", "vendor")).trim().replace(/^0x/, "").toLowerCase()];
      let boot = false;
      try { boot = read(join(drm, card, "device", "boot_vga")).trim() === "1"; } catch {}
      return vendor ? [{ vendor, boot }] : [];
    } catch {
      return [];
    }
  });
  return (vendors.find((card) => card.boot) ?? vendors[0])?.vendor;
}

/** How long one detection command may run before the vendor counts as not read yet. */
const DETECT_TIMEOUT_MS = 15_000;

/** A command's output, without blocking the event loop. Throws when it runs out of time or fails. */
export async function spawnText(command: string[]): Promise<string> {
  const child = Bun.spawn(command, { stdout: "pipe", stderr: "ignore", windowsHide: true, timeout: DETECT_TIMEOUT_MS });
  const [text, code] = await Promise.all([new Response(child.stdout).text(), child.exited]);
  if (child.signalCode) throw new Error("GPU detection timed out");
  if (code !== 0) throw new Error(`GPU detection exited with code ${code}`);
  return text;
}

let windowsDisplayApi: {
  EnumDisplayDevicesW: (
    lpDevice: null,
    iDevNum: number,
    lpDisplayDevice: ReturnType<typeof ptr>,
    dwFlags: number,
  ) => number;
} | null | undefined;

function getWindowsDisplayApi() {
  if (windowsDisplayApi !== undefined) return windowsDisplayApi;
  if (process.platform !== "win32" || process.arch !== "x64") {
    windowsDisplayApi = null;
    return null;
  }
  try {
    const user32 = dlopen("user32.dll", {
      EnumDisplayDevicesW: {
        args: [FFIType.ptr, FFIType.u32, FFIType.ptr, FFIType.u32],
        returns: FFIType.i32,
      },
    });
    windowsDisplayApi = user32.symbols as unknown as NonNullable<typeof windowsDisplayApi>;
  } catch {
    windowsDisplayApi = null;
  }
  return windowsDisplayApi;
}

/**
 * Native Windows GPU vendor detection via `user32.dll` (`EnumDisplayDevicesW`).
 * Runs in <0.2 ms instead of spawning PowerShell `Get-CimInstance Win32_VideoController` (~905 ms).
 * Returns `null` when FFI is unavailable or returns zero devices so callers fall back to PowerShell.
 */
function detectWindowsGpuNative(): { vendor: GpuVendor | undefined } | null {
  const api = getWindowsDisplayApi();
  if (!api) return null;
  try {
    // DISPLAY_DEVICEW: cb (4 @ 0), DeviceName[32] (64 @ 4), DeviceString[128] (256 @ 68),
    // StateFlags (4 @ 324), DeviceID[128] (256 @ 328), DeviceKey[128] (256 @ 584) -> total 840 bytes.
    const buf = new Uint8Array(840);
    const view = new DataView(buf.buffer);
    const adapters: Array<{ pnpId: string; primary: boolean; attached: boolean }> = [];
    for (let i = 0; i < 64; i++) {
      buf.fill(0);
      view.setUint32(0, 840, true);
      const ok = api.EnumDisplayDevicesW(null, i, ptr(buf), 0);
      if (!ok) break;
      const stateFlags = view.getUint32(324, true);
      if ((stateFlags & 0x8 /* DISPLAY_DEVICE_MIRRORING_DRIVER */) !== 0) continue;
      const rawId = Buffer.from(buf.buffer, 328, 256).toString("utf16le");
      const end = rawId.indexOf("\0");
      const pnpId = (end < 0 ? rawId : rawId.slice(0, end)).trim();
      if (!pnpId) continue;
      adapters.push({
        pnpId,
        primary: (stateFlags & 0x4 /* DISPLAY_DEVICE_PRIMARY_DEVICE */) !== 0,
        attached: (stateFlags & 0x1 /* DISPLAY_DEVICE_ATTACHED_TO_DESKTOP */) !== 0,
      });
    }
    if (adapters.length === 0) return null;
    // Prefer primary desktop display -> any attached display -> first known hardware GPU.
    adapters.sort((a, b) => Number(b.primary) - Number(a.primary) || Number(b.attached) - Number(a.attached));
    const jsonPayload = adapters.map((a) => ({
      PNPDeviceID: a.pnpId,
      CurrentHorizontalResolution: a.attached ? 1 : 0,
    }));
    return { vendor: windowsGpuVendor(JSON.stringify(jsonPayload)) };
  } catch {
    return null;
  }
}

/** Detect this computer's GPU vendor. Undefined when it has none that a GPU family covers; rejects when it could not be read. */
export async function detectHostGpu(
  platform: NodeJS.Platform = process.platform,
  arch: string = process.arch,
  run?: (command: string[]) => Promise<string>,
): Promise<GpuVendor | undefined> {
  const exec = run ?? spawnText;
  if (platform === "darwin") {
    if (arch === "arm64") return "apple";
    return intelMacGraphicsVendor(await exec(["/usr/sbin/system_profiler", "SPDisplaysDataType", "-json"]));
  }
  if (platform === "linux") return linuxGpuVendor();
  if (platform === "win32") {
    if (!run && process.platform === "win32") {
      const native = detectWindowsGpuNative();
      if (native) return native.vendor;
    }
    // The full path also works when PATH has no PowerShell folder.
    const powershell = join(process.env.SystemRoot || "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
    const script = "Get-CimInstance Win32_VideoController -ErrorAction Stop | Select-Object PNPDeviceID, CurrentHorizontalResolution | ConvertTo-Json -Compress";
    return windowsGpuVendor(await exec([powershell, "-NoProfile", "-NonInteractive", "-Command", script]));
  }
  return undefined;
}

let known: { vendor: GpuVendor | undefined } | undefined;
let reading: Promise<GpuVendor | undefined> | undefined;

/**
 * Read this computer's GPU vendor once per app run; a new profile waits for it. A failed or timed-out
 * read gives undefined (the profile stores no GPU decision) and is not kept, so the next one reads again.
 */
export function waitForHostGpu(detect: () => Promise<GpuVendor | undefined> = detectHostGpu): Promise<GpuVendor | undefined> {
  if (known) return Promise.resolve(known.vendor);
  reading ??= detect().then(
    (vendor) => (known = { vendor }).vendor,
    () => undefined,
  ).finally(() => { reading = undefined; });
  return reading;
}

/** This computer's GPU vendor once read, else undefined (and the read starts). */
export function hostGpuVendor(): GpuVendor | undefined {
  if (!known) void waitForHostGpu();
  return known?.vendor;
}

/** Tests only: forget the read vendor. */
export function resetHostGpuForTest(): void {
  known = undefined;
  reading = undefined;
}
