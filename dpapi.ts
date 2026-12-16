/**
 * Windows DPAPI checks for Chromium's cookie key. Chromium stores the key in the
 * profile's root Local State, protected for the Windows account that wrote it;
 * another account cannot decrypt it, so that profile's saved cookies are lost.
 */

import { readFileSync } from "node:fs";
import { dlopen, FFIType, ptr, toArrayBuffer } from "bun:ffi";

/** Base64 DPAPI blob (without the "DPAPI" prefix) from a Local State file, or null. */
export function localStateDpapiKey(path: string): string | null {
  let encoded: unknown;
  try { encoded = JSON.parse(readFileSync(path, "utf8"))?.os_crypt?.encrypted_key; } catch {}
  const bytes = typeof encoded === "string" ? Buffer.from(encoded, "base64") : Buffer.alloc(0);
  if (bytes.length <= 5 || bytes.subarray(0, 5).toString() !== "DPAPI") return null;
  return bytes.subarray(5).toString("base64");
}

// One line per key: 1 = decrypted, 0 = DPAPI refused it, e = the check itself failed.
const UNPROTECT_SCRIPT = "Add-Type -AssemblyName System.Security;" +
  "$k=ConvertFrom-Json ([Console]::In.ReadToEnd());foreach($v in $k){try{" +
  "[Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($v),$null,[Security.Cryptography.DataProtectionScope]::CurrentUser)|Out-Null;'1'" +
  "}catch{if($_.Exception -is [Security.Cryptography.CryptographicException] -or $_.Exception.InnerException -is [Security.Cryptography.CryptographicException]){'0'}else{'e'}}}";

const BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

let windowsDpapiApi: {
  CryptUnprotectData: (
    pDataIn: ReturnType<typeof ptr>,
    ppszDataDescr: null,
    pOptionalEntropy: null,
    pvReserved: null,
    pPromptStruct: null,
    dwFlags: number,
    pDataOut: ReturnType<typeof ptr>,
  ) => number;
  LocalFree: (hMem: any) => any;
} | null | undefined;

function getWindowsDpapiApi() {
  if (windowsDpapiApi !== undefined) return windowsDpapiApi;
  if (process.platform !== "win32" || process.arch !== "x64") {
    windowsDpapiApi = null;
    return null;
  }
  try {
    const crypt32 = dlopen("crypt32.dll", {
      CryptUnprotectData: {
        args: [FFIType.ptr, FFIType.ptr, FFIType.ptr, FFIType.ptr, FFIType.ptr, FFIType.u32, FFIType.ptr],
        returns: FFIType.i32,
      },
    });
    const kernel32 = dlopen("kernel32.dll", {
      LocalFree: { args: [FFIType.ptr], returns: FFIType.ptr },
    });
    windowsDpapiApi = {
      CryptUnprotectData: crypt32.symbols.CryptUnprotectData as any,
      LocalFree: kernel32.symbols.LocalFree as any,
    };
  } catch {
    windowsDpapiApi = null;
  }
  return windowsDpapiApi;
}

/**
 * Native Windows DPAPI decrypt check via `crypt32.dll` (`CryptUnprotectData` + `LocalFree`).
 * Runs in <0.2 ms instead of spawning PowerShell + .NET CLR (~1,033 ms).
 * Returns `undefined` when FFI is unavailable so callers fall back to PowerShell.
 */
function dpapiKeysReadableNative(keys: string[]): boolean[] | null | undefined {
  const api = getWindowsDpapiApi();
  if (!api) return undefined;
  try {
    const results: boolean[] = [];
    // DATA_BLOB on Win64: { DWORD cbData (offset 0), padding (4B), BYTE* pbData (offset 8) } = 16 bytes
    const inBlob = new Uint8Array(16);
    const inView = new DataView(inBlob.buffer);
    const outBlob = new Uint8Array(16);
    const outView = new DataView(outBlob.buffer);

    for (const rawKey of keys) {
      if (typeof rawKey !== "string") return null;
      const compact = rawKey.replace(/\s+/g, "");
      if (!BASE64_RE.test(compact)) return null;
      const decoded = Buffer.from(compact, "base64");
      if (decoded.byteLength === 0) {
        results.push(false);
        continue;
      }
      const bytes = new Uint8Array(decoded.buffer, decoded.byteOffset, decoded.byteLength);
      inView.setUint32(0, bytes.byteLength, true);
      inView.setBigUint64(8, BigInt(ptr(bytes)), true);
      outBlob.fill(0);
      const ok = api.CryptUnprotectData(ptr(inBlob), null, null, null, null, 0x01 /* CRYPTPROTECT_UI_FORBIDDEN */, ptr(outBlob));
      // Keep input/output buffers rooted across the FFI call (prevents JSC GC UAF).
      void bytes.byteLength;
      void inBlob.byteLength;
      if (ok !== 0) {
        const outLen = outView.getUint32(0, true);
        const outPtr = Number(outView.getBigUint64(8, true));
        if (outPtr) {
          if (outLen > 0) {
            // Scrub decrypted cookie-key plaintext from native heap before freeing (defense in depth).
            try { new Uint8Array(toArrayBuffer(outPtr as any, 0, outLen)).fill(0); } catch {}
          }
          api.LocalFree(outPtr as any);
        }
        results.push(true);
      } else {
        results.push(false);
      }
    }
    return results;
  } catch {
    return undefined;
  }
}

/**
 * Per key, whether this Windows account can decrypt it. Null when the check
 * cannot answer (not Windows, PowerShell failure, or timeout).
 */
export async function dpapiKeysReadable(keys: string[], timeoutMs = 60_000): Promise<boolean[] | null> {
  if (process.platform !== "win32") return null;
  if (!keys.length) return [];
  const nativeResult = dpapiKeysReadableNative(keys);
  if (nativeResult !== undefined) return nativeResult;
  try {
    const child = Bun.spawn(["powershell", "-NoProfile", "-NonInteractive", "-Command", UNPROTECT_SCRIPT], {
      stdin: new Blob([JSON.stringify(keys)]), stdout: "pipe", stderr: "ignore",
    });
    const timer = setTimeout(() => { try { child.kill(); } catch {} }, Math.max(1, timeoutMs));
    const [raw, exitCode] = await Promise.all([new Response(child.stdout).text(), child.exited])
      .finally(() => clearTimeout(timer));
    const lines = raw.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
    if (exitCode !== 0 || lines.length !== keys.length || lines.some((line) => line !== "0" && line !== "1")) return null;
    return lines.map((line) => line === "1");
  } catch {
    return null;
  }
}
