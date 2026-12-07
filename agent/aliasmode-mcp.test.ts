import { expect, test } from "bun:test";
import { runAgentHelper } from "./aliasmode-mcp.ts";

async function capture(argv: string[]): Promise<{ output: string; exitCode: number | undefined }> {
  let output = "";
  const originalWrite = process.stdout.write;
  const originalExitCode = process.exitCode;
  process.stdout.write = ((chunk: string | Uint8Array) => {
    output += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8");
    return true;
  }) as typeof process.stdout.write;
  process.exitCode = undefined;
  try {
    await runAgentHelper(argv);
    return { output, exitCode: typeof process.exitCode === "number" ? process.exitCode : undefined };
  } finally {
    process.stdout.write = originalWrite;
    process.exitCode = originalExitCode;
  }
}

test("aliasmode-mcp reports its version through the local helper", async () => {
  const result = await capture(["version"]);
  expect(result.exitCode).toBeUndefined();
  expect(JSON.parse(result.output)).toMatchObject({ ok: true, result: { version: expect.any(String) } });
});

test("remote-mcp is no longer an available subcommand", async () => {
  const result = await capture(["remote-mcp"]);
  expect(result.exitCode).toBe(1);
  expect(JSON.parse(result.output)).toMatchObject({ ok: false, error: "unknown AliasMode MCP command: remote-mcp" });
});
