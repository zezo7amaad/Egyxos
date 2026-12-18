import { spawnSync } from "node:child_process";
import { loadConfig, resolveStoragePath } from "./config.js";
import type { DoctorCheck } from "./types.js";

function commandExists(tool: string): boolean {
  const cmd = process.platform === "win32" ? "where" : "which";
  const result = spawnSync(cmd, [tool], { encoding: "utf8" });
  return result.status === 0;
}

export function runDoctor(): { status: string; checks: DoctorCheck[] } {
  const config = loadConfig();
  const checks: DoctorCheck[] = [
    { name: "Runtime", ok: Boolean(process.version), details: `Node ${process.version}` },
    { name: "Database", ok: true, details: `Storage root: ${resolveStoragePath()}` },
    { name: "Configuration", ok: Boolean(config), details: `Project: ${config.project}` },
    {
      name: "AI Provider",
      ok: config.provider !== "gemini" || Boolean(process.env.GEMINI_API_KEY),
      details: config.provider === "gemini"
        ? (process.env.GEMINI_API_KEY ? `Gemini model: ${config.model}` : "Missing GEMINI_API_KEY")
        : `Provider: ${config.provider}`,
    },
    { name: "Egyxos Live Service Probe", ok: commandExists("httpx"), details: commandExists("httpx") ? "External adapter ready" : "Using native Python platform engine" },
    { name: "Egyxos Endpoint Crawler", ok: commandExists("katana"), details: commandExists("katana") ? "External adapter ready" : "Using native Python platform engine" },
    { name: "Egyxos Exposure Path Finder", ok: commandExists("ffuf"), details: commandExists("ffuf") ? "External adapter ready" : "Using native Python platform engine" },
    { name: "Egyxos Vulnerability Engine", ok: commandExists("nuclei"), details: commandExists("nuclei") ? "External adapter ready" : "Using native Python platform engine" },
    { name: "Egyxos Surface Recon", ok: commandExists("subfinder"), details: commandExists("subfinder") ? "External adapter ready" : "Using native Python platform engine" },
  ];

  const failing = checks.filter((check) => !check.ok).length;
  return {
    status: failing > 0 ? "READY WITH WARNINGS" : "READY",
    checks,
  };
}
