#!/usr/bin/env node
"use strict";

const { spawnSync } = require("child_process");
const path = require("path");

const PLATFORM_MAP = {
  "win32-x64": "@auth-switch/win32-x64",
  "darwin-arm64": "@auth-switch/darwin-arm64",
  "darwin-x64": "@auth-switch/darwin-x64",
  "linux-x64": "@auth-switch/linux-x64",
  "linux-arm64": "@auth-switch/linux-arm64",
};

const key = `${process.platform}-${process.arch}`;
const pkg = PLATFORM_MAP[key];
if (!pkg) {
  console.error(`auth-switch: unsupported platform ${key}`);
  process.exit(1);
}

const binName = process.platform === "win32" ? "asw.exe" : "asw";
let binPath;
try {
  const pkgDir = path.dirname(require.resolve(`${pkg}/package.json`));
  binPath = path.join(pkgDir, "bin", binName);
} catch {
  console.error(`auth-switch: native binary package ${pkg} is not installed.`);
  process.exit(1);
}

const res = spawnSync(binPath, process.argv.slice(2), { stdio: "inherit" });
process.exit(res.status === null ? 1 : res.status);
