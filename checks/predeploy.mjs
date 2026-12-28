// wrangler runs this before it builds the Worker (wrangler.jsonc, build.command) and
// stops if it fails. Production only ever gets what is on GitHub's main: a deploy from
// another branch once wiped fixes that had been live for six weeks but never merged.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";

// Production is this database. A copy hosted by someone else has its own id in
// wrangler.jsonc, and deploys freely.
const PRODUCTION = "233ab177-47aa-425e-a03c-39a459363d72";

const git = (...args) => execFileSync("git", args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();

function problem() {
  if (process.env.WRANGLER_COMMAND === "dev") return null; // set by wrangler; dev never replaces the live Worker
  if (!readFileSync("wrangler.jsonc", "utf8").includes(PRODUCTION)) return null;
  if (git("status", "--porcelain", "--untracked-files=no")) return "there are uncommitted changes";
  git("fetch", "--quiet", "origin", "main");
  const [here, main] = [git("rev-parse", "HEAD"), git("rev-parse", "FETCH_HEAD")];
  return here === main ? null : `this is ${here.slice(0, 7)}, but main on GitHub is ${main.slice(0, 7)}`;
}

let why;
try {
  why = problem();
} catch (e) {
  why = `could not compare with GitHub: ${String(e.stderr || e.message).trim()}`;
}
if (why) {
  console.error(`Deploy refused: ${why}. Merge to main, push, then deploy from main.`);
  process.exit(1);
}
