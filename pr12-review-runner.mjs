import {
  readFileSync, lstatSync, openSync, writeFileSync, fsyncSync, closeSync,
  existsSync, mkdtempSync, mkdirSync, rmSync
} from "node:fs";
import {createHash, createPrivateKey, sign} from "node:crypto";
import {spawnSync} from "node:child_process";
import {dirname, join, resolve, isAbsolute, relative} from "node:path";
import {fileURLToPath} from "node:url";

const REPO = "tfalcon919-hash/Academy-Quality-Control";
const API_ROOT = "/repos/" + REPO;
const P = Object.freeze({
  pr: 12,
  app: 6044651,
  installation: 188697860,
  slug: "academy-administrative-reviewer",
  botId: 364490227,
  context: "academy-administrative-review/policy-v1",
  branch: "feature/managed-change-policy-20261203",
  base: "4eafe790c9a706c315954bce740c34e030ec3efe",
  head: "c07cf3d2fe20e680e02a3ac2bba75bcd59ca3964",
  baseTree: "490224781f1bde2553ae97e27db186ee94799300",
  headTree: "5e3711a87383ec4eeae90ad55c9b74414c80e53a",
  ruleId: 28500524,
  ruleUpdated: "2026-12-04T14:46:37.559+02:00",
  runId: 47359254141,
  runAttempt: 1,
  jobId: 145132005313,
  testCount: 137
});
const EXPECTED_RULE = {
  id: 28500524,
  name: "Academy-Strict-Control",
  target: "branch",
  source: REPO,
  enforcement: "active",
  conditions: {ref_name: {exclude: [], include: ["~DEFAULT_BRANCH"]}},
  rules: [
    {type: "deletion"},
    {type: "non_fast_forward"},
    {type: "pull_request", parameters: {
      required_approving_review_count: 0,
      dismiss_stale_reviews_on_push: true,
      required_reviewers: [],
      require_code_owner_review: false,
      require_last_push_approval: false,
      required_review_thread_resolution: true,
      require_extra_approval_for_unattributed_changes: true,
      allowed_merge_methods: ["merge", "squash", "rebase"]
    }},
    {type: "required_status_checks", parameters: {
      strict_required_status_checks_policy: true,
      do_not_enforce_on_create: false,
      required_status_checks: [
        {context: "test", integration_id: 15368},
        {context: "academy-administrative-review/policy-v1", integration_id: 6044651}
      ]
    }}
  ],
  updated_at: "2026-12-04T14:46:37.559+02:00",
  bypass_actors: []
};
const BASE_FILES = {
  ".github/workflows/quality-gate.yml": "429ff86c0386b3f4578b71cc0fa3edc5eec2b5f0",
  "README.md": "eedfe26d6eebb5e97f61cafbdec9dc2c67cef9d3",
  "append-only-policy.md": "e69bd5016ab12fafe2c060f26883a9ca64b92a4e",
  "append-only-policy.mjs": "e7a782a3c6926a9c821ca0fcce4f1655e0f47a0e",
  "append-only-policy.test.mjs": "448889ec0305c0f621b133b8a425864e8aacab19",
  "append-only-schema.test.mjs": "406fea2b09f0cd9b4339ef24069397cb6231c69c",
  "gate.mjs": "2c475cc996949411de4207a43592b975aeaaed68",
  "gate.test.mjs": "925df393068200953ce1478e990730a6054f9543"
};
const HEAD_FILES = {
  ...BASE_FILES,
  ".github/workflows/quality-gate.yml": "0a39c87ea2087de3e7d8e97aee55beb20df5a013",
  "archive-append-policy.mjs": "ea712ae06ab17f1fb45834163e1c8f264e856502",
  "archive-append-policy.test.mjs": "1a8544d46ad3d100923991cea103740eccdc7f11",
  "execution-writeset-policy.mjs": "d8308077d3f1f0d592675fbab66752662e1f429a",
  "execution-writeset-policy.test.mjs": "b8f4d7a2ea5d62724033c2852a7302fb781a5019",
  "managed-change-policy.md": "4d84722505ed18d2c8ca01af59b3bfd66d980456",
  "managed-change-policy.mjs": "f16efbd8c8aff9a00727b3ec7298bc34e563481c",
  "managed-change-policy.test.mjs": "b968a967f5750bf56d00fc56f69651a9b702171d"
};
const CHANGED_FILES = {
  ".github/workflows/quality-gate.yml": "0a39c87ea2087de3e7d8e97aee55beb20df5a013",
  "archive-append-policy.mjs": "ea712ae06ab17f1fb45834163e1c8f264e856502",
  "archive-append-policy.test.mjs": "1a8544d46ad3d100923991cea103740eccdc7f11",
  "execution-writeset-policy.mjs": "d8308077d3f1f0d592675fbab66752662e1f429a",
  "execution-writeset-policy.test.mjs": "b8f4d7a2ea5d62724033c2852a7302fb781a5019",
  "managed-change-policy.md": "4d84722505ed18d2c8ca01af59b3bfd66d980456",
  "managed-change-policy.mjs": "f16efbd8c8aff9a00727b3ec7298bc34e563481c",
  "managed-change-policy.test.mjs": "b968a967f5750bf56d00fc56f69651a9b702171d"
};
const TEST_SOURCES = [
  "gate.mjs", "gate.test.mjs",
  "append-only-policy.mjs", "append-only-policy.test.mjs", "append-only-schema.test.mjs",
  "managed-change-policy.mjs", "managed-change-policy.test.mjs",
  "archive-append-policy.mjs", "archive-append-policy.test.mjs",
  "execution-writeset-policy.mjs", "execution-writeset-policy.test.mjs"
];
const TEST_COMMAND = "node --test gate.test.mjs append-only-policy.test.mjs append-only-schema.test.mjs managed-change-policy.test.mjs archive-append-policy.test.mjs execution-writeset-policy.test.mjs";
const READ = {actions: "read", checks: "read", contents: "read", metadata: "read", pull_requests: "read", statuses: "read"};
const WRITE = {...READ, statuses: "write"};
const APP_PERMISSIONS = {actions: "read", checks: "read", contents: "read", metadata: "read", pull_requests: "write", statuses: "write"};
const ROOT = dirname(fileURLToPath(import.meta.url));
let statusPostAttempted = false;
const TOKEN_PATH = "/app/installations/" + P.installation + "/access_tokens";
const STATUS_PATH = API_ROOT + "/statuses/" + P.head;
const STATUS_HISTORY = API_ROOT + "/commits/" + P.head + "/statuses?per_page=100";
const ensure = (v, m) => { if (!v) throw Error(m); };
const positive = x => Number.isSafeInteger(x) && x > 0;
const hex = x => typeof x === "string" && /^[a-f0-9]{40}$/.test(x);
const canonical = x => JSON.stringify(x, (_, v) => v && typeof v === "object" && !Array.isArray(v)
  ? Object.fromEntries(Object.keys(v).sort().map(k => [k, v[k]])) : v);
const same = (a, b) => canonical(a) === canonical(b);
const blobSha = bytes => createHash("sha1").update("blob " + bytes.length + "\0").update(bytes).digest("hex");
const sha256 = value => createHash("sha256").update(value).digest("hex");

function safeDirectory(path) {
  for (let p = path;; p = dirname(p)) {
    const s = lstatSync(p);
    ensure(s.isDirectory() && !s.isSymbolicLink(), "UNSAFE_LOCAL_DIRECTORY");
    if (dirname(p) === p) break;
  }
}
function readNormal(path, maxBytes) {
  const s = lstatSync(path);
  ensure(s.isFile() && !s.isSymbolicLink() && s.nlink === 1 && s.size > 0 && s.size <= maxBytes, "UNSAFE_LOCAL_FILE");
  return readFileSync(path);
}
let ruleMismatchPaths = [];
function ruleProjection(rule, ownerSnapshot) {
  return {
    id: rule.id, name: rule.name, target: rule.target, source: rule.source,
    enforcement: rule.enforcement, conditions: rule.conditions, rules: rule.rules,
    updated_at: rule.updated_at,
    bypass_actors: Object.hasOwn(rule, "bypass_actors") ? rule.bypass_actors : ownerSnapshot.bypass_actors
  };
}
function mismatchPaths(actual, expected, path = "", out = []) {
  if (same(actual, expected)) return out;
  if (actual && expected && typeof actual === "object" && typeof expected === "object" &&
      !Array.isArray(actual) && !Array.isArray(expected)) {
    for (const key of new Set([...Object.keys(actual), ...Object.keys(expected)])) {
      mismatchPaths(actual[key], expected[key], path ? path + "." + key : key, out);
    }
    return out;
  }
  if (Array.isArray(actual) && Array.isArray(expected)) {
    if (actual.length !== expected.length) out.push((path || "$") + ".length");
    for (let i = 0; i < Math.min(actual.length, expected.length); i++) {
      mismatchPaths(actual[i], expected[i], (path || "$") + "[" + i + "]", out);
    }
    return out;
  }
  out.push(path || "$");
  return out;
}
export function verifyRule(rule, ownerSnapshot) {
  ensure(ownerSnapshot && same(ownerSnapshot, EXPECTED_RULE), "OWNER_RULE_SNAPSHOT_MISMATCH");
  const actual = ruleProjection(rule, ownerSnapshot);
  // GitHub may serialize the same updated_at instant with a different timezone offset.
  // Compare the instant, not the textual timezone representation; real timestamp drift still blocks.
  const actualUpdatedAt = Date.parse(actual.updated_at);
  const expectedUpdatedAt = Date.parse(ownerSnapshot.updated_at);
  if (Number.isFinite(actualUpdatedAt) && Number.isFinite(expectedUpdatedAt) &&
      actualUpdatedAt === expectedUpdatedAt) {
    actual.updated_at = new Date(actualUpdatedAt).toISOString();
    const normalizedExpected = {...ownerSnapshot, updated_at: new Date(expectedUpdatedAt).toISOString()};
    if (!same(actual, normalizedExpected)) {
      ruleMismatchPaths = mismatchPaths(actual, normalizedExpected);
      throw Error("PUBLIC_RULE_SNAPSHOT_MISMATCH");
    }
  } else if (!same(actual, ownerSnapshot)) {
    ruleMismatchPaths = mismatchPaths(actual, ownerSnapshot);
    throw Error("PUBLIC_RULE_SNAPSHOT_MISMATCH");
  }
  ruleMismatchPaths = [];
  return true;
}
export function verifyTree(tree, expectedSha, expectedFiles) {
  ensure(tree && tree.sha === expectedSha && tree.truncated === false && Array.isArray(tree.tree), "TREE_NOT_COMPLETE");
  const leaves = tree.tree.filter(x => x.type !== "tree");
  ensure(leaves.length === Object.keys(expectedFiles).length, "TREE_FILE_COUNT_MISMATCH");
  ensure(new Set(leaves.map(x => x.path)).size === leaves.length, "TREE_DUPLICATE_PATH");
  ensure(leaves.every(x => x.type === "blob" && x.mode === "100644" &&
    Object.hasOwn(expectedFiles, x.path) && expectedFiles[x.path] === x.sha), "TREE_FILE_INVENTORY_MISMATCH");
  const dirs = tree.tree.filter(x => x.type === "tree");
  ensure(dirs.length === 2 && dirs.every(x => x.mode === "040000" &&
    [".github", ".github/workflows"].includes(x.path)), "TREE_DIRECTORY_DRIFT");
  return true;
}
export function parseTestSummary(output) {
  // Node's test runner uses TAP summary markers in some environments and
  // the spec reporter's "ℹ" markers in others (notably Windows terminals).
  const marker = "(?:#|ℹ)";
  const tests = output.match(new RegExp("(?:^|\\n)\\s*" + marker + "\\s*tests\\s+(\\d+)", "m"));
  const pass = output.match(new RegExp("(?:^|\\n)\\s*" + marker + "\\s*pass\\s+(\\d+)", "m"));
  const fail = output.match(new RegExp("(?:^|\\n)\\s*" + marker + "\\s*fail\\s+(\\d+)", "m"));
  const skipped = output.match(new RegExp("(?:^|\\n)\\s*" + marker + "\\s*skipped\\s+(\\d+)", "m"));
  const todo = output.match(new RegExp("(?:^|\\n)\\s*" + marker + "\\s*todo\\s+(\\d+)", "m"));
  ensure(tests && pass && fail && skipped && todo, "LOCAL_TEST_SUMMARY_MISSING");
  const result = {tests: Number(tests[1]), passed: Number(pass[1]), failed: Number(fail[1]), skipped: Number(skipped[1]), todo: Number(todo[1])};
  ensure(result.tests === P.testCount && result.passed === P.testCount && result.failed === 0 &&
    result.skipped === 0 && result.todo === 0, "LOCAL_POLICY_TESTS_FAILED");
  return result;
}
function permissions(actual, expected) {
  return actual && Object.entries(expected).every(([k, v]) => actual[k] === v) &&
    Object.entries(actual).every(([k, v]) => v === "none" || expected[k] === v);
}
function encode(value) { return Buffer.from(JSON.stringify(value)).toString("base64url"); }
function appJwt(key) {
  const now = Math.floor(Date.now() / 1000);
  const data = encode({alg: "RS256", typ: "JWT"}) + "." + encode({iat: now - 60, exp: now + 480, iss: String(P.app)});
  return data + "." + sign("RSA-SHA256", Buffer.from(data), key).toString("base64url");
}
async function apiRequest(path, token, method, body) {
  method = method || "GET";
  const allowedGet = method === "GET" && (
    path === "/app" || path === API_ROOT || path === API_ROOT + "/installation" ||
    path === "/installation/repositories?per_page=100" || path.startsWith(API_ROOT + "/")
  );
  const allowedPost = method === "POST" && (path === TOKEN_PATH || path === STATUS_PATH);
  const allowedDelete = method === "DELETE" && path === "/installation/token";
  ensure(allowedGet || allowedPost || allowedDelete, "API_OUT_OF_SCOPE");
  if (method === "POST" && path === STATUS_PATH) {
    ensure(body && body.context === P.context && body.state === "success" &&
      Object.keys(body).sort().join(",") === "context,description,state", "STATUS_PAYLOAD_OUT_OF_SCOPE");
  }
  let response;
  try {
    response = await fetch("https://api.github.com" + path, {
      method, redirect: "error", cache: "no-store", signal: AbortSignal.timeout(20000),
      headers: {
        Authorization: "Bearer " + token, Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2026-03-10", "User-Agent": "Academy-PR12-Policy-Reviewer",
        "Content-Type": "application/json"
      },
      ...(body === undefined ? {} : {body: JSON.stringify(body)})
    });
  } catch {
    throw Error("NETWORK_FAILURE");
  }
  ensure(response.ok, "HTTP_" + response.status);
  return response.status === 204 ? {} : response.json();
}
async function verifyRepositorySelection(token) {
  const list = await apiRequest("/installation/repositories?per_page=100", token);
  ensure(list.total_count === 1 && list.repositories && list.repositories.length === 1 &&
    list.repositories[0].full_name === REPO && list.repositories[0].private === false, "REPOSITORY_SCOPE_MISMATCH");
}
async function withReviewer(key, run) {
  let audit, token, revokeError;
  try {
    const jwt = appJwt(key);
    const app = await apiRequest("/app", jwt);
    ensure(app.id === P.app && app.slug === P.slug && app.owner && app.owner.login === "tfalcon919-hash" &&
      permissions(app.permissions, APP_PERMISSIONS), "APP_SCOPE_MISMATCH");
    const installation = await apiRequest(API_ROOT + "/installation", jwt);
    ensure(installation.id === P.installation && installation.app_id === P.app &&
      installation.account && installation.account.login === "tfalcon919-hash" &&
      installation.repository_selection === "selected" && !installation.suspended_at &&
      permissions(installation.permissions, APP_PERMISSIONS), "INSTALLATION_SCOPE_MISMATCH");
    const auditResult = await apiRequest(TOKEN_PATH, jwt, "POST", {permissions: READ});
    audit = auditResult.token;
    ensure(typeof audit === "string" && audit.length > 0 && permissions(auditResult.permissions, READ), "AUDIT_SCOPE_MISMATCH");
    await verifyRepositorySelection(audit);
    await apiRequest("/installation/token", audit, "DELETE");
    audit = undefined;
    const writeResult = await apiRequest(TOKEN_PATH, jwt, "POST", {
      repositories: [REPO.split("/")[1]], permissions: WRITE
    });
    token = writeResult.token;
    ensure(typeof token === "string" && token.length > 0 && permissions(writeResult.permissions, WRITE), "STATUS_TOKEN_SCOPE_MISMATCH");
    await verifyRepositorySelection(token);
    const get = path => apiRequest(path, token, "GET");
    const post = body => apiRequest(STATUS_PATH, token, "POST", body);
    const result = await run({get, post});
    return result;
  } finally {
    if (token) {
      try { await apiRequest("/installation/token", token, "DELETE"); token = undefined; }
      catch { revokeError = true; }
    }
    if (audit) {
      try { await apiRequest("/installation/token", audit, "DELETE"); audit = undefined; }
      catch { revokeError = true; }
    }
    if (revokeError) throw Error("TEMPORARY_TOKEN_REVOCATION_UNVERIFIED");
  }
}
async function verifyLiveEvidence(get, root) {
  const ownerSnapshot = JSON.parse(readNormal(join(root, "owner-rule-snapshot.json"), 32768).toString("utf8"));
  ensure(same(ownerSnapshot, EXPECTED_RULE), "OWNER_RULE_SNAPSHOT_MISMATCH");
  const [repo, mainRef, pr, rule, baseCommit, headCommit, baseTree, headTree, changed, runs, statuses] = await Promise.all([
    get(API_ROOT),
    get(API_ROOT + "/git/ref/heads/main"),
    get(API_ROOT + "/pulls/12"),
    get(API_ROOT + "/rulesets/" + P.ruleId),
    get(API_ROOT + "/git/commits/" + P.base),
    get(API_ROOT + "/git/commits/" + P.head),
    get(API_ROOT + "/git/trees/" + P.baseTree + "?recursive=1"),
    get(API_ROOT + "/git/trees/" + P.headTree + "?recursive=1"),
    get(API_ROOT + "/pulls/12/files?per_page=100"),
    get(API_ROOT + "/actions/runs?head_sha=" + P.head + "&event=pull_request&per_page=100"),
    get(STATUS_HISTORY)
  ]);
  ensure(repo.full_name === REPO && repo.private === false && repo.default_branch === "main", "PUBLIC_REPOSITORY_MISMATCH");
  ensure(mainRef.ref === "refs/heads/main" && mainRef.object && mainRef.object.sha === P.base, "PROTECTED_MAIN_MOVED");
  ensure(pr.number === 12 && pr.state === "open" && pr.merged === false && pr.draft === false &&
    pr.base && pr.base.ref === "main" && pr.base.sha === P.base && pr.base.repo && pr.base.repo.full_name === REPO &&
    pr.head && pr.head.ref === P.branch && pr.head.sha === P.head && pr.head.repo && pr.head.repo.full_name === REPO &&
    pr.changed_files === 8, "PR12_REVISION_MOVED");
  verifyRule(rule, ownerSnapshot);
  verifyTree(baseTree, P.baseTree, BASE_FILES);
  verifyTree(headTree, P.headTree, HEAD_FILES);
  ensure(baseCommit.sha === P.base && baseCommit.tree && baseCommit.tree.sha === P.baseTree &&
    headCommit.sha === P.head && headCommit.tree && headCommit.tree.sha === P.headTree, "COMMIT_TREE_MISMATCH");
  ensure(Array.isArray(changed) && changed.length === 8, "PR_FILE_LIST_INCOMPLETE");
  const actualChanged = Object.fromEntries(changed.map(x => [x.filename, x.sha]));
  ensure(same(actualChanged, CHANGED_FILES), "PR_CHANGED_FILES_MISMATCH");
  ensure(changed.every(x => x.status === (x.filename === ".github/workflows/quality-gate.yml" ? "modified" : "added")), "PR_FILE_STATUS_MISMATCH");
  ensure(runs && Array.isArray(runs.workflow_runs) && runs.total_count === runs.workflow_runs.length &&
    runs.total_count < 100, "CI_LIST_INCOMPLETE");
  const matchingRuns = runs.workflow_runs.filter(x => x.event === "pull_request" && x.head_sha === P.head &&
    x.path && x.path.split("@")[0] === ".github/workflows/quality-gate.yml" &&
    Array.isArray(x.pull_requests) && x.pull_requests.some(y => y.number === P.pr));
  ensure(matchingRuns.length === 1, "REQUIRED_CI_RUN_NOT_UNIQUE");
  const ci = matchingRuns[0];
  ensure(ci.id === P.runId && ci.run_attempt === P.runAttempt && ci.status === "completed" &&
    ci.conclusion === "success", "REQUIRED_CI_FAILED");
  const jobs = await get(API_ROOT + "/actions/runs/" + ci.id + "/jobs?filter=latest&per_page=100");
  const testJobs = jobs.jobs && jobs.jobs.filter(x => x.name === "test" && x.head_sha === P.head);
  ensure(jobs.total_count === jobs.jobs.length && jobs.jobs.length < 100 && testJobs.length === 1 &&
    testJobs[0].id === P.jobId && testJobs[0].status === "completed" && testJobs[0].conclusion === "success" &&
    testJobs[0].steps && testJobs[0].steps.some(x => x.name === "Run " + TEST_COMMAND && x.conclusion === "success"),
    "REQUIRED_TEST_JOB_FAILED");
  ensure(Array.isArray(statuses) && statuses.length < 100 &&
    statuses.every(x => x.context !== P.context), "PR12_STATUS_ALREADY_EXISTS_OR_HISTORY_INCOMPLETE");
  return {
    repository: REPO, pr: P.pr, revision: P.head, baseline: P.base,
    baseTree: P.baseTree, headTree: P.headTree, rulesetId: P.ruleId,
    ruleUpdatedAt: rule.updated_at, ciRunId: ci.id, ciRunAttempt: ci.run_attempt,
    ciJobId: testJobs[0].id, ciConclusion: "success", changedFiles: changed.length
  };
}
async function runLocalPolicyTests(get, root) {
  const logs = join(root, "logs");
  const temp = mkdtempSync(join(logs, "pr12-review-tests-"));
  let result;
  try {
    safeDirectory(temp);
    for (const name of TEST_SOURCES) {
      const expected = HEAD_FILES[name];
      ensure(hex(expected), "TEST_SOURCE_NOT_PINNED");
      const path = API_ROOT + "/contents/" + name.split("/").map(encodeURIComponent).join("/") + "?ref=" + P.head;
      const file = await get(path);
      ensure(file.type === "file" && file.path === name && file.encoding === "base64" &&
        file.sha === expected && Number.isSafeInteger(file.size) && file.size > 0 &&
        file.size <= 1024 * 1024 && typeof file.content === "string", "TEST_SOURCE_IDENTITY_MISMATCH");
      const bytes = Buffer.from(file.content, "base64");
      ensure(bytes.length === file.size && blobSha(bytes) === expected, "TEST_SOURCE_BLOB_MISMATCH");
      const out = join(temp, name);
      mkdirSync(dirname(out), {recursive: true});
      const fd = openSync(out, "wx", 0o600);
      try { writeFileSync(fd, bytes); fsyncSync(fd); } finally { closeSync(fd); }
    }
    const env = {
      PATH: process.env.PATH || "",
      SystemRoot: process.env.SystemRoot || "",
      WINDIR: process.env.WINDIR || "",
      TEMP: process.env.TEMP || "",
      TMP: process.env.TMP || "",
      USERPROFILE: process.env.USERPROFILE || "",
      HOME: process.env.USERPROFILE || ""
    };
    const child = spawnSync(process.execPath, ["--test",
      "gate.test.mjs", "append-only-policy.test.mjs", "append-only-schema.test.mjs",
      "managed-change-policy.test.mjs", "archive-append-policy.test.mjs", "execution-writeset-policy.test.mjs"
    ], {cwd: temp, encoding: "utf8", windowsHide: true, timeout: 120000, maxBuffer: 4 * 1024 * 1024, env});
    const output = String(child.stdout || "") + "\n" + String(child.stderr || "");
    ensure(!child.error && child.status === 0, "LOCAL_POLICY_TEST_PROCESS_FAILED");
    result = parseTestSummary(output);
  } finally {
    rmSync(temp, {recursive: true, force: true});
  }
  return result;
}
export function runSelfTests() {
  const fakeTree = (sha, files) => ({
    sha, truncated: false,
    tree: [
      {path: ".github", type: "tree", mode: "040000"},
      {path: ".github/workflows", type: "tree", mode: "040000"},
      ...Object.entries(files).map(([path, value]) => ({path, type: "blob", mode: "100644", sha: value}))
    ]
  });
  verifyRule(EXPECTED_RULE, EXPECTED_RULE);
  verifyTree(fakeTree(P.baseTree, BASE_FILES), P.baseTree, BASE_FILES);
  verifyTree(fakeTree(P.headTree, HEAD_FILES), P.headTree, HEAD_FILES);
  const tapSummary = parseTestSummary("# tests 137\\n# pass 137\\n# fail 0\\n# cancelled 0\\n# skipped 0\\n# todo 0\\n");
  const specSummary = parseTestSummary("ℹ tests 137\\nℹ pass 137\\nℹ fail 0\\nℹ cancelled 0\\nℹ skipped 0\\nℹ todo 0\\n");
  ensure(tapSummary.passed === 137 && specSummary.passed === 137, "SELF_TEST_SUMMARY_REPORTERS");
  let denied = 0;
  for (const mutate of [
    r => {r.bypass_actors = [{actor_id: 1}];},
    r => {r.updated_at = "2026-12-01T00:00:00Z";},
    r => {r.rules[3].parameters.required_status_checks.pop();},
  ]) {
    const copy = JSON.parse(JSON.stringify(EXPECTED_RULE));
    mutate(copy);
    try { verifyRule(copy, EXPECTED_RULE); } catch { denied++; }
  }
  ensure(denied === 3, "SELF_TEST_RULE_DENIALS");
  let treeDenied = false;
  try { verifyTree(fakeTree(P.headTree, BASE_FILES), P.headTree, HEAD_FILES); } catch { treeDenied = true; }
  ensure(treeDenied, "SELF_TEST_TREE_DENIAL");
  const timezoneRule = JSON.parse(JSON.stringify(EXPECTED_RULE));
  timezoneRule.updated_at = new Date(Date.parse(EXPECTED_RULE.updated_at)).toISOString();
  ensure(verifyRule(timezoneRule, EXPECTED_RULE), "SELF_TEST_TIMEZONE_EQUIVALENCE");
  const diagnosticRule = JSON.parse(JSON.stringify(EXPECTED_RULE));
  diagnosticRule.updated_at = "2026-12-04T14:46:38.559+02:00";
  try { verifyRule(diagnosticRule, EXPECTED_RULE); } catch {}
  ensure(ruleMismatchPaths.length === 1 && ruleMismatchPaths[0] === "updated_at", "SELF_TEST_RULE_DIAGNOSTIC");
  let testsDenied = false;
  try { parseTestSummary("# tests 137\n# pass 136\n# fail 1\n# cancelled 0\n# skipped 0\n# todo 0\n"); } catch { testsDenied = true; }
  ensure(testsDenied, "SELF_TEST_FAILED_TEST_DENIAL");
  return 10;
}
async function main() {
  ensure(process.platform === "win32" && /^D:\\/i.test(ROOT), "WINDOWS_D_RUNTIME_REQUIRED");
  safeDirectory(ROOT);
  const logs = join(ROOT, "logs");
  safeDirectory(logs);
  const receiptPath = join(logs, "pr12-review-receipt.json");
  ensure(!existsSync(receiptPath), "PR12_RECEIPT_ALREADY_EXISTS_RECHECK_REQUIRED");
  const config = JSON.parse(readNormal(join(ROOT, "runtime-config.json"), 32768).toString("utf8"));
  const keyPath = config.keyPath;
  ensure(typeof keyPath === "string" && isAbsolute(keyPath) && /^D:\\/i.test(keyPath) &&
    keyPath.toLowerCase().endsWith(".pem") && relative(ROOT, keyPath).startsWith(".."), "REVIEW_KEY_PATH_INVALID");
  safeDirectory(dirname(keyPath));
  const key = createPrivateKey(readNormal(keyPath, 65536));
  ensure(key.asymmetricKeyType === "rsa", "REVIEW_KEY_TYPE_INVALID");
  const selfTests = runSelfTests();
  const result = await withReviewer(key, async ({get, post}) => {
    const evidence = await verifyLiveEvidence(get, ROOT);
    const localTests = await runLocalPolicyTests(get, ROOT);
    const finalEvidence = await verifyLiveEvidence(get, ROOT);
    ensure(same(evidence, finalEvidence), "PUBLIC_EVIDENCE_MOVED_DURING_REVIEW");
    statusPostAttempted = true;
    const statusResponse = await post({
      context: P.context, state: "success",
      description: "PR12 pinned review passed: 137/137 tests; exact source, CI and rule verified"
    });
    ensure(positive(statusResponse.id) && statusResponse.context === P.context &&
      statusResponse.state === "success" && statusResponse.creator &&
      statusResponse.creator.id === P.botId &&
      statusResponse.creator.login === P.slug + "[bot]" &&
      statusResponse.creator.type === "Bot", "STATUS_WRITE_RESPONSE_UNVERIFIED");
    const history = await get(STATUS_HISTORY);
    ensure(Array.isArray(history) && history.length < 100, "STATUS_HISTORY_INCOMPLETE");
    const latest = history.filter(x => x.context === P.context).sort((a, b) => b.id - a.id)[0];
    ensure(latest && latest.id === statusResponse.id && latest.state === "success" &&
      latest.creator && latest.creator.id === P.botId &&
      latest.creator.login === P.slug + "[bot]" && latest.creator.type === "Bot",
      "STATUS_READBACK_UNVERIFIED");
    return {...evidence, ...localTests, statusId: statusResponse.id};
  });
  const row = {
    status: "PR12_REVIEW_STATUS_VERIFIED",
    appId: P.app, installationId: P.installation, pr: P.pr,
    revision: P.head, baseline: P.base, context: P.context,
    statusId: result.statusId, ciRunId: result.ciRunId,
    ciRunAttempt: result.ciRunAttempt, ciJobId: result.ciJobId,
    testCount: result.tests, testsPassed: result.passed, testsFailed: result.failed,
    rulesetId: result.rulesetId, ruleUpdatedAt: result.ruleUpdatedAt,
    baseTree: result.baseTree, headTree: result.headTree,
    changedFiles: result.changedFiles, selfTests,
    temporaryTokensRevoked: true, mergeAuthorized: false,
    publicationAllowed: false, scientificApproval: false,
    registrationAllowed: false, checkedAt: new Date().toISOString()
  };
  const receipt = {...row, checksum: sha256(JSON.stringify(row))};
  const fd = openSync(receiptPath, "wx", 0o600);
  try { writeFileSync(fd, JSON.stringify(receipt, null, 2) + "\n"); fsyncSync(fd); }
  finally { closeSync(fd); }
  ensure(same(JSON.parse(readNormal(receiptPath, 32768).toString("utf8")), receipt), "RECEIPT_READBACK_MISMATCH");
  console.log(JSON.stringify(receipt, null, 2));
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { await main(); }
  catch (e) {
    const reason = String(e && e.message || "");
    console.log(JSON.stringify({
      status: "PR12_REVIEW_BLOCKED",
      reason: /^[A-Z0-9_]+$/.test(reason) ? reason : "LOCAL_OR_API_ERROR",
      statusMayHaveBeenWritten: statusPostAttempted,
      mergeAuthorized: false, publicationAllowed: false,
      scientificApproval: false, registrationAllowed: false,
      publicRuleMismatchPaths: ruleMismatchPaths
    }, null, 2));
    process.exitCode = 1;
  }
}
