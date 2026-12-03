// M3 acceptance: the owner creates an account, signs in, turns on 2FA, chats with streamed answers
// and tool results, and interrupts a turn, in Chromium against a real hermesd, hermes-web and MCP
// tool. The model is a fake OpenAI-compatible server, or a real one with HERMES_LIVE_URL set.
import { type Page, expect, test } from "@playwright/test";
import { type ChildProcess, execFileSync, spawn } from "node:child_process";
import { createHmac } from "node:crypto";
import { once } from "node:events";
import { copyFile, mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";

const repo = path.resolve(import.meta.dirname, "../../../..");
const web = path.join(repo, "plugins/web");

type Stack = { origin: string; log: () => string; stop: () => Promise<void> };

async function freePort() {
  const srv = net.createServer().listen(0, "127.0.0.1");
  await once(srv, "listening");
  const { port } = srv.address() as net.AddressInfo;
  srv.close();
  return port;
}

/** Starts hermesd with the web channel and the echo tool, in a fresh data dir and workspace. */
async function startStack(modelUrl: string, model: string): Promise<Stack> {
  const dir = await mkdtemp(path.join(os.tmpdir(), "hermes-e2e-"));
  const port = await freePort();
  const origin = `http://localhost:${port}`;
  await mkdir(`${dir}/plugins/web`, { recursive: true });
  await mkdir(`${dir}/plugins/echo`);
  execFileSync("git", ["init", "-q", `${dir}/workspace`]);
  // Plugins run sandboxed: each sees its own dir, its program, and what its manifest grants.
  await copyFile(`${import.meta.dirname}/echo-tool.mjs`, `${dir}/plugins/echo/echo-tool.mjs`);
  await writeFile(
    `${dir}/hermes.toml`,
    `data_dir = "${dir}/data"
workspace = "${dir}/workspace"
[[providers]]
id = "m"
kind = "openai"
base_url = "${modelUrl}"
[models]
default = ["m:${model}"]
[identity]
origin = "${origin}"
`,
  );
  await writeFile(
    `${dir}/plugins/web/plugin.toml`,
    `id = "hermes.web"
version = "0.1.0"
kind = "channel"
command = ["${web}/hermes-web"]
[capabilities]
network = ["listen:127.0.0.1:${port}"]
fs = [{ path = "${web}/ui/dist", access = "r" }]
[config]
listen = "127.0.0.1:${port}"
ui_dir = "${web}/ui/dist"
`,
  );
  await writeFile(
    `${dir}/plugins/echo/plugin.toml`,
    `id = "test.echo"
version = "0.1.0"
kind = "tool"
command = ["node", "echo-tool.mjs"]
`,
  );

  const hermesd: ChildProcess = spawn(
    path.join(repo, "target/debug/hermesd"),
    ["--config", `${dir}/hermes.toml`, `${dir}/plugins`],
    { stdio: ["ignore", "inherit", "pipe"] },
  );
  let log = "";
  await new Promise<void>((resolve, reject) => {
    hermesd.stderr!.on("data", (chunk) => {
      log += chunk;
      if (log.includes("plugin(s) running")) resolve();
    });
    hermesd.on("exit", (status) => reject(new Error(`hermesd exited (${status}):\n${log}`)));
  });
  return {
    origin,
    log: () => log,
    async stop() {
      hermesd.kill("SIGINT");
      await once(hermesd, "exit");
      await rm(dir, { recursive: true, force: true });
    },
  };
}

/** A fake OpenAI-compatible model. A fresh request reasons a moment, then asks for echo("hi"); after
 * the tool result it answers in two parts a moment apart; a message containing "hang" streams one
 * word, then stalls; one containing "long" streams 80 lines, then the rest once `release` is called. */
async function fakeModel() {
  let release = () => {};
  const server = http.createServer(async (req, res) => {
    let body = "";
    for await (const chunk of req) body += chunk;
    const last = JSON.parse(body).messages.at(-1);
    res.writeHead(200, { "content-type": "text/event-stream" });
    const send = (delta: object, finish: string | null = null) =>
      res.write(`data: ${JSON.stringify({ choices: [{ index: 0, delta, finish_reason: finish }] })}\n\n`);
    const end = () =>
      res.end('data: {"choices":[],"usage":{"prompt_tokens":10,"completion_tokens":5}}\n\ndata: [DONE]\n\n');
    if (last.role === "tool") {
      send({ content: "Echo said: " });
      await new Promise((r) => setTimeout(r, 1000));
      send({ content: last.content });
      send({}, "stop");
      end();
    } else if (String(last.content).includes("hang")) {
      send({ content: "Thinking" });
    } else if (String(last.content).includes("long")) {
      send({ content: Array.from({ length: 80 }, (_, i) => `line ${i + 1}\n`).join("") });
      await new Promise<void>((r) => (release = r));
      send({ content: "the end" });
      send({}, "stop");
      end();
    } else {
      send({ reasoning_content: "Use echo." });
      await new Promise((r) => setTimeout(r, 1000));
      send({ tool_calls: [{ index: 0, id: "call_1", function: { name: "echo", arguments: '{"text":"hi"}' } }] });
      send({}, "tool_calls");
      end();
    }
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const { port } = server.address() as net.AddressInfo;
  return {
    url: `http://127.0.0.1:${port}/v1`,
    release: () => release(),
    close() {
      server.closeAllConnections();
      server.close();
    },
  };
}

const USERNAME = "Ada";
const PASSWORD = "correct horse battery";

/** The RFC 6238 code (HMAC-SHA-1, 6 digits) of 30-second time step `step`, for a base32 secret. */
function totp(secret: string, step: number) {
  const bits = [...secret]
    .map((c) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0"))
    .join("");
  const key = Buffer.from(bits.match(/.{8}/g)!.map((byte) => parseInt(byte, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const h = createHmac("sha1", key).update(counter).digest();
  return String((h.readUInt32BE(h[19] & 0xf) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

/** Creates the account. The stacks listen on loopback only, so it needs no setup code. */
async function setUp(page: Page) {
  await page.getByLabel("Username").fill(USERNAME);
  await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await page.getByLabel("Confirm password").fill(PASSWORD);
  await page.getByRole("button", { name: "Create account" }).click();
}

async function signIn(page: Page, username: string, password: string, code?: string) {
  // Wait for the sign-in form: the account panel, which it replaces, has a Password field too.
  await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
  await page.getByLabel("Username").fill(username);
  await page.getByLabel("Password").fill(password);
  if (code) await page.getByLabel("Authenticator code").fill(code);
  await page.getByRole("button", { name: "Sign in" }).click();
}

test.describe("with a fake model", () => {
  let model: Awaited<ReturnType<typeof fakeModel>>;
  let stack: Stack;
  test.beforeAll(async () => {
    model = await fakeModel();
    stack = await startStack(model.url, "fake");
  });
  test.afterAll(async () => {
    await stack?.stop();
    model?.close();
  });
  test.afterEach(({}, info) => {
    if (info.status !== info.expectedStatus) console.log(stack.log());
  });

  test("the owner creates an account, turns on 2FA, chats with a tool, and interrupts", async ({
    page,
    context,
    browser,
  }) => {
    // hermes-web listens on loopback only, so creating the account needs no setup code.
    expect(stack.log()).toContain(`no account yet; open ${stack.origin} to create your account`);
    expect(stack.log()).not.toContain("setup code");
    await page.goto(stack.origin);
    await expect(page.getByRole("button", { name: "Create account" })).toBeVisible();
    await expect(page.getByLabel("Setup code")).toBeHidden();
    await setUp(page);
    await expect(page.getByRole("button", { name: "New session" })).toBeVisible();
    expect(await context.cookies()).toEqual([
      expect.objectContaining({ name: "hermes_token", httpOnly: true, sameSite: "Strict" }),
    ]);

    // A wrong username and a wrong password get the same answer; the username ignores case.
    await page.getByRole("button", { name: "Log out" }).click();
    await expect(page.getByLabel("Authenticator code")).toBeHidden();
    await signIn(page, "mallory", PASSWORD);
    await expect(page.getByRole("alert")).toHaveText("wrong username or password");
    await signIn(page, USERNAME, "wrong password");
    await expect(page.getByRole("alert")).toHaveText("wrong username or password");
    await signIn(page, USERNAME.toLowerCase(), PASSWORD);
    await expect(page.getByRole("button", { name: "New session" })).toBeVisible();

    // A second browser signs in and keeps its Account panel open.
    const other = await browser.newPage();
    await other.goto(stack.origin);
    await signIn(other, USERNAME, PASSWORD);
    await other.getByRole("button", { name: "Account" }).click();
    await expect(other.getByText(`Signed in as ${USERNAME}.`)).toBeVisible();

    // Signing out everywhere ends both logins. The second browser's next click finds its login
    // gone and returns it to the sign-in screen.
    await page.getByRole("button", { name: "Account" }).click();
    await page.getByRole("button", { name: "Sign out everywhere" }).click();
    await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
    await other.getByRole("button", { name: "Set up 2FA" }).click();
    await expect(other.getByRole("button", { name: "Sign in" })).toBeVisible();
    await signIn(page, USERNAME, PASSWORD);
    await signIn(other, USERNAME, PASSWORD);
    await expect(other.getByRole("button", { name: "New session" })).toBeVisible();

    // A third browser opens the sign-in page while 2FA is still off.
    const stale = await browser.newPage();
    await stale.goto(stack.origin);
    await expect(stale.getByLabel("Password")).toBeVisible();

    // Turn on 2FA with a code computed from the key the page shows, as an authenticator app would.
    await page.getByRole("button", { name: "Account" }).click();
    await page.getByRole("button", { name: "Set up 2FA" }).click();
    await expect(page.getByRole("img", { name: "QR code for your authenticator app" })).toBeVisible();
    const secret = await page.getByLabel("Or type in this key").inputValue();
    const step = Math.floor(Date.now() / 30_000);
    await page.getByLabel("Password").fill(PASSWORD);
    await page.getByLabel("Authenticator code").fill(totp(secret, step));
    await page.getByRole("button", { name: "Turn on 2FA" }).click();
    await expect(page.getByRole("status")).toHaveText("2FA is on. Every other browser was signed out.");
    await expect(page.getByRole("button", { name: "Turn off 2FA" })).toBeVisible();

    // That signed out the second browser and kept this one.
    await other.reload();
    await expect(other.getByRole("button", { name: "Sign in" })).toBeVisible();
    await other.close();
    await page.reload();
    await expect(page.getByRole("button", { name: "Log out" })).toBeVisible();

    // The third browser didn't know: the core asks it for a code.
    await signIn(stale, USERNAME, PASSWORD);
    await expect(stale.getByRole("alert")).toHaveText("enter the 6-digit code from your authenticator app");
    await expect(stale.getByLabel("Authenticator code")).toBeFocused();
    await stale.close();

    // Signing in now takes a code too, and each code works once: the code that turned 2FA on
    // says so at the code field. A code pasted as the app shows it, with a space, works.
    await page.getByRole("button", { name: "Log out" }).click();
    await signIn(page, USERNAME, PASSWORD, totp(secret, step));
    await expect(page.getByLabel("Authenticator code")).toHaveAccessibleDescription(
      "that code was just used; wait for the next one",
    );
    const next = totp(secret, step + 1);
    await signIn(page, USERNAME, PASSWORD, `${next.slice(0, 3)} ${next.slice(3)}`);
    await page.getByRole("button", { name: "New session" }).click();

    const log = page.getByRole("log", { name: "Conversation" });
    const writing = log.getByRole("article", { name: "Hermes, writing", exact: true });
    await page.getByLabel("Message").fill("Say hi with echo.");
    await page.getByRole("button", { name: "Send" }).click();
    // While only reasoning streams, the answer says the model is thinking.
    await expect(writing).toContainText("Thinking…");
    // The answer streams in: its first part shows while the turn still runs.
    await expect(writing).toHaveText("Echo said:");
    await expect(page.getByRole("button", { name: "Stop" })).toBeVisible();
    await expect(log.getByRole("article", { name: "Result of echo" })).toContainText("hi");
    await expect(log.getByRole("article", { name: "Hermes", exact: true }).last()).toHaveText("Echo said: hi");
    await expect(writing).toBeHidden();
    // Reasoning is collapsed until asked for.
    await expect(log.getByText("Use echo.")).toBeHidden();
    await log.getByText("Reasoning").click();
    await expect(log.getByText("Use echo.")).toBeVisible();

    // The log follows a streaming answer longer than the screen, until the owner scrolls up to read.
    const scrolledUp = () => log.evaluate((l) => l.scrollHeight - l.scrollTop - l.clientHeight);
    await page.getByLabel("Message").fill("Write a long list.");
    await page.keyboard.press("Enter");
    await expect(writing).toContainText("line 80");
    await expect.poll(scrolledUp).toBeLessThan(2);
    await log.hover();
    await page.mouse.wheel(0, -5000);
    await expect.poll(() => log.evaluate((l) => l.scrollTop)).toBe(0);
    model.release();
    await expect(log.getByRole("article", { name: "Hermes", exact: true }).last()).toContainText("the end");
    expect(await log.evaluate((l) => l.scrollTop)).toBe(0);

    // Sending scrolls back down to follow the new turn.
    await page.getByLabel("Message").fill("hang on");
    await page.keyboard.press("Enter");
    await expect(writing).toHaveText("Thinking");
    await expect.poll(scrolledUp).toBeLessThan(2);
    // Stop keeps what streamed so far, above the Interrupted mark.
    await page.getByRole("button", { name: "Stop" }).click();
    await expect(log.getByText("Interrupted")).toBeVisible();
    await expect(writing).toBeHidden();
    await expect(log.getByRole("article", { name: "Hermes", exact: true }).last()).toHaveText("Thinking");
    await expect(page.getByRole("button", { name: "Send" })).toBeVisible();

    // A fresh page replays the stored log, scrolled to the end.
    await page.reload();
    await expect(log.getByText("Interrupted")).toBeVisible();
    await expect(log.getByText("Echo said: hi")).toBeVisible();
    await expect(log.getByText("Thinking", { exact: true })).toBeHidden(); // deltas are never stored
    await expect.poll(scrolledUp).toBeLessThan(2);

    // Another site can't drive the API with the owner's cookie.
    const forged = await page.request.post(`${stack.origin}/api/session.list`, {
      headers: { Origin: "http://evil.example" },
      data: { workspaceId: "default" },
    });
    expect(forged.status()).toBe(403);

    // After too many failed sign-ins (the two wrong ones above count while under a minute old),
    // the error counts down the seconds to wait.
    await page.getByRole("button", { name: "Log out" }).click();
    const alert = page.getByRole("alert");
    await expect(async () => {
      await signIn(page, USERNAME, "wrong password", "000000");
      await expect(alert).toHaveText(/^too many failed attempts; try again in \d+ s$/, { timeout: 1000 });
    }).toPass();
    const wait = async () => Number(/(\d+) s/.exec((await alert.textContent()) ?? "")?.[1]);
    const first = await wait();
    await expect.poll(wait).toBeLessThan(first);

    // Opened at the listen address, the UI points to the origin, the one address it serves.
    await page.goto(stack.origin.replace("localhost", "127.0.0.1"));
    await expect(page.getByRole("link", { name: stack.origin })).toBeVisible();
  });
});

test.describe("with a live model", () => {
  test.skip(!process.env.HERMES_LIVE_URL, "set HERMES_LIVE_URL (and HERMES_LIVE_MODEL) to run");
  let stack: Stack;
  test.beforeAll(async () => {
    stack = await startStack(process.env.HERMES_LIVE_URL!, process.env.HERMES_LIVE_MODEL ?? "inkblot-2-mini");
  });
  test.afterAll(async () => {
    console.log(stack?.log());
    await stack?.stop();
  });

  test("one turn", async ({ page }, info) => {
    test.setTimeout(330_000);
    await page.goto(stack.origin);
    await setUp(page);
    await page.getByRole("button", { name: "New session" }).click();
    await page
      .getByLabel("Message")
      .fill("Call the echo tool with the text 'hello from hermes', then tell me exactly what it returned.");
    await page.getByRole("button", { name: "Send" }).click();
    const log = page.getByRole("log", { name: "Conversation" });
    // The message shows when the turn starts; the in-progress answer goes away when it ends.
    await expect(log.getByRole("article", { name: "You" })).toBeVisible();
    await expect(log.getByRole("article", { name: "Hermes, writing" })).toBeHidden({ timeout: 300_000 });
    const transcript = await log.innerText();
    console.log(`--- transcript ---\n${transcript}`);
    await page.screenshot({ path: info.outputPath("live-turn.png"), fullPage: true });
    await expect(page.getByRole("log").getByText(/^Failed/)).toHaveCount(0);
  });
});
