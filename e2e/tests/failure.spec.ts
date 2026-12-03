import { expect, test } from "@playwright/test";

import { expectSession, logout, registerPasskey } from "../support/account.js";
import { finishWithDifferentEmail, replayFinish } from "../support/ceremony.js";
import { uniqueEmail } from "../support/test-users.js";
import { addVirtualAuthenticator } from "../support/webauthn.js";

test("missing email is reported before registration sends a request", async ({
  page,
}) => {
  const registrationRequests: string[] = [];
  page.on("request", (request) => {
    if (new URL(request.url()).pathname === "/register/options") {
      registrationRequests.push(request.url());
    }
  });
  await page.goto("/");
  await page.getByRole("button", { name: "Register passkey" }).click();
  await expect(page.getByTestId("status")).toHaveText(
    "Enter your email to continue.",
  );
  await expect(page.getByLabel("Email")).toBeFocused();
  expect(registrationRequests).toEqual([]);
});

for (const { status, body, message } of [
  {
    status: 429,
    body: "internal detail",
    message: "The demo server is busy. Try again in a moment.",
  },
  {
    status: 500,
    body: "internal detail",
    message: "The demo server encountered an error. Try again.",
  },
  {
    status: 200,
    body: "invalid JSON",
    message: "The demo server returned an invalid response.",
  },
]) {
  test(`sign-in reports an unusable server response with status ${status}`, async ({
    page,
  }) => {
    await page.route("**/login/options", (route) =>
      route.fulfill({ status, body }),
    );
    await page.goto("/");
    const signIn = page.getByRole("button", { name: "Sign in with passkey" });
    await signIn.click();
    await expect(page.getByTestId("status")).toHaveText(message);
    await expect(signIn).toBeEnabled();
  });
}

test("a failed session refresh is shown separately from a successful action", async ({
  page,
}) => {
  await page.goto("/");
  await expect(page.getByTestId("status")).toHaveText("Ready");
  await page.route("**/me", (route) => route.abort("connectionrefused"));
  await page.getByRole("button", { name: "Logout" }).click();
  await expect(page.getByTestId("status")).toHaveText(
    "Action completed. Could not refresh the session. Could not reach the local demo server. Check that it is running and try again.",
  );
  await expect(page.getByTestId("current-user")).toHaveText(
    "Session unavailable",
  );
});

test("unregistered user cannot login with a security key", async ({ page }) => {
  await page.goto("/");
  await page.getByLabel("Email").fill(uniqueEmail("missing"));
  await page.getByRole("button", { name: "Sign in with security key" }).click();
  await expect(page.getByTestId("status")).toHaveText(
    "The server rejected the request. Start a new attempt.",
  );

  await expectSession(page);
});

test("UV-required passkey registration fails when user verification is false", async ({
  page,
  context,
}) => {
  await using authenticator = await addVirtualAuthenticator(context, {
    transport: "internal",
    residentKey: true,
    userVerification: true,
    userVerified: false,
  });

  await page.goto("/");
  await page.getByLabel("Email").fill(uniqueEmail("uv-failure"));
  await page.getByRole("button", { name: "Register passkey" }).click();
  await expect(page.getByTestId("status")).toHaveText(
    "The authenticator request was canceled, timed out, or could not be completed. Try again.",
  );

  await expectSession(page);
  expect(await authenticator.credentialCount()).toBe(0);
});

test("bogus assertion signature cannot create a session", async ({
  page,
  context,
}) => {
  await using authenticator = await addVirtualAuthenticator(context, {
    transport: "internal",
  });

  const email = uniqueEmail("bad-signature");
  await registerPasskey(page, email);

  await authenticator.setBadSignature(true);
  await page.getByRole("button", { name: "Sign in with passkey" }).click();
  await expect(page.getByTestId("status")).toHaveText(
    "The server rejected the request. Start a new attempt.",
  );

  await expectSession(page);
});

test("authentication state replay is rejected", async ({ page, context }) => {
  await using _ = await addVirtualAuthenticator(context, {
    transport: "internal",
  });

  const email = uniqueEmail("auth-replay");
  await registerPasskey(page, email);
  const finished = page.waitForResponse("**/login/finish");
  await page.getByRole("button", { name: "Sign in with passkey" }).click();
  const first = await finished;
  expect(first.status()).toBe(200);
  await expect(page.getByTestId("current-user")).toHaveText(email);
  await logout(page);
  await replayFinish(page, first);

  await expectSession(page);
});

test("registration state replay is rejected", async ({ page, context }) => {
  await using _ = await addVirtualAuthenticator(context, {
    transport: "internal",
  });

  const email = uniqueEmail("registration-replay");
  await page.goto("/");
  await page.getByLabel("Email").fill(email);
  const finished = page.waitForResponse("**/register/finish");
  await page.getByRole("button", { name: "Register passkey" }).click();
  const first = await finished;
  expect(first.status()).toBe(201);
  await replayFinish(page, first);
});

test("registration finish rejects mismatched ceremony email", async ({
  page,
  context,
}) => {
  await using _ = await addVirtualAuthenticator(context, {
    transport: "internal",
  });

  const email = uniqueEmail("registration-state");
  const otherEmail = uniqueEmail("registration-state-other");
  await page.goto("/");
  await page.getByLabel("Email").fill(email);
  await finishWithDifferentEmail(
    page,
    "**/register/finish",
    "Register passkey",
    otherEmail,
  );

  await expectSession(page);
});

test("authentication finish rejects mismatched username-first email", async ({
  page,
  context,
}) => {
  await using _ = await addVirtualAuthenticator(context, {
    transport: "usb",
    residentKey: false,
    userVerification: true,
    userVerified: true,
  });

  const email = uniqueEmail("authentication-state");
  const otherEmail = uniqueEmail("authentication-state-other");
  await page.goto("/");
  await page.getByLabel("Email").fill(email);
  await page.getByRole("button", { name: "Register security key" }).click();
  await expect(page.getByTestId("status")).toHaveText("registered");

  await finishWithDifferentEmail(
    page,
    "**/login/finish",
    "Sign in with security key",
    otherEmail,
  );

  await expectSession(page);
});

test("finish handlers return generic errors for malformed JSON", async ({
  page,
}) => {
  await page.goto("/");

  for (const path of ["/register/finish", "/login/finish"]) {
    const result = await page.evaluate(async (endpoint) => {
      const response = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: '{"credential":"raw-sensitive-material"',
      });
      return { status: response.status, body: await response.json() };
    }, path);

    expect(result.status).toBe(400);
    expect(result.body).toEqual({ error: "Bad Request" });
    expect(JSON.stringify(result.body)).not.toContain("raw-sensitive-material");
  }
});
