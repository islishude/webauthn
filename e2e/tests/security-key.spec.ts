import { expect, test } from "@playwright/test";

import { expectSession } from "../support/account.js";
import { baseURL } from "../support/demo.js";
import { uniqueEmail } from "../support/test-users.js";
import { addVirtualAuthenticator } from "../support/webauthn.js";

test("roaming security key registration and username-first login", async ({
  page,
  context,
}) => {
  await using _ = await addVirtualAuthenticator(context, {
    transport: "usb",
    residentKey: false,
    userVerification: true,
    userVerified: true,
  });

  const email = uniqueEmail("roaming");
  await page.goto("/");
  await page.getByLabel("Email").fill(email);
  await page.getByRole("button", { name: "Register security key" }).click();
  await expect(page.getByTestId("status")).toHaveText("registered");

  await page.getByRole("button", { name: "Sign in with security key" }).click();
  await expect(page.getByTestId("status")).toHaveText("authenticated");

  await expectSession(page, email);
});

test("only the signed-in account can add a security key to its passkey", async ({
  page,
  context,
  browser,
}) => {
  const email = uniqueEmail("both");
  const other = uniqueEmail("other");
  await page.goto("/");
  await page.getByLabel("Email").fill(email);
  {
    await using passkey = await addVirtualAuthenticator(context, {
      transport: "internal",
    });
    await page.getByRole("button", { name: "Register passkey" }).click();
    await expect(page.getByTestId("status")).toHaveText("registered");

    const denied = await page.request.post("/register/options", {
      headers: { Origin: new URL(page.url()).origin },
      data: { email, mode: "roaming" },
    });
    expect(denied.status()).toBe(403);
    await page.getByRole("button", { name: "Sign in with passkey" }).click();
    await expect(page.getByTestId("current-user")).toHaveText(email);
    expect(await passkey.credentialCount()).toBe(1);
  }
  await using key = await addVirtualAuthenticator(context, {
    transport: "usb",
    residentKey: false,
  });
  await page.getByRole("button", { name: "Register security key" }).click();
  await expect(page.getByTestId("status")).toHaveText("registered");
  await page.getByRole("button", { name: "Logout" }).click();
  await page.getByLabel("Email").fill(other);
  await page.getByRole("button", { name: "Register security key" }).click();
  await expect(page.getByTestId("status")).toHaveText("registered");
  await page.getByRole("button", { name: "Sign in with security key" }).click();
  await expect(page.getByTestId("current-user")).toHaveText(other);
  const headers = { Origin: new URL(page.url()).origin };
  const forbidden = await page.request.post("/register/options", {
    headers,
    data: { email, mode: "roaming" },
  });
  expect(forbidden.status()).toBe(403);
  // This context keeps the original session while the first browser switches accounts.
  await using previous = await browser.newContext({
    baseURL,
    storageState: await context.storageState(),
  });
  const previousPage = await previous.newPage();
  await expectSession(previousPage, other);

  await page.getByLabel("Email").fill(email);
  await page.getByRole("button", { name: "Sign in with security key" }).click();
  await expect(page.getByTestId("current-user")).toHaveText(email);
  await expectSession(previousPage);
  expect(await key.credentialCount()).toBe(2);
});
