import { expect, test } from "@playwright/test";

import {
  expectSession,
  logout,
  registerPasskey,
  signInWithPasskey,
} from "../support/account.js";
import { baseURL } from "../support/demo.js";
import { uniqueEmail } from "../support/test-users.js";
import { addVirtualAuthenticator } from "../support/webauthn.js";

test("public quickstart registers, authenticates and logs out using native JSON", async ({
  page,
  context,
}) => {
  await using authenticator = await addVirtualAuthenticator(context, {
    transport: "internal",
  });
  await page.goto("/");
  await expect(page.locator("#status")).toHaveText("Ready");
  const email = uniqueEmail("quickstart");
  await page.getByLabel("Email").fill(email);
  await page.getByRole("button", { name: "Register passkey" }).click();
  await expect(page.locator("#status")).toHaveText("registered");
  await signInWithPasskey(page, email);
  await logout(page);
  await expectSession(page);
  await signInWithPasskey(page, email);
  await expectSession(page, email);
  expect(await authenticator.credentialCount()).toBe(1);
});

test("public quickstart explains missing JSON API support", async ({
  page,
}) => {
  await page.addInitScript(() => {
    Object.defineProperty(PublicKeyCredential, "parseCreationOptionsFromJSON", {
      value: undefined,
    });
  });
  await page.goto("/");
  await expect(page.locator("#status")).toContainText(
    "needs WebAuthn JSON conversion APIs",
  );
  await expect(
    page.getByRole("button", { name: "Register passkey" }),
  ).toBeDisabled();
});

test("accounts in separate browsers retain independent credentials and sessions", async ({
  page,
  context,
  browser,
}) => {
  await using otherContext = await browser.newContext({ baseURL });
  const otherPage = await otherContext.newPage();
  await using firstKey = await addVirtualAuthenticator(context, {
    transport: "internal",
  });
  await using secondKey = await addVirtualAuthenticator(otherContext, {
    transport: "internal",
  });
  const alice = uniqueEmail("alice");
  const bob = uniqueEmail("bob");
  await registerPasskey(page, alice);
  await signInWithPasskey(page, alice);
  await registerPasskey(otherPage, bob);
  await expectSession(otherPage);
  // Discoverable login takes its identity from the verified credential even if another email is displayed.
  await otherPage.getByLabel("Email").fill(alice);
  await signInWithPasskey(otherPage, bob);
  await expectSession(page, alice);
  await expectSession(otherPage, bob);
  await logout(page);
  await expectSession(page);
  await expectSession(otherPage, bob);
  expect(await firstKey.credentialCount()).toBe(1);
  expect(await secondKey.credentialCount()).toBe(1);
});
