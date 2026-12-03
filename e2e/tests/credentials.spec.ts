import { expect, test } from "@playwright/test";

import {
  logout,
  registerPasskey,
  signInWithPasskey,
} from "../support/account.js";
import { baseURL, rpID } from "../support/demo.js";
import { uniqueEmail } from "../support/test-users.js";

test("Playwright credentials can capture, delete, and reseed a passkey", async ({
  page,
  context,
}) => {
  await context.credentials.install();

  const email = uniqueEmail("credentials-lifecycle");
  await registerPasskey(page, email);
  await signInWithPasskey(page, email);

  const credentials = await context.credentials.get({ rpId: rpID });
  expect(credentials.length).toBe(1);
  const credential = credentials[0]!;
  expect(credential.rpId).toBe(rpID);
  expect(credential.id).toMatch(/^[A-Za-z0-9_-]+$/);
  expect(credential.userHandle).toMatch(/^[A-Za-z0-9_-]+$/);
  expect(/^[A-Za-z0-9_-]+$/.test(credential.privateKey)).toBe(true);
  expect(credential.publicKey).toMatch(/^[A-Za-z0-9_-]+$/);
  await expect
    .poll(
      async () => (await context.credentials.get({ id: credential.id })).length,
    )
    .toBe(1);

  await logout(page);
  await context.credentials.delete(credential.id);
  expect((await context.credentials.get({ id: credential.id })).length).toBe(0);

  await page.getByRole("button", { name: "Sign in with passkey" }).click();
  await expect(page.getByTestId("status")).toHaveText(
    "The authenticator request was canceled, timed out, or could not be completed. Try again.",
  );

  await context.credentials.create(credential.rpId, {
    id: credential.id,
    userHandle: credential.userHandle,
    privateKey: credential.privateKey,
    signCount: credential.signCount,
    publicKey: credential.publicKey,
  });
  await page.getByRole("button", { name: "Sign in with passkey" }).click();
  await expect(page.getByTestId("status")).toHaveText("authenticated");
  await expect(page.getByTestId("current-user")).toHaveText(email);
});

test("credential-inclusive storage state restores a passkey in a new context", async ({
  browser,
}) => {
  const email = uniqueEmail("credentials-storage-state");
  const storageState = await (async () => {
    await using context = await browser.newContext({
      baseURL,
    });
    await context.credentials.install();
    const page = await context.newPage();
    await registerPasskey(page, email);
    await signInWithPasskey(page, email);
    await logout(page);
    // Finish the export before the scoped context is disposed.
    return await context.storageState({ credentials: true });
  })();

  expect(
    (storageState as typeof storageState & { credentials: unknown[] })
      .credentials.length,
  ).toBe(1);
  await using restored = await browser.newContext({
    baseURL,
    storageState,
  });
  expect((await restored.credentials.get({ rpId: rpID })).length).toBe(1);
  const page = await restored.newPage();
  await page.goto("/");
  await page.getByRole("button", { name: "Sign in with passkey" }).click();
  await expect(page.getByTestId("status")).toHaveText("authenticated");
  await expect(page.getByTestId("current-user")).toHaveText(email);
});
