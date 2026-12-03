import { expect, type Page } from "@playwright/test";

export async function registerPasskey(page: Page, email: string) {
  await page.goto("/");
  await page.getByLabel("Email").fill(email);
  await page.getByRole("button", { name: "Register passkey" }).click();
  await expect(page.getByTestId("status")).toHaveText("registered");
}

export async function signInWithPasskey(page: Page, email: string) {
  await page.getByRole("button", { name: "Sign in with passkey" }).click();
  await expect(page.getByTestId("status")).toHaveText("authenticated");
  await expect(page.getByTestId("current-user")).toHaveText(email);
}

export async function logout(page: Page) {
  await page.getByRole("button", { name: "Logout" }).click();
  await expect(page.getByTestId("status")).toHaveText("logged out");
  await expect(page.getByTestId("current-user")).toHaveText("unauthenticated");
}

export async function expectSession(page: Page, email?: string) {
  const response = await page.request.get("/me");
  expect(response.status()).toBe(200);
  expect(await response.json()).toMatchObject(
    email === undefined
      ? { authenticated: false }
      : { authenticated: true, user: { email } },
  );
}
