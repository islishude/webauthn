import { expect, type Page, type Response } from "@playwright/test";

// Replay the original envelope and ceremony cookie, even after the browser cleared it.
export async function replayFinish(page: Page, original: Response) {
  const request = original.request();
  const headers = await request.allHeaders();
  const response = await page.request.post(original.url(), {
    headers: {
      cookie: headers.cookie!,
      origin: new URL(page.url()).origin,
      "content-type": "application/json",
    },
    data: request.postDataBuffer()!,
  });
  expect(response.status()).toBe(401);
}

export async function finishWithDifferentEmail(
  page: Page,
  path: string,
  button: string,
  email: string,
) {
  let errorBody: unknown;
  await page.route(
    path,
    async (route) => {
      const response = await route.fetch({
        postData: { ...route.request().postDataJSON(), email },
      });
      errorBody = await response.json();
      await route.fulfill({ response });
    },
    { times: 1 },
  );
  const finished = page.waitForResponse(path);
  await page.getByRole("button", { name: button }).click();
  const response = await finished;
  expect(response.status()).toBe(401);
  expect(errorBody).toEqual({ error: "Unauthorized" });
}
