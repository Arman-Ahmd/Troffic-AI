import { expect, test } from "@playwright/test";

test("renders NetSentinel AI login screen", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByText("NetSentinel AI")).toBeVisible();
  await expect(page.getByRole("button", { name: /Sign In to SOC Workspace/i })).toBeVisible();
});

test("provides account registration for new deployments", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("button", { name: /Need an account/i }).click();
  await expect(page.getByLabel("Full name")).toBeVisible();
  await expect(page.getByLabel("Organization")).toBeVisible();
  await expect(page.getByRole("button", { name: /Create Account & Sign In/i })).toBeVisible();
});
