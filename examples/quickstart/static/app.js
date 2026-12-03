const status = document.querySelector("#status");
const session = document.querySelector('[data-testid="current-user"]');
const buttons = [...document.querySelectorAll("button")];
const supported =
  typeof PublicKeyCredential !== "undefined" &&
  typeof PublicKeyCredential.parseCreationOptionsFromJSON === "function" &&
  typeof PublicKeyCredential.parseRequestOptionsFromJSON === "function" &&
  typeof PublicKeyCredential.prototype.toJSON === "function";

async function post(path, body = {}) {
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!response.ok) throw new Error("Request failed. Start a new attempt.");
  return response.json();
}
async function refresh() {
  const response = await fetch("/me");
  if (!response.ok) throw new Error("Could not read session.");
  const state = await response.json();
  session.textContent = state.authenticated
    ? state.user.email
    : "unauthenticated";
}
async function run(action, message) {
  buttons.forEach((button) => {
    button.disabled = true;
  });
  status.textContent = "Waiting for your authenticator…";
  try {
    await action();
    await refresh();
    status.textContent = message;
  } catch {
    status.textContent = "failed";
  } finally {
    buttons.forEach((button) => {
      button.disabled = !supported;
    });
  }
}
const emailInput = document.querySelector('input[aria-label="Email"]');
for (const [mode, suffix] of [
  ["platform", "passkey"],
  ["roaming", "security-key"],
]) {
  document.querySelector("#register-" + suffix).addEventListener("click", () =>
    run(async () => {
      const email = emailInput.value.trim();
      const options = await post("/register/options", { email, mode });
      const credential = await navigator.credentials.create({
        publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options),
      });
      await post("/register/finish", {
        email,
        credential: credential.toJSON(),
      });
    }, "registered"),
  );
  document.querySelector("#login-" + suffix).addEventListener("click", () =>
    run(async () => {
      const email = mode === "roaming" ? emailInput.value.trim() : "";
      const options = await post("/login/options", { email, mode });
      const credential = await navigator.credentials.get({
        publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options),
      });
      await post("/login/finish", { email, credential: credential.toJSON() });
    }, "authenticated"),
  );
}
document
  .querySelector("#logout")
  .addEventListener("click", () => run(() => post("/logout"), "logged out"));
buttons.forEach((button) => {
  button.disabled = !supported;
});
status.textContent = supported
  ? "Ready"
  : "This demo needs WebAuthn JSON conversion APIs. Please use a browser that supports them.";
try {
  await refresh();
} catch {
  status.textContent = "Could not connect to the local demo.";
}
