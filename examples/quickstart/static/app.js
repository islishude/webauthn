const operationStatus = document.querySelector("#status");
const sessionUserDisplay = document.querySelector(
  '[data-testid="current-user"]',
);
const demoActionButtons = [...document.querySelectorAll("button")];
const emailAddressInput = document.querySelector("#email");
const supported =
  typeof PublicKeyCredential !== "undefined" &&
  typeof PublicKeyCredential.parseCreationOptionsFromJSON === "function" &&
  typeof PublicKeyCredential.parseRequestOptionsFromJSON === "function" &&
  typeof PublicKeyCredential.prototype.toJSON === "function";
const unsupportedMessage =
  "This demo needs WebAuthn JSON conversion APIs. Please use a browser that supports them.";

class DemoError extends Error {}

function setStatus(message, state) {
  operationStatus.dataset.state = state;
  operationStatus.textContent = message;
}

async function requestJSON(path, options) {
  let response;
  try {
    response = await fetch(path, options);
  } catch {
    throw new DemoError(
      "Could not reach the local demo server. Check that it is running and try again.",
    );
  }
  if (response.status === 429) {
    throw new DemoError("The demo server is busy. Try again in a moment.");
  }
  if (response.status >= 500) {
    throw new DemoError("The demo server encountered an error. Try again.");
  }
  if (!response.ok) {
    throw new DemoError(
      "The server rejected the request. Start a new attempt.",
    );
  }
  try {
    return await response.json();
  } catch {
    throw new DemoError("The demo server returned an invalid response.");
  }
}

function post(path, body = {}) {
  return requestJSON(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

function errorMessage(error) {
  if (error instanceof DemoError) return error.message;
  if (error instanceof DOMException && error.name === "NotAllowedError") {
    return "The authenticator request was canceled, timed out, or could not be completed. Try again.";
  }
  return "The browser could not complete the request. Try again.";
}

async function refreshSession() {
  try {
    const state = await requestJSON("/me");
    if (
      typeof state?.authenticated !== "boolean" ||
      (state.authenticated && typeof state.user?.email !== "string")
    ) {
      throw new DemoError("The demo server returned an invalid response.");
    }
    sessionUserDisplay.dataset.authenticated = state.authenticated;
    sessionUserDisplay.textContent = state.authenticated
      ? state.user.email
      : "unauthenticated";
    return "";
  } catch (error) {
    delete sessionUserDisplay.dataset.authenticated;
    sessionUserDisplay.textContent = "Session unavailable";
    return errorMessage(error);
  }
}

function requiredEmail() {
  const email = emailAddressInput.value.trim();
  if (!email) {
    emailAddressInput.focus();
    throw new DemoError("Enter your email to continue.");
  }
  return email;
}

async function run(
  action,
  message,
  pending = "Waiting for your authenticator…",
) {
  demoActionButtons.forEach((button) => {
    button.disabled = true;
  });
  setStatus(pending, "pending");
  try {
    await action();
    const sessionError = await refreshSession();
    if (sessionError) {
      setStatus(
        `Action completed. Could not refresh the session. ${sessionError}`,
        "error",
      );
    } else {
      setStatus(message, "success");
    }
  } catch (error) {
    setStatus(errorMessage(error), "error");
  } finally {
    demoActionButtons.forEach((button) => {
      button.disabled = !supported;
    });
  }
}
for (const [mode, suffix] of [
  ["platform", "passkey"],
  ["roaming", "security-key"],
]) {
  document.querySelector("#register-" + suffix).addEventListener("click", () =>
    run(async () => {
      const email = requiredEmail();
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
      const email = mode === "roaming" ? requiredEmail() : "";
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
  .addEventListener("click", () =>
    run(() => post("/logout"), "logged out", "Signing out…"),
  );
const sessionError = await refreshSession();
if (!supported) {
  setStatus(
    [unsupportedMessage, sessionError].filter(Boolean).join(" "),
    "error",
  );
} else if (sessionError) {
  setStatus(`Could not read the session. ${sessionError}`, "error");
} else {
  setStatus("Ready", "ready");
}
demoActionButtons.forEach((button) => {
  button.disabled = !supported;
});
