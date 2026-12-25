"use strict";

// Security keys and passkeys (WebAuthn) for the forms of two-step sign-in.
// A form with data-webauthn ("create" or "get") has the options of the
// request in data-options, as JSON with base64url where the browser wants
// bytes. On submit the browser asks the key, the answer goes into the hidden
// field "response" in the same encoding, and the form is posted as any
// other. The button is disabled in the HTML and enabled here, so a browser
// without script, or without WebAuthn, has no dead button.

const decode = (text) =>
  Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

const encode = (buffer) => {
  let binary = "";
  for (const byte of new Uint8Array(buffer)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};

for (const form of document.querySelectorAll("form[data-webauthn]")) {
  const button = form.querySelector("button[type=submit]");
  const status = form.querySelector("[data-webauthn-status]");
  const answer = form.elements.namedItem("response");
  const say = (text) => {
    if (status) status.textContent = text;
  };
  if (!button || !answer) continue;
  if (!window.PublicKeyCredential || !navigator.credentials) {
    say("This browser cannot use security keys.");
    continue;
  }
  say("");
  button.disabled = false;
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    button.disabled = true;
    say("Waiting for the key.");
    try {
      const options = JSON.parse(form.dataset.options);
      options.challenge = decode(options.challenge);
      let fields;
      if (form.dataset.webauthn === "create") {
        options.user.id = decode(options.user.id);
        for (const c of options.excludeCredentials ?? []) c.id = decode(c.id);
        const made = await navigator.credentials.create({ publicKey: options });
        fields = {
          id: encode(made.rawId),
          clientDataJSON: encode(made.response.clientDataJSON),
          attestationObject: encode(made.response.attestationObject),
        };
      } else {
        for (const c of options.allowCredentials ?? []) c.id = decode(c.id);
        const got = await navigator.credentials.get({ publicKey: options });
        fields = {
          id: encode(got.rawId),
          clientDataJSON: encode(got.response.clientDataJSON),
          authenticatorData: encode(got.response.authenticatorData),
          signature: encode(got.response.signature),
        };
      }
      answer.value = JSON.stringify(fields);
      // Does not come back here: submit() raises no submit event.
      form.submit();
    } catch (err) {
      say(
        err?.name === "InvalidStateError"
          ? "This key is registered for your account already."
          : "The key did not answer, or the request was cancelled. Try again.",
      );
      button.disabled = false;
    }
  });
}
